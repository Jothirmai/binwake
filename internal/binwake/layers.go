package binwake

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"path"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
)

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
func shaBytes(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func checkDigest(want v1.Hash, data []byte) error {
	got := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	if want.Algorithm != "sha256" || got != want.String() {
		return fmt.Errorf("digest mismatch: expected %s, got %s", want, got)
	}
	return nil
}

// Only retry errors that may result from an insufficient retained prefix.
func retryELFPrefix(problems ...string) bool {
	for _, p := range problems {
		if strings.Contains(p, "bounded ELF prefix") ||
			strings.Contains(p, "retained ELF prefix") ||
			strings.Contains(p, "inspection prefix") ||
			strings.Contains(p, "exceeds inspection limit") ||
			p == "truncated version table" {
			return true
		}
	}
	return false
}

func readLayer(ctx context.Context, layer v1.Layer, desc v1.Descriptor, diff v1.Hash, maxRaw int64, maxEntries int, metadataLeft *int64, dependencies, shellDelegation bool, o Options) (entries []layerEntry, rawBytes int64, err error) {
	if desc.Size < 0 || desc.Digest.Algorithm != "sha256" || diff.Algorithm != "sha256" {
		return nil, 0, fmt.Errorf("unsupported layer descriptor or digest")
	}
	if !desc.MediaType.IsDistributable() {
		return nil, 0, fmt.Errorf("non-distributable layer is outside supported scope")
	}
	rc, err := layer.Compressed()
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()
	compressed := &io.LimitedReader{R: contextReader{ctx, rc}, N: desc.Size + 1}
	ch := sha256.New()
	comp := io.TeeReader(compressed, ch)
	var raw io.Reader = comp
	switch desc.MediaType {
	case types.OCILayer, types.DockerLayer:
		z, e := gzip.NewReader(comp)
		if e != nil {
			return nil, 0, e
		}
		defer z.Close()
		raw = z
	case types.OCILayerZStd:
		z, e := zstd.NewReader(comp, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
		if e != nil {
			return nil, 0, e
		}
		defer z.Close()
		raw = z
	case types.OCIUncompressedLayer, types.DockerUncompressedLayer:
	default:
		return nil, 0, fmt.Errorf("unsupported layer media type %q", desc.MediaType)
	}
	limit := &io.LimitedReader{R: contextReader{ctx, raw}, N: maxRaw + 1}
	rh := sha256.New()
	uncompressed := io.TeeReader(limit, rh)
	tr := tar.NewReader(uncompressed)
	hashAll := o.hashAllFiles()
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, 0, e
		}
		if len(entries) >= maxEntries {
			return nil, 0, fmt.Errorf("layer entry limit exceeded")
		}
		name, e := archivePath(h.Name)
		if e != nil {
			return nil, 0, e
		}
		if name == "/" {
			if h.Typeflag != tar.TypeDir {
				return nil, 0, fmt.Errorf("non-directory root tar entry")
			}
			root := &node{kind: tar.TypeDir, mode: h.Mode, uid: h.Uid, gid: h.Gid, layer: desc.Digest.String()}
			for key := range h.PAXRecords {
				if strings.Contains(key, "acl") {
					root.acl = true
				}
			}
			entries = append(entries, layerEntry{name: name, n: root})
			continue
		}
		bn := path.Base(name)
		if strings.HasPrefix(bn, ".wh.") && ((h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) || h.Size != 0) {
			return nil, 0, fmt.Errorf("invalid or nonempty OCI whiteout")
		}
		if bn == ".wh..wh..opq" {
			entries = append(entries, layerEntry{name: path.Dir(name), opaque: true, removalLayer: desc.Digest.String()})
			continue
		}
		if strings.HasPrefix(bn, ".wh.") {
			target := strings.TrimPrefix(bn, ".wh.")
			if target == "" || target == "." || target == ".." {
				return nil, 0, fmt.Errorf("invalid whiteout")
			}
			entries = append(entries, layerEntry{name: path.Join(path.Dir(name), target), whiteout: true, removalLayer: desc.Digest.String()})
			continue
		}
		n := &node{kind: h.Typeflag, mode: h.Mode, uid: h.Uid, gid: h.Gid, link: h.Linkname, layer: desc.Digest.String()}
		for key := range h.PAXRecords {
			if strings.Contains(key, "acl") || strings.Contains(key, "posix_acl") {
				n.acl = true
			}
			if key == "SCHILY.xattr.security.capability" || key == "LIBARCHIVE.xattr.security.capability" {
				n.secureExec = true
			}
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			n.kind = tar.TypeReg
			n.size = h.Size
			if h.Size < 0 || h.Size > maxRaw {
				return nil, 0, fmt.Errorf("file size exceeds inspection limit")
			}
			nread := h.Size
			if nread > headerLimit {
				nread = headerLimit
			}
			head := make([]byte, int(nread))
			if _, e = io.ReadFull(tr, head); e != nil {
				return nil, 0, e
			}
			n.exe = inspectHeader(head, h.Size)
			if shellDelegation && shellInterpreter(n.exe) {
				plan := inspectShell(n.exe, head, h.Size)
				if !o.ShellAnalysis {
					plan.body, plan.bodyKnown = "", false
				}
				*metadataLeft -= int64(128 + len(plan.target) + len(plan.problem) + len(plan.body))
				n.shell = &plan
			}
			if shellDelegation {
				if plan := scriptArgumentPlan(n.exe, name, head, h.Size); plan != nil {
					if !o.ShellAnalysis {
						plan.body, plan.bodyKnown = "", false
					}
					*metadataLeft -= int64(128 + len(plan.target) + len(plan.problem) + len(plan.body))
					n.shellArg = plan
				}
			}
			if dependencies && cacheCandidate(head) {
				end := min(h.Size, maxCacheSize)
				if end > int64(len(head)) {
					extra := make([]byte, int(end)-len(head))
					if _, e = io.ReadFull(tr, extra); e != nil {
						return nil, 0, e
					}
					head = append(head, extra...)
				}
				cache := inspectCache(head, h.Size)
				*metadataLeft -= cache.cost
				n.cache = &cache
			}
			if dependencies && (path.Base(name) == "ld-musl-x86_64.path" || path.Base(name) == "ld-musl-aarch64.path" || path.Base(name) == "ld-musl-riscv64.path" || path.Base(name) == "ld-musl-powerpc64le.path" || path.Base(name) == "ld-musl-s390x.path") && h.Size <= 4096 {
				n.muslPath = string(head)
				n.muslPathKnown = true
				*metadataLeft -= int64(len(head)) + 64
			}
			if metadataLeft != nil && *metadataLeft < 0 {
				return nil, 0, fmt.Errorf("loader metadata budget exceeded")
			}
			if dependencies && n.exe.format == "ELF" {
				object := elfObjectHeader(head, h.Size, false)
				// Read more only when the parsed metadata needs it. Preserve
				// the existing fast prefix and hard cap, including for malformed
				// inputs. Each read stays inside the layer's raw byte budget.
				extend := func(end int64) error {
					if end <= int64(len(head)) {
						return nil
					}
					next := make([]byte, int(end))
					copy(next, head)
					if _, err := io.ReadFull(tr, next[len(head):]); err != nil {
						return err
					}
					head = next
					return nil
				}
				if o.ABI || object.dynamic || object.uncertain {
					if e = extend(min(h.Size, dynamicPrefixLimit)); e != nil {
						return nil, 0, e
					}
				}
				var info dynamicInfo
				var abi abiInfo
				for {
					info = inspectDynamic(head, h.Size)
					if o.ABI {
						abi = inspectABI(head, h.Size, info)
					}
					if int64(len(head)) >= min(h.Size, maxDynamicPrefix) ||
						!retryELFPrefix(info.problem, abi.problem) {
						break
					}
					if e = extend(min(h.Size, maxDynamicPrefix, int64(len(head))*2)); e != nil {
						return nil, 0, e
					}
				}
				n.exe = inspectHeader(head, h.Size)
				*metadataLeft -= info.cost()
				if *metadataLeft < 0 {
					return nil, 0, fmt.Errorf("ELF dependency metadata budget exceeded")
				}
				n.dyn = &info
				if o.ABI {
					n.abi = &abi
					*metadataLeft -= abi.cost()
					if *metadataLeft < 0 {
						return nil, 0, fmt.Errorf("ABI metadata budget exceeded")
					}
				}
			}
			if o.Scope != "" && archiveCandidate(name) {
				if h.Size <= maxArchiveBytes && h.Size > int64(len(head)) {
					extra := make([]byte, int(h.Size)-len(head))
					if _, e = io.ReadFull(tr, extra); e != nil {
						return nil, 0, e
					}
					head = append(head, extra...)
				}
				a := inspectArchive(head, h.Size)
				n.archive = &a
				*metadataLeft -= a.cost()
				if *metadataLeft < 0 {
					return nil, 0, fmt.Errorf("archive metadata budget exceeded")
				}
			}
			// Hash startup candidates to provide exact reproducible evidence.
			// For other files, tar.Next drains the remainder without retaining it.
			if n.exe.format != "unknown" || n.mode&0111 != 0 || n.shellArg != nil || hashAll {
				hh := sha256.New()
				_, _ = hh.Write(head)
				if _, e = io.Copy(hh, tr); e != nil {
					return nil, 0, e
				}
				n.sha = fmt.Sprintf("sha256:%x", hh.Sum(nil))
			}
		case tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			if len(n.link) > 4096 || strings.ContainsRune(n.link, 0) {
				return nil, 0, fmt.Errorf("invalid link target")
			}
		default:
			return nil, 0, fmt.Errorf("unsupported tar entry type %d", h.Typeflag)
		}
		entries = append(entries, layerEntry{name: name, n: n})
	}
	// tar.Reader may finish before padding or compression checksums are read.
	// Drain both streams before verifying compressed digest, size and DiffID.
	if _, err = io.Copy(io.Discard, uncompressed); err != nil {
		return nil, 0, err
	}
	rawBytes = maxRaw + 1 - limit.N
	if rawBytes > maxRaw {
		return nil, 0, fmt.Errorf("uncompressed byte budget exceeded")
	}
	if _, err = io.Copy(io.Discard, comp); err != nil {
		return nil, 0, err
	}
	actual := desc.Size + 1 - compressed.N
	if actual != desc.Size {
		return nil, 0, fmt.Errorf("compressed layer size mismatch: expected %d, got %d", desc.Size, actual)
	}
	if got := fmt.Sprintf("sha256:%x", ch.Sum(nil)); got != desc.Digest.String() {
		return nil, 0, fmt.Errorf("compressed layer digest mismatch")
	}
	if got := fmt.Sprintf("sha256:%x", rh.Sum(nil)); got != diff.String() {
		return nil, 0, fmt.Errorf("uncompressed layer diffID mismatch")
	}
	return entries, rawBytes, nil
}

func loadFS(ctx context.Context, img v1.Image, m *v1.Manifest, cfg *v1.ConfigFile, o Options, r *Result) (*filesystem, error) {
	if cfg.RootFS.Type != "layers" || len(m.Layers) != len(cfg.RootFS.DiffIDs) {
		return nil, fmt.Errorf("manifest layers and config rootfs differ")
	}
	var compressed int64
	for _, d := range m.Layers {
		if d.Size < 0 || d.Size > o.MaxCompressed-compressed {
			return nil, fmt.Errorf("compressed byte budget exceeded")
		}
		compressed += d.Size
	}
	fs := newFS(o.MaxEntries)
	fs.options = o
	fs.dependencies = o.Dependencies
	fs.shellDelegation = o.ShellDelegation
	var metadataBudget int64 = 64 << 20
	var metadataLeft *int64
	if o.Dependencies || o.ShellDelegation || o.Scope != "" {
		metadataLeft = &metadataBudget
	}
	count := 0
	var accounting LayerAccounting
	for i, d := range m.Layers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if count >= o.MaxEntries {
			return nil, fmt.Errorf("entry limit exceeded")
		}
		var entries []layerEntry
		var n int64
		var err error
		if o.Cache != nil {
			entries, n, err = o.Cache.read(ctx, img, d, cfg.RootFS.DiffIDs[i], o.MaxUncompressed-r.UncompressedBytes, o.MaxEntries-count, metadataLeft, o)
		} else if o.DiskCache != nil {
			entries, n, err = o.DiskCache.read(ctx, img, d, cfg.RootFS.DiffIDs[i], o.MaxUncompressed-r.UncompressedBytes, o.MaxEntries-count, metadataLeft, o)
		} else {
			var l v1.Layer
			l, err = img.LayerByDigest(d.Digest)
			if err == nil {
				entries, n, err = readLayer(ctx, l, d, cfg.RootFS.DiffIDs[i], o.MaxUncompressed-r.UncompressedBytes, o.MaxEntries-count, metadataLeft, o.Dependencies, o.ShellDelegation, o)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("layer %s: %w", d.Digest, err)
		}
		r.CompressedBytes += d.Size
		r.UncompressedBytes += n
		count += len(entries)
		if o.MaxDiscardedPayloadBytes != nil {
			// Cached metadata may be reused for repeated descriptors; clone nodes
			// per occurrence so hardlinks, not repeated layers, share identity.
			copyEntries := append([]layerEntry(nil), entries...)
			metric := LayerPayload{Digest: d.Digest.String(), CompressedBytes: d.Size, UncompressedBytes: n}
			for j, e := range copyEntries {
				if e.n != nil && e.n.kind == tar.TypeReg {
					clone := *e.n
					clone.payloadLayer = i
					copyEntries[j].n = &clone
					metric.PayloadBytes += clone.size
				}
			}
			entries = copyEntries
			accounting.Layers = append(accounting.Layers, metric)
			accounting.PayloadBytes += metric.PayloadBytes
		}
		if err := fs.layer(entries); err != nil {
			return nil, fmt.Errorf("layer %s: %w", d.Digest, err)
		}
	}
	if o.MaxDiscardedPayloadBytes != nil {
		seen := map[*node]bool{}
		for _, n := range fs.nodes {
			if n.kind == tar.TypeReg && !seen[n] {
				seen[n] = true
				accounting.VisiblePayloadBytes += n.size
				accounting.Layers[n.payloadLayer].VisiblePayloadBytes += n.size
			}
		}
		accounting.DiscardedPayloadBytes = accounting.PayloadBytes - accounting.VisiblePayloadBytes
		r.LayerAccounting = &accounting
	}
	return fs, nil
}
