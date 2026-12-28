package binwake

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"io"
	"path"
	"sort"
	"strings"
)

const maxArchiveBytes int64 = 16 << 20
const maxArchiveMembers = 2048

type archiveMember struct {
	name, sha string
	object    executable
}
type archiveInfo struct {
	members []archiveMember
	problem string
}

func (a archiveInfo) cost() int64 {
	n := int64(128 + len(a.problem))
	for _, m := range a.members {
		n += int64(256 + len(m.name) + len(m.sha) + len(m.object.problem))
	}
	return n
}
func archiveCandidate(p string) bool {
	return strings.HasSuffix(strings.ToLower(p), ".jar") || strings.HasSuffix(strings.ToLower(p), ".war")
}
func inspectArchive(b []byte, size int64) (a archiveInfo) {
	if size > maxArchiveBytes || int64(len(b)) != size {
		a.problem = "archive exceeds bounded inspection size"
		return
	}
	var budget int64 = maxArchiveBytes
	var entries int
	var walk func([]byte, string, int) error
	walk = func(data []byte, prefix string, depth int) error {
		if depth > 2 {
			return fmt.Errorf("nested archive depth exceeded")
		}
		// Reject ZIP64 and excessive central directory records before zip.NewReader
		// allocates per-member metadata. Archives are bounded and never extracted.
		end := bytes.LastIndex(data[max(0, len(data)-65557):], []byte("PK\x05\x06"))
		if end < 0 {
			return fmt.Errorf("archive end record is missing")
		}
		end += max(0, len(data)-65557)
		if end+22 > len(data) {
			return fmt.Errorf("truncated archive end record")
		}
		eocd := data[end:]
		bo := binary.LittleEndian
		num := int(bo.Uint16(eocd[10:]))
		if end+22+int(bo.Uint16(eocd[20:])) != len(data) || bo.Uint16(eocd[4:]) != 0 || bo.Uint16(eocd[6:]) != 0 || int(bo.Uint16(eocd[8:])) != num || num > maxArchiveMembers-entries || uint64(bo.Uint32(eocd[12:]))+uint64(bo.Uint32(eocd[16:])) > uint64(end) {
			return fmt.Errorf("unsupported or oversized archive directory")
		}
		// Validate central directory record count and lengths before allowing
		// the standard reader to allocate per-file metadata.
		pos := uint64(bo.Uint32(eocd[16:]))
		endDir := pos + uint64(bo.Uint32(eocd[12:]))
		for i := 0; i < num; i++ {
			if pos+46 > endDir || !bytes.Equal(data[pos:pos+4], []byte("PK\x01\x02")) {
				return fmt.Errorf("invalid archive central directory")
			}
			pos += 46 + uint64(bo.Uint16(data[pos+28:])) + uint64(bo.Uint16(data[pos+30:])) + uint64(bo.Uint16(data[pos+32:]))
			if pos > endDir {
				return fmt.Errorf("truncated archive central directory")
			}
		}
		if pos != endDir {
			return fmt.Errorf("unsupported archive central directory trailer")
		}
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		if len(z.File) != num {
			return fmt.Errorf("archive member count mismatch")
		}
		for _, f := range z.File {
			entries++
			if entries > maxArchiveMembers {
				return fmt.Errorf("archive member count exceeded")
			}
			if _, err := archivePath(f.Name); err != nil {
				return err
			}
			if f.FileInfo().IsDir() {
				continue
			}
			if f.Mode()&^0777 != 0 {
				return fmt.Errorf("non-regular archive member")
			}
			if f.UncompressedSize64 > uint64(budget) {
				return fmt.Errorf("archive expansion budget exceeded")
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			size := int64(f.UncompressedSize64)
			content, err := io.ReadAll(io.LimitReader(rc, size+1))
			closeErr := rc.Close()
			if err != nil || closeErr != nil || int64(len(content)) != size {
				return fmt.Errorf("archive member integrity check failed")
			}
			budget -= size
			name := prefix + f.Name
			if archiveCandidate(f.Name) {
				if err := walk(content, name+"!/", depth+1); err != nil {
					return err
				}
				continue
			}
			if len(content) >= 4 && bytes.Equal(content[:4], []byte("\x7fELF")) {
				a.members = append(a.members, archiveMember{name: name, sha: shaBytes(content), object: elfObjectHeader(content, size, false)})
			}
		}
		return nil
	}
	if err := walk(b, "", 0); err != nil {
		a.problem = err.Error()
	}
	return
}
func scopePaths(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	var roots []string
	seen := map[string]bool{}
	for _, p := range strings.Split(value, ",") {
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") || len(p) > 4096 || seen[p] || len(roots) >= 32 {
			return nil, fmt.Errorf("scope requires up to 32 distinct clean absolute paths")
		}
		seen[p] = true
		roots = append(roots, p)
	}
	return roots, nil
}
func (f *filesystem) inspectScope(cfg *v1.ConfigFile, arch string, r *Result) {
	roots, _ := scopePaths(f.options.Scope)
	if len(roots) == 0 {
		return
	}
	status := Pass
	add := func(s Status, code, msg, p string) {
		r.Findings = append(r.Findings, Finding{Code: code, Message: msg, Path: p})
		if s == Fail || status == Pass {
			status = s
		}
	}
	paths := make([]string, 0, len(f.nodes))
	for p := range f.nodes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	selected := map[string]bool{}
	for _, root := range roots {
		p, n, e := f.resolve(root, false)
		if e != nil || n == nil {
			add(Unknown, "SCOPE_PATH_UNRESOLVED", "Selected scope path is unavailable", root)
			continue
		}
		if n.kind == tar.TypeDir {
			for _, x := range paths {
				if x == p || strings.HasPrefix(x, strings.TrimSuffix(p, "/")+"/") {
					selected[x] = true
				}
			}
		} else {
			selected[p] = true
		}
	}
	checked := map[string]bool{}
	objects := 0
	secondary := 0
	inspect := func(p, sha, layer string, obj executable, archived bool) {
		objects++
		r.Chain = append(r.Chain, Step{Role: "scope ELF", Path: p, Format: "ELF", Architecture: obj.arch, Layer: layer, SHA256: sha})
		if obj.problem != "" {
			state := Fail
			if obj.uncertain {
				state = Unknown
			}
			add(state, "SCOPE_ELF_UNSUPPORTED", obj.problem, p)
			return
		}
		if obj.arch != arch {
			state := Fail
			if archived && !f.options.ArchiveStrict {
				state = Unknown
			}
			if (arch == "amd64" && obj.arch == "386") || (arch == "arm64" && obj.arch == "arm") {
				state = Unknown
			}
			add(state, "SCOPE_ARCH_MISMATCH", "Selected ELF expects "+arch+" but reports "+obj.arch, p)
		}
	}
	for _, p := range paths {
		if !selected[p] {
			continue
		}
		if f.spend(1) != nil || objects >= 4096 {
			add(Unknown, "SCOPE_LIMIT", "Scoped object inspection exceeds budget", p)
			break
		}
		n := f.nodes[p]
		if n.kind == tar.TypeSymlink {
			x, m, e := f.resolve(p, false)
			if e != nil || m == nil {
				add(Unknown, "SCOPE_LINK_UNRESOLVED", "Selected symlink cannot be resolved", p)
				continue
			}
			if m.kind == tar.TypeDir && !selected[x] {
				add(Unknown, "SCOPE_LINK_OUTSIDE", "Directory symlink leaves inspected scope", p)
				continue
			}
			p, n = x, m
		}
		if checked[p] || n.kind != tar.TypeReg {
			continue
		}
		checked[p] = true
		if n.exe.format == "ELF" {
			obj := n.exe
			if n.dyn != nil {
				obj = n.dyn.object
			}
			if obj.objectType == 3 && obj.interpreter == "" && obj.problem != "" && obj.uncertain && strings.Contains(obj.problem, "entry point") {
				obj.problem = ""
				obj.uncertain = false
			}
			inspect(p, n.sha, n.layer, obj, false)
			if f.options.Dependencies && obj.arch == arch && obj.problem == "" && obj.interpreter != "" && n.mode&0111 != 0 {
				if secondary >= 64 {
					add(Unknown, "SCOPE_DEPENDENCY_LIMIT", "Secondary executable dependency budget exceeded", p)
				} else {
					secondary++
					sr := Result{Findings: []Finding{}}
					f.check(cfg, arch, p, &sr)
					if len(r.Chain)+len(sr.Chain) > 8192 {
						add(Unknown, "SCOPE_DEPENDENCY_LIMIT", "Scope report chain exceeds limit", p)
						break
					}
					for _, step := range sr.Chain {
						step.Role = "scope " + step.Role
						r.Chain = append(r.Chain, step)
					}
					if sr.Status != Pass {
						for _, finding := range sr.Findings {
							add(sr.Status, "SCOPE_"+finding.Code, finding.Message, finding.Path)
						}
					}
				}
			}
			if f.options.ABI && n.abi != nil {
				if fail := checkCPU(n.abi, f.options.AMD64Level, p); fail != nil {
					add(fail.status, fail.finding.Code, fail.finding.Message, p)
				}
			}
		}
		if n.archive != nil {
			if n.archive.problem != "" {
				add(Unknown, "SCOPE_ARCHIVE_INCOMPLETE", n.archive.problem, p)
			}
			for _, m := range n.archive.members {
				if objects >= 4096 {
					add(Unknown, "SCOPE_LIMIT", "Scoped object inspection exceeds budget", p)
					break
				}
				inspect(p+"!/"+m.name, m.sha, n.layer, m.object, true)
			}
		}
	}
	if objects == 0 {
		add(Unknown, "SCOPE_EMPTY", "No ELF objects found in selected scope", "")
	}
	if status == Pass {
		r.Findings = append(r.Findings, Finding{Code: "SCOPE_ARCHITECTURE_MATCH", Message: fmt.Sprintf("%d scoped ELF objects checked for architecture; %d secondary executable dependency chains checked; archive libraries and dormant objects are not modeled as loaded dependencies", objects, secondary)})
	}
	if status == Fail || r.Status == Pass && status == Unknown {
		r.Status = status
	}
}
