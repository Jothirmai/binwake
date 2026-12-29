package binwake

import (
	"archive/tar"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ScanArchive accepts a local, uncompressed OCI image-layout tarball. Only
// layout metadata and content-addressed blobs can be materialized in a private
// temporary directory. It never extracts layer contents onto the host.
func ScanArchive(ctx context.Context, archive string, maxBytes int64, o Options) Report {
	label := "oci-archive:" + archive
	failure := func(err error) Report {
		r := Report{SchemaVersion: 1, Image: label, Results: []Result{result("", "", Unknown, "OCI_ARCHIVE_INCOMPLETE", err.Error())}}
		r.finish()
		return r
	}
	if maxBytes <= 0 || maxBytes > 64<<30 {
		return failure(fmt.Errorf("invalid OCI archive byte limit"))
	}
	if err := o.Validate(); err != nil {
		return failure(err)
	}
	f, err := os.Open(archive)
	if err != nil {
		return failure(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return failure(fmt.Errorf("OCI archive must be a regular file within the byte limit"))
	}
	dir, err := os.MkdirTemp("", "binwake-oci-")
	if err != nil {
		return failure(err)
	}
	defer os.RemoveAll(dir)
	if err = stageOCI(ctx, f, dir, maxBytes, o.MaxCompressed); err != nil {
		return failure(err)
	}
	r := Scan(ctx, "", dir, o)
	r.Image = label
	return r
}

func stageOCI(ctx context.Context, input io.Reader, dir string, maxBytes, maxBlob int64) error {
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0700); err != nil {
		return err
	}
	limit := &io.LimitedReader{R: contextReader{ctx, input}, N: maxBytes + 1}
	tr := tar.NewReader(limit)
	seen := map[string]bool{}
	for count := 0; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if count >= 100000 {
			return fmt.Errorf("OCI archive entry budget exceeded")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
			if (name == "" || name == "." || name == "blobs" || name == "blobs/sha256") && h.Size == 0 {
				continue
			}
			return fmt.Errorf("unsupported OCI archive directory")
		}
		metadata := name == "oci-layout" || name == "index.json" || name == "manifest.json"
		blob := strings.HasPrefix(name, "blobs/sha256/") && validDigest("sha256:"+strings.TrimPrefix(name, "blobs/sha256/"))
		if (!metadata && !blob) || seen[name] || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) || h.Linkname != "" {
			return fmt.Errorf("unsupported or duplicate OCI archive entry")
		}
		for key := range h.PAXRecords {
			if strings.Contains(strings.ToLower(key), "sparse") {
				return fmt.Errorf("sparse OCI archive entries are unsupported")
			}
		}
		maxSize := max(maxBlob, int64(maxManifestSize))
		if metadata {
			maxSize = maxManifestSize
		}
		if h.Size < 0 || h.Size > maxSize || h.Size >= limit.N {
			return fmt.Errorf("OCI archive entry exceeds byte budget")
		}
		seen[name] = true
		dst, err := os.OpenFile(filepath.Join(dir, filepath.FromSlash(name)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = io.CopyN(dst, tr, h.Size)
		closeErr := dst.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	// Allow traditional zero padding but no concatenated or hidden entries.
	buf := make([]byte, 32<<10)
	for {
		n, err := limit.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return fmt.Errorf("nonzero data after OCI tar end")
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if limit.N <= 0 {
		return fmt.Errorf("OCI archive byte budget exceeded")
	}
	if !seen["oci-layout"] || !seen["index.json"] {
		return fmt.Errorf("missing OCI layout metadata")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "oci-layout"))
	if err != nil {
		return err
	}
	var version struct {
		Version string `json:"imageLayoutVersion"`
	}
	if json.Unmarshal(raw, &version) != nil || version.Version != "1.0.0" {
		return fmt.Errorf("unsupported OCI layout format")
	}
	return nil
}
