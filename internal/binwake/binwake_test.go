package binwake

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
)

// Minimal structural ELF fixture; these synthetic binaries are never executed.
func elf(machine uint16, interpreter string) []byte {
	b := make([]byte, 512)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	bo := binary.LittleEndian
	bo.PutUint16(b[16:], 2)
	bo.PutUint16(b[18:], machine)
	bo.PutUint32(b[20:], 1)
	bo.PutUint64(b[24:], 0x1000)
	bo.PutUint64(b[32:], 64)
	bo.PutUint16(b[52:], 64)
	bo.PutUint16(b[54:], 56)
	bo.PutUint16(b[56:], 1)
	bo.PutUint32(b[64:], 1)
	bo.PutUint32(b[68:], 5)
	bo.PutUint64(b[80:], 0x1000)
	bo.PutUint64(b[96:], uint64(len(b)))
	bo.PutUint64(b[104:], uint64(len(b)))
	if interpreter != "" {
		bo.PutUint16(b[56:], 2)
		bo.PutUint32(b[120:], 3)
		bo.PutUint64(b[128:], 256)
		bo.PutUint64(b[152:], uint64(len(interpreter)+1))
		copy(b[256:], interpreter)
	}
	return b
}

type item struct {
	name string
	kind byte
	mode int64
	body []byte
	link string
}

func file(n string, b []byte) item { return item{name: n, kind: tar.TypeReg, mode: 0755, body: b} }
func regular(n string, b []byte, mode int64) item {
	return item{name: n, kind: tar.TypeReg, mode: mode, body: b}
}
func link(n, target string) item {
	return item{name: n, kind: tar.TypeSymlink, mode: 0777, link: target}
}
func hard(n, target string) item { return item{name: n, kind: tar.TypeLink, mode: 0755, link: target} }
func tarBytes(t testing.TB, items ...item) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range items {
		h := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: e.mode, Linkname: e.link, Size: int64(len(e.body))}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fixture struct {
	t         testing.TB
	dir       string
	manifests []v1.Descriptor
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "blobs", "sha256"), 0755); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, dir: d}
}
func (f *fixture) blob(b []byte, mt types.MediaType) v1.Descriptor {
	f.t.Helper()
	h, n, e := v1.SHA256(bytes.NewReader(b))
	if e != nil {
		f.t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(f.dir, "blobs", "sha256", h.Hex), b, 0644); e != nil {
		f.t.Fatal(e)
	}
	return v1.Descriptor{Digest: h, Size: n, MediaType: mt}
}
func (f *fixture) jblob(v any, mt types.MediaType) v1.Descriptor {
	f.t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		f.t.Fatal(e)
	}
	return f.blob(b, mt)
}
func (f *fixture) addImage(arch, declared string, c v1.Config, formats []types.MediaType, layers ...[]byte) v1.Descriptor {
	f.t.Helper()
	conf := v1.ConfigFile{OS: "linux", Architecture: arch, Config: c, RootFS: v1.RootFS{Type: "layers"}}
	m := v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1}
	for i, l := range layers {
		h, _, e := v1.SHA256(bytes.NewReader(l))
		if e != nil {
			f.t.Fatal(e)
		}
		conf.RootFS.DiffIDs = append(conf.RootFS.DiffIDs, h)
		mt := types.OCILayer
		if i < len(formats) {
			mt = formats[i]
		}
		var buf bytes.Buffer
		switch mt {
		case types.OCILayer:
			w := gzip.NewWriter(&buf)
			if _, e = w.Write(l); e != nil {
				f.t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				f.t.Fatal(e)
			}
		case types.OCILayerZStd:
			w, e := zstd.NewWriter(&buf)
			if e != nil {
				f.t.Fatal(e)
			}
			if _, e = w.Write(l); e != nil {
				f.t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				f.t.Fatal(e)
			}
		case types.OCIUncompressedLayer:
			buf.Write(l)
		default:
			f.t.Fatal("bad fixture media type")
		}
		m.Layers = append(m.Layers, f.blob(buf.Bytes(), mt))
	}
	m.Config = f.jblob(conf, types.OCIConfigJSON)
	d := f.jblob(m, types.OCIManifestSchema1)
	d.Platform = &v1.Platform{OS: "linux", Architecture: declared}
	f.manifests = append(f.manifests, d)
	return d
}
func (f *fixture) finish() string {
	f.t.Helper()
	idx := v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: f.manifests}
	b, e := json.Marshal(idx)
	if e != nil {
		f.t.Fatal(e)
	}
	for n, data := range map[string][]byte{"index.json": b, "oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)} {
		if e = os.WriteFile(filepath.Join(f.dir, n), data, 0644); e != nil {
			f.t.Fatal(e)
		}
	}
	return f.dir
}
func cfg(cmd string) v1.Config {
	return v1.Config{Cmd: []string{cmd}, Env: []string{"PATH=/usr/bin:/bin"}}
}
func scanFixture(t *testing.T, c v1.Config, arch string, opts Options, items ...item) Result {
	t.Helper()
	f := newFixture(t)
	f.addImage(arch, arch, c, nil, tarBytes(t, items...))
	r := Scan(context.Background(), "", f.finish(), opts)
	if len(r.Results) != 1 {
		t.Fatalf("unexpected report %+v", r)
	}
	return r.Results[0]
}
func expect(t *testing.T, r Result, status Status, code string) {
	t.Helper()
	if r.Status != status || len(r.Findings) == 0 || r.Findings[0].Code != code {
		t.Fatalf("got %+v; want %s %s", r, status, code)
	}
}
func TestStartupCases(t *testing.T) {
	tests := []struct {
		name, arch, cmd string
		items           []item
		status          Status
		code            string
	}{
		{"amd64", "amd64", "/app", []item{file("app", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"arm64", "arm64", "/app", []item{file("app", elf(183, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"wrong architecture", "arm64", "/app", []item{file("app", elf(62, ""))}, Fail, "ARCH_MISMATCH"},
		{"missing", "amd64", "/app", nil, Fail, "STARTUP_MISSING"},
		{"no execute bit", "amd64", "/app", []item{regular("app", elf(62, ""), 0644)}, Fail, "NOT_EXECUTABLE"},
		{"shell script", "amd64", "/app", []item{file("app", []byte("#!/bin/sh\n")), file("bin/sh", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"missing shell", "amd64", "/app", []item{file("app", []byte("#!/bin/sh\n"))}, Fail, "STARTUP_MISSING"},
		{"CRLF", "amd64", "/app", []item{file("app", []byte("#!/bin/sh\r\n"))}, Fail, "HEADER_UNSUPPORTED"},
		{"absolute symlink", "amd64", "/app", []item{link("app", "/usr/bin/app"), file("usr/bin/app", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"parent symlink", "amd64", "/bin/app", []item{link("bin", "usr/bin"), file("usr/bin/app", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"loop", "amd64", "/app", []item{link("app", "/app")}, Fail, "SYMLINK_LOOP"},
		{"loader present", "amd64", "/app", []item{file("app", elf(62, "/lib/ld.so")), file("lib/ld.so", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"loader missing", "amd64", "/app", []item{file("app", elf(62, "/lib/ld.so"))}, Fail, "ELF_LOADER_UNRESOLVED"},
		{"loader architecture", "amd64", "/app", []item{file("app", elf(62, "/lib/ld.so")), file("lib/ld.so", elf(183, ""))}, Fail, "ARCH_MISMATCH"},
		{"bare command", "amd64", "app", []item{file("usr/bin/app", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"bare not found", "amd64", "app", nil, Fail, "COMMAND_NOT_FOUND"},
		{"env script", "amd64", "/app", []item{file("app", []byte("#!/usr/bin/env python\n")), file("usr/bin/env", elf(62, "")), file("usr/bin/python", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"env missing", "amd64", "/app", []item{file("app", []byte("#!/usr/bin/env python\n")), file("usr/bin/env", elf(62, ""))}, Fail, "COMMAND_NOT_FOUND"},
		{"complex env", "amd64", "/app", []item{file("app", []byte("#!/usr/bin/env -S python -u\n")), file("usr/bin/env", elf(62, ""))}, Unknown, "ENV_COMPLEX"},
		{"unknown format", "amd64", "/app", []item{file("app", []byte("not ELF"))}, Fail, "HEADER_UNSUPPORTED"},
		{"compat mode", "amd64", "/app", []item{file("app", elf(3, ""))}, Unknown, "ARCH_MISMATCH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := scanFixture(t, cfg(tt.cmd), tt.arch, DefaultOptions(), tt.items...)
			expect(t, r, tt.status, tt.code)
		})
	}
}
func TestLayers(t *testing.T) {
	tests := []struct {
		name, cmd    string
		lower, upper []item
		status       Status
		code         string
	}{
		{"hard link survives target replacement", "/alias", []item{file("target", elf(62, "")), hard("alias", "target")}, []item{file("target", elf(183, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"forward hard link", "/alias", nil, []item{hard("alias", "target"), file("target", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"dangling hardlink", "/alias", nil, []item{hard("alias", "target")}, Unknown, "INSPECTION_INCOMPLETE"},
		{"whiteout", "/app", []item{file("app", elf(62, ""))}, []item{regular(".wh.app", nil, 0644)}, Fail, "STARTUP_MISSING"},
		{"whiteout only earlier layer", "/app", []item{file("app", elf(183, ""))}, []item{file("app", elf(62, "")), regular(".wh.app", nil, 0644)}, Pass, "STARTUP_CHAIN_MATCH"},
		{"opaque directory", "/dir/old", []item{file("dir/old", elf(62, ""))}, []item{file("dir/new", elf(62, "")), regular("dir/.wh..wh..opq", nil, 0644)}, Fail, "STARTUP_MISSING"},
		{"opaque current layer preserved", "/dir/new", []item{file("dir/old", elf(62, ""))}, []item{file("dir/new", elf(62, "")), regular("dir/.wh..wh..opq", nil, 0644)}, Pass, "STARTUP_CHAIN_MATCH"},
		{"relative parent symlink on write", "/bin/app", []item{link("bin", "usr/bin"), file("usr/bin/old", elf(62, ""))}, []item{file("bin/app", elf(62, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"symlink replaced not target", "/other", []item{file("other", elf(62, "")), link("app", "other")}, []item{file("app", elf(183, ""))}, Pass, "STARTUP_CHAIN_MATCH"},
		{"directory replaced", "/dir/old", []item{file("dir/old", elf(62, ""))}, []item{file("dir", elf(62, ""))}, Fail, "NOT_DIRECTORY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.addImage("amd64", "amd64", cfg(tt.cmd), []types.MediaType{types.OCIUncompressedLayer, types.OCILayerZStd}, tarBytes(t, tt.lower...), tarBytes(t, tt.upper...))
			r := Scan(context.Background(), "", f.finish(), DefaultOptions())
			expect(t, r.Results[0], tt.status, tt.code)
		})
	}
}
func TestMultiPlatformAndExit(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	f.addImage("arm64", "arm64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	attestation := f.blob([]byte(`{"schemaVersion":2}`), types.OCIManifestSchema1)
	attestation.Platform = &v1.Platform{OS: "unknown", Architecture: "unknown"}
	attestation.Annotations = map[string]string{"vnd.docker.reference.type": "attestation-manifest"}
	f.manifests = append(f.manifests, attestation)
	dir := f.finish()
	r := Scan(context.Background(), "", dir, DefaultOptions())
	if r.ExitCode() != 1 || len(r.Results) != 3 {
		t.Fatalf("%+v", r)
	}
	expect(t, r.Results[0], Pass, "STARTUP_CHAIN_MATCH")
	expect(t, r.Results[1], Fail, "ARCH_MISMATCH")
	if r.Results[2].Status != Skipped {
		t.Fatal(r.Results[2])
	}
	o := DefaultOptions()
	o.Platform = "linux/amd64"
	r = Scan(context.Background(), "", dir, o)
	if r.ExitCode() != 0 {
		t.Fatalf("%+v", r)
	}
}
func TestLimitsAndInvalidMetadata(t *testing.T) {
	f := newFixture(t)
	d := f.addImage("amd64", "arm64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	_ = d
	r := Scan(context.Background(), "", f.finish(), DefaultOptions())
	expect(t, r.Results[0], Fail, "CONFIG_PLATFORM_MISMATCH")
	for _, tt := range []struct {
		name string
		set  func(*Options)
	}{{"compressed", func(o *Options) { o.MaxCompressed = 10 }}, {"uncompressed", func(o *Options) { o.MaxUncompressed = 500 }}, {"entries", func(o *Options) { o.MaxEntries = 1 }}} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, "")), file("other", elf(62, ""))))
			o := DefaultOptions()
			tt.set(&o)
			r := Scan(context.Background(), "", f.finish(), o)
			expect(t, r.Results[0], Unknown, "INSPECTION_INCOMPLETE")
		})
	}
}
func TestCorruptBlob(t *testing.T) {
	f := newFixture(t)
	d := f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	raw, _ := os.ReadFile(filepath.Join(f.dir, "blobs", "sha256", d.Digest.Hex))
	var m v1.Manifest
	if e := json.Unmarshal(raw, &m); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(f.dir, "blobs", "sha256", m.Layers[0].Digest.Hex)
	b, _ := os.ReadFile(p)
	b[len(b)/2] ^= 1
	if e := os.WriteFile(p, b, 0644); e != nil {
		t.Fatal(e)
	}
	r := Scan(context.Background(), "", f.finish(), DefaultOptions())
	expect(t, r.Results[0], Unknown, "INSPECTION_INCOMPLETE")
}
func TestCommandPrecedence(t *testing.T) {
	c := cfg("/bad")
	c.Entrypoint = []string{"/good"}
	items := []item{file("good", elf(62, ""))}
	expect(t, scanFixture(t, c, "amd64", DefaultOptions(), items...), Pass, "STARTUP_CHAIN_MATCH")
	o := DefaultOptions()
	o.Command = "/bad"
	expect(t, scanFixture(t, c, "amd64", o, items...), Fail, "STARTUP_MISSING")
}
func TestELFHeaderBounds(t *testing.T) {
	b := elf(62, "")
	binary.LittleEndian.PutUint64(b[32:], 9999999)
	x := inspectHeader(b, int64(len(b)))
	if x.problem == "" {
		t.Fatal("expected program header bounds error")
	}
	b = elf(183, "")
	binary.LittleEndian.PutUint64(b[32:], 100000)
	x = inspectHeader(b, 200000)
	if !x.uncertain {
		t.Fatal("expected out-of-prefix inconclusive")
	}
	for i := 0; i < 64; i++ {
		_ = inspectHeader(elf(62, "")[:i], int64(i))
	}
}
func TestRegistryReadOnlyAuth(t *testing.T) {
	f := newFixture(t)
	d := f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	indexPath := f.finish()
	idx, _ := os.ReadFile(filepath.Join(indexPath, "index.json"))
	var writes atomic.Int32
	var authed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			writes.Add(1)
			w.WriteHeader(405)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != "fixture-user" || p != "fixture-pass" {
			w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
			w.WriteHeader(401)
			return
		}
		authed.Add(1)
		if r.URL.Path == "/v2/" {
			w.WriteHeader(200)
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		last := parts[len(parts)-1]
		if last == "latest" {
			h, _, _ := v1.SHA256(bytes.NewReader(idx))
			w.Header().Set("Docker-Content-Digest", h.String())
			w.Header().Set("Content-Type", string(types.OCIImageIndex))
			w.Header().Set("Content-Length", fmt.Sprint(len(idx)))
			if r.Method != "HEAD" {
				_, _ = w.Write(idx)
			}
			return
		}
		if !strings.HasPrefix(last, "sha256:") {
			w.WriteHeader(404)
			return
		}
		b, e := os.ReadFile(filepath.Join(f.dir, "blobs", "sha256", strings.TrimPrefix(last, "sha256:")))
		if e != nil {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Docker-Content-Digest", last)
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		if last == d.Digest.String() {
			w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		if r.Method != "HEAD" {
			_, _ = w.Write(b)
		}
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	configDir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("fixture-user:fixture-pass"))
	b, _ := json.Marshal(map[string]any{"auths": map[string]any{host: map[string]string{"auth": auth}}})
	if e := os.WriteFile(filepath.Join(configDir, "config.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("DOCKER_CONFIG", configDir)
	r := Scan(context.Background(), host+"/fixture/image:latest", "", DefaultOptions())
	if r.Status != Pass || authed.Load() == 0 || writes.Load() != 0 {
		t.Fatalf("report %+v; authed=%d writes=%d", r, authed.Load(), writes.Load())
	}
}

func TestConservativeResults(t *testing.T) {
	t.Run("PATH unspecified", func(t *testing.T) {
		c := v1.Config{Cmd: []string{"app"}}
		expect(t, scanFixture(t, c, "amd64", DefaultOptions(), file("usr/bin/app", elf(62, ""))), Unknown, "PATH_UNSPECIFIED")
	})
	t.Run("no startup", func(t *testing.T) {
		expect(t, scanFixture(t, v1.Config{}, "amd64", DefaultOptions()), Unknown, "NO_STARTUP")
	})
	t.Run("no supported platform", func(t *testing.T) {
		f := newFixture(t)
		f.addImage("arm64", "arm64", cfg("/app"), nil, tarBytes(t, file("app", elf(183, ""))))
		o := DefaultOptions()
		o.Platform = "linux/amd64"
		r := Scan(context.Background(), "", f.finish(), o)
		if r.ExitCode() != 2 {
			t.Fatal(r)
		}
	})
	t.Run("traversing archive path", func(t *testing.T) {
		expect(t, scanFixture(t, cfg("/app"), "amd64", DefaultOptions(), file("../app", elf(62, ""))), Unknown, "INSPECTION_INCOMPLETE")
	})
	t.Run("unknown platform without attestation", func(t *testing.T) {
		f := newFixture(t)
		f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
		d := f.blob([]byte("{}"), types.OCIManifestSchema1)
		d.Platform = &v1.Platform{OS: "unknown", Architecture: "unknown"}
		f.manifests = append(f.manifests, d)
		r := Scan(context.Background(), "", f.finish(), DefaultOptions())
		if r.ExitCode() != 2 {
			t.Fatal(r)
		}
	})
	t.Run("nested index", func(t *testing.T) {
		f := newFixture(t)
		d := f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
		n := f.jblob(v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{d}}, types.OCIImageIndex)
		f.manifests = []v1.Descriptor{n}
		r := Scan(context.Background(), "", f.finish(), DefaultOptions())
		if r.ExitCode() != 0 {
			t.Fatal(r)
		}
	})
	t.Run("metadata work budget", func(t *testing.T) {
		fs := newFS(100)
		fs.nodes["/d"] = &node{kind: tar.TypeDir}
		fs.nodes["/d/x"] = &node{kind: tar.TypeReg}
		fs.workLeft = 1
		if err := fs.remove("/d", true, ""); err == nil {
			t.Fatal("unbounded metadata removal")
		}
	})
}
func FuzzInspectHeader(f *testing.F) {
	f.Add(elf(62, "/lib/ld.so"))
	f.Add([]byte("#!/bin/sh\n"))
	f.Add([]byte{0x7f, 'E', 'L', 'F'})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > headerLimit {
			return
		}
		_ = inspectHeader(b, int64(len(b)))
	})
}

func TestIncompletePlatformMetadataCannotPass(t *testing.T) {
	tests := []struct {
		name     string
		arch     string
		platform *v1.Platform
		wantCode string
	}{
		{"descriptor omits architecture", "arm64", &v1.Platform{OS: "linux"}, "INCOMPLETE_PLATFORM_METADATA"},
		{"descriptor omits OS", "arm64", &v1.Platform{Architecture: "arm64"}, "INCOMPLETE_PLATFORM_METADATA"},
		{"empty platform object", "arm64", &v1.Platform{}, "INCOMPLETE_PLATFORM_METADATA"},
		{"descriptor has unknown architecture", "arm64", &v1.Platform{OS: "linux", Architecture: "unknown"}, "INCOMPLETE_PLATFORM_METADATA"},
		{"configuration omits architecture", "", nil, "INCOMPLETE_PLATFORM_METADATA"},
		{"configuration unknown architecture", "unknown", nil, "INCOMPLETE_PLATFORM_METADATA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
			f.addImage(tt.arch, "arm64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
			f.manifests[1].Platform = tt.platform
			r := Scan(context.Background(), "", f.finish(), DefaultOptions())
			if r.ExitCode() != 2 || len(r.Results) != 2 || r.Results[0].Status != Pass {
				t.Fatalf("incomplete child alongside valid image must be inconclusive, got %+v", r)
			}
			expect(t, r.Results[1], Unknown, tt.wantCode)
		})
	}
	t.Run("nil descriptor platform uses valid config", func(t *testing.T) {
		f := newFixture(t)
		f.addImage("arm64", "arm64", cfg("/app"), nil, tarBytes(t, file("app", elf(183, ""))))
		f.manifests[0].Platform = nil
		r := Scan(context.Background(), "", f.finish(), DefaultOptions())
		if r.ExitCode() != 0 {
			t.Fatalf("omitted optional platform with valid config: %+v", r)
		}
	})
	t.Run("empty nested index cannot vanish", func(t *testing.T) {
		f := newFixture(t)
		f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
		d := f.jblob(v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{}}, types.OCIImageIndex)
		f.manifests = append(f.manifests, d)
		r := Scan(context.Background(), "", f.finish(), DefaultOptions())
		if r.ExitCode() != 2 || len(r.Results) != 2 {
			t.Fatalf("empty nested index must be inconclusive: %+v", r)
		}
		expect(t, r.Results[1], Unknown, "EMPTY_INDEX")
	})
}
