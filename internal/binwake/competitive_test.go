package binwake

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func assertion(kind, target, value string) ImageAssertion {
	return ImageAssertion{Kind: kind, Target: target, Value: &value}
}
func TestImageAssertionsAndAccounting(t *testing.T) {
	f := newFixture(t)
	secret := "do-not-print-this-value"
	config := v1.Config{Entrypoint: []string{"/app"}, Env: []string{"APP_MODE=" + secret}, Labels: map[string]string{"source": "fixture"}, ExposedPorts: map[string]struct{}{"8080/tcp": {}}, WorkingDir: "/", User: "1000"}
	large := bytes.Repeat([]byte("x"), 100<<10)
	upper := []byte("new")
	base := tarBytes(t, file("app", elf(62, "")), regular("data", large, 0640), hard("retained", "data"), regular("gone", []byte("deleted"), 0600), regular("opaque/file", []byte("hidden"), 0600))
	top := tarBytes(t, regular("data", upper, 0644), regular(".wh.gone", nil, 0600), regular("opaque/.wh..wh..opq", nil, 0600), link("alias", "/data"))
	f.addImage("amd64", "amd64", config, nil, base, top)
	dir := f.finish()
	ctx := context.Background()
	o := DefaultOptions()
	o.Cache = NewLayerCache(64 << 20)
	baseline := Scan(ctx, "", dir, o)
	if baseline.Status != Pass {
		t.Fatalf("%+v", baseline)
	}
	rules := []ImageAssertion{
		assertion("file-sha256", "/retained", shaBytes(large)), assertion("file-sha256", "/alias", shaBytes(upper)),
		assertion("path-mode", "/retained", "0640"), assertion("path-uid", "/retained", "0"), assertion("path-gid", "/retained", "0"),
		assertion("path-type", "/alias", "symlink"), assertion("path-link", "/alias", "/data"),
		{Kind: "path-absent", Target: "/gone"}, {Kind: "path-absent", Target: "/opaque/file"}, {Kind: "path-exists", Target: "/app"},
		assertion("env-equals", "APP_MODE", secret), assertion("label-equals", "source", "fixture"), assertion("working-dir", "", "/"),
		assertion("user", "", "1000"), assertion("entrypoint", "", `["/app"]`), assertion("cmd", "", `[]`), {Kind: "port-present", Target: "8080/tcp"},
	}
	limit := int64(13) // only deleted and opaque regular-file payloads, not the hardlink-retained file
	o.Assertions = rules
	o.MaxDiscardedPayloadBytes = &limit
	r := Scan(ctx, "", dir, o)
	if r.Status != Pass || r.PolicyHash == baseline.PolicyHash {
		t.Fatalf("%+v", r)
	}
	a := r.Results[0].LayerAccounting
	if a == nil || a.DiscardedPayloadBytes != 13 || a.VisiblePayloadBytes != int64(len(large)+len(upper)+512) || len(a.Layers) != 2 || a.Layers[0].VisiblePayloadBytes != int64(len(large)+512) {
		t.Fatalf("%+v", a)
	}
	raw, _ := json.Marshal(r)
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("assertion value leaked")
	}
	limit = 12
	o.Assertions = append(rules, assertion("env-equals", "APP_MODE", "wrong"))
	bad := Scan(ctx, "", dir, o)
	if bad.Status != Fail || bad.PolicyHash == r.PolicyHash {
		t.Fatalf("%+v", bad)
	}
	raw, _ = json.Marshal(bad)
	if !bytes.Contains(raw, []byte("LAYER_PAYLOAD_BUDGET_EXCEEDED")) || !bytes.Contains(raw, []byte("IMAGE_ASSERTION_MISMATCH")) || bytes.Contains(raw, []byte(secret)) {
		t.Fatal(string(raw))
	}
}
func TestAccountingRepeatedLayerAndCache(t *testing.T) {
	f := newFixture(t)
	layer := tarBytes(t, file("app", elf(62, "")), regular("x", []byte("abc"), 0644))
	f.addImage("amd64", "amd64", v1.Config{Entrypoint: []string{"/app"}}, nil, layer, layer)
	o := DefaultOptions()
	o.Cache = NewLayerCache(64 << 20)
	limit := int64(515)
	o.MaxDiscardedPayloadBytes = &limit
	r := Scan(context.Background(), "", f.finish(), o)
	if r.Status != Pass || r.Results[0].LayerAccounting.DiscardedPayloadBytes != 515 {
		t.Fatalf("%+v", r)
	}
}
func TestAssertionUnknownAndInvalid(t *testing.T) {
	f := newFS(10)
	f.nodes["/loop"] = &node{kind: tar.TypeSymlink, link: "/loop"}
	cfg := &v1.ConfigFile{Config: v1.Config{Env: []string{"X=a", "X=b"}}}
	for _, a := range []ImageAssertion{{Kind: "path-absent", Target: "/loop/x"}, assertion("file-sha256", "/loop", shaBytes(nil)), assertion("env-equals", "X", "a")} {
		if s := f.assertOne(cfg, a); s != Unknown {
			t.Fatalf("%+v: %s", a, s)
		}
	}
	for _, a := range []ImageAssertion{{Kind: "nope"}, {Kind: "path-absent", Target: "/../x"}, assertion("file-sha256", "/x", "bad"), assertion("path-mode", "/x", "9999"), assertion("cmd", "", "null")} {
		o := DefaultOptions()
		o.Assertions = []ImageAssertion{a}
		if o.Validate() == nil {
			t.Fatalf("accepted %+v", a)
		}
	}
}

func archiveFixture(t *testing.T, dir string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "image.tar")
	out, e := os.Create(name)
	if e != nil {
		t.Fatal(e)
	}
	w := tar.NewWriter(out)
	e = filepath.WalkDir(dir, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(dir, p)
		if e != nil {
			return e
		}
		b, e := os.ReadFile(p)
		if e != nil {
			return e
		}
		if e = w.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg}); e != nil {
			return e
		}
		_, e = w.Write(b)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	if e = out.Close(); e != nil {
		t.Fatal(e)
	}
	return name
}
func TestOCIArchiveParityAndAdversarial(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", v1.Config{Entrypoint: []string{"/app"}}, nil, tarBytes(t, file("app", elf(62, ""))))
	dir := f.finish()
	archive := archiveFixture(t, dir)
	o := DefaultOptions()
	ctx := context.Background()
	a, b := Scan(ctx, "", dir, o), ScanArchive(ctx, archive, 8<<20, o)
	if b.Status != Pass || a.RootDigest != b.RootDigest || a.PolicyHash != b.PolicyHash || !strings.HasPrefix(b.Image, "oci-archive:") {
		t.Fatalf("%+v %+v", a, b)
	}
	if r := ScanArchive(ctx, archive, 100, o); r.Status != Unknown {
		t.Fatalf("%+v", r)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if r := ScanArchive(canceled, archive, 8<<20, o); r.Status != Unknown {
		t.Fatalf("%+v", r)
	}
	for _, items := range [][]item{
		{file("../escape", []byte("bad"))}, {file("/index.json", nil)}, {link("index.json", "/etc/passwd")},
		{file("index.json", nil), file("./index.json", nil)}, {file("blobs/sha256/nothex", nil)},
	} {
		d := t.TempDir()
		if e := stageOCI(ctx, bytes.NewReader(tarBytes(t, items...)), d, 1<<20, 1<<20); e == nil {
			t.Fatalf("accepted %+v", items)
		}
	}
	raw, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, 'x')
	if e = stageOCI(ctx, bytes.NewReader(raw), t.TempDir(), 8<<20, 8<<20); e == nil {
		t.Fatal("accepted appended data")
	}
}
func TestCycloneDXInventory(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", v1.Config{Entrypoint: []string{"/app"}}, nil, tarBytes(t, file("app", elf(62, ""))))
	r := Scan(context.Background(), "", f.finish(), DefaultOptions())
	var a, b bytes.Buffer
	if e := WriteCycloneDX(&a, r); e != nil {
		t.Fatal(e)
	}
	if e := WriteCycloneDX(&b, r); e != nil || a.String() != b.String() {
		t.Fatal("nondeterministic inventory")
	}
	var doc map[string]any
	if e := json.Unmarshal(a.Bytes(), &doc); e != nil {
		t.Fatal(e)
	}
	if doc["bomFormat"] != "CycloneDX" || !strings.Contains(a.String(), `"aggregate": "incomplete"`) || !strings.Contains(a.String(), r.Results[0].Chain[0].SHA256[7:]) {
		t.Fatal(a.String())
	}
	if e := WriteCycloneDX(io.Discard, Report{}); e != nil {
		t.Fatal(e)
	}
}
func FuzzOCIArchive(f *testing.F) {
	f.Add([]byte("invalid tar"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			return
		}
		_ = stageOCI(context.Background(), bytes.NewReader(b), t.TempDir(), 1<<20, 1<<20)
	})
}
