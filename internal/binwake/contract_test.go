package binwake

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func codePresent(r Result, c string) bool {
	for _, f := range r.Findings {
		if f.Code == c {
			return true
		}
	}
	return false
}
func TestScopedObjects(t *testing.T) {
	o := DefaultOptions()
	o.Scope = "/app"
	o.ArchiveStrict = true
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, e := z.Create("lib/native.so")
	if e != nil {
		t.Fatal(e)
	}
	w.Write(elf(183, ""))
	z.Close()
	r := scanFixture(t, cfg("/start"), "amd64", o, file("start", elf(62, "")), regular("app/node.node", elf(62, ""), 0644), regular("app/libs.jar", b.Bytes(), 0644))
	if r.Status != Fail || !codePresent(r, "SCOPE_ARCH_MISMATCH") {
		t.Fatalf("%+v", r)
	}
	r = scanFixture(t, cfg("/start"), "amd64", o, file("start", elf(62, "")), regular("app/native.so", elf(62, ""), 0644))
	if r.Status != Pass || !codePresent(r, "SCOPE_ARCHITECTURE_MATCH") {
		t.Fatalf("%+v", r)
	}
	r = scanFixture(t, cfg("/start"), "amd64", o, file("start", elf(62, "")), regular("app/bad.jar", []byte("not zip"), 0644))
	if r.Status != Unknown || !codePresent(r, "SCOPE_ARCHIVE_INCOMPLETE") {
		t.Fatalf("%+v", r)
	}
}
func TestDeploymentContext(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/missing"), nil, tarBytes(t, file("worker", elf(62, ""))))
	layout := f.finish()
	o := DefaultOptions()
	base := Scan(context.Background(), "", layout, o)
	manifest := func(extra string) []byte {
		return []byte(`{"kind":"Deployment","spec":{"template":{"spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"name":"worker","image":"example.invalid/app@` + base.RootDigest + `","command":["/worker"],"securityContext":{"runAsUser":2000,"runAsGroup":2000}` + extra + `}]}}}}`)
	}
	d, e := ParseDeployment(manifest(""), "worker")
	if e != nil {
		t.Fatal(e)
	}
	o.Deployment = d
	report := Scan(context.Background(), "", layout, o)
	if report.Status != Pass || report.ContractHash != d.Hash || !codePresent(report.Results[0], "LAUNCH_MODE_BITS_MATCH") {
		t.Fatalf("%+v", report)
	}
	d, e = ParseDeployment(manifest(`,"volumeMounts":[{"mountPath":"/worker"}]`), "worker")
	if e != nil {
		t.Fatal(e)
	}
	o.Deployment = d
	report = Scan(context.Background(), "", layout, o)
	if report.Status != Unknown || !codePresent(report.Results[0], "DEPLOYMENT_MOUNT_SHADOWS_STARTUP") {
		t.Fatalf("%+v", report)
	}
	d, e = ParseDeployment(manifest(`,"env":[{"name":"PATH","valueFrom":{"secretKeyRef":{"name":"x","key":"y"}}}]`), "worker")
	if e != nil {
		t.Fatal(e)
	}
	o.Deployment = d
	if got := Scan(context.Background(), "", layout, o); got.Status != Unknown {
		t.Fatalf("%+v", got)
	}
}
func TestModeBits(t *testing.T) {
	o := DefaultOptions()
	o.Permissions = true
	c := cfg("/app")
	c.User = "2000:2000"
	got := scanFixture(t, c, "amd64", o, regular("app", elf(62, ""), 0700))
	if got.Status != Unknown || !codePresent(got, "PERMISSION_ACCESS_UNVERIFIED") {
		t.Fatalf("%+v", got)
	}
	c.User = "root"
	got = scanFixture(t, c, "amd64", o, file("app", elf(62, "")))
	if got.Status != Unknown {
		t.Fatalf("%+v", got)
	}
	c.User = "2000:2000"
	got = scanFixture(t, c, "amd64", o, item{name: ".", kind: tar.TypeDir, mode: 0700}, file("app", elf(62, "")))
	if got.Status != Unknown {
		t.Fatalf("%+v", got)
	}
}
func TestComparisonAndAttestation(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	a := Scan(context.Background(), "", f.finish(), o)
	a.ToolVersion = "v3.0.0"
	f = newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(183, ""))))
	b := Scan(context.Background(), "", f.finish(), o)
	b.ToolVersion = a.ToolVersion
	c := Compare(a, b)
	if c.Status != Fail || len(c.Changes) < 2 {
		t.Fatalf("%+v", c)
	}
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	env, e := SignReport(a, a.ToolVersion, priv)
	if e != nil {
		t.Fatal(e)
	}
	p := VerificationPolicy{Digest: a.RootDigest, PolicyHash: a.PolicyHash, Platforms: []string{"linux/amd64"}, Checks: []string{"dependencies"}}
	if _, e = VerifyReport(env, pub, p); e != nil {
		t.Fatal(e)
	}
	p.Checks = []string{"symbol-availability"}
	if _, e = VerifyReport(env, pub, p); e == nil {
		t.Fatal("accepted absent check")
	}
	p.Checks = []string{"dependencies"}
	env.Payload[0] ^= 1
	if _, e = VerifyReport(env, pub, p); e == nil {
		t.Fatal("accepted tampered attestation")
	}
	b.ToolVersion = a.ToolVersion
	if _, e = SignReport(b, b.ToolVersion, priv); e == nil {
		t.Fatal("signed failure")
	}
	var buf bytes.Buffer
	if e = WriteSARIF(&buf, b); e != nil || !json.Valid(buf.Bytes()) || !strings.Contains(buf.String(), "ARCH_MISMATCH") {
		t.Fatalf("%v %s", e, buf.String())
	}
	buf.Reset()
	if e = WriteJUnit(&buf, b); e != nil || !strings.Contains(buf.String(), `failures="1"`) {
		t.Fatalf("%v %s", e, buf.String())
	}
}
func TestParallelCache(t *testing.T) {
	f := newFixture(t)
	common := tarBytes(t, regular("README", []byte("same"), 0644))
	f.addImage("amd64", "amd64", cfg("/app"), nil, common, tarBytes(t, file("app", elf(62, ""))))
	f.addImage("arm64", "arm64", cfg("/app"), nil, common, tarBytes(t, file("app", elf(183, ""))))
	p := f.finish()
	o := DefaultOptions()
	o.Cache = NewLayerCache(4 << 20)
	a := Scan(context.Background(), "", p, o)
	h, _ := o.Cache.Stats()
	if a.Status != Pass || h == 0 {
		t.Fatalf("%+v cache hits %d", a, h)
	}
	o.Parallel = 2
	b := Scan(context.Background(), "", p, o)
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if !bytes.Equal(x, y) {
		t.Fatalf("serial/parallel report differs\n%s\n%s", x, y)
	}
	o.MaxUncompressed = 1
	bad := Scan(context.Background(), "", p, o)
	if bad.Status != Unknown {
		t.Fatalf("cached layer bypassed budget: %+v", bad)
	}
}
func TestABIStaticCPU(t *testing.T) {
	b := elf(62, "")
	bo := binary.LittleEndian
	bo.PutUint16(b[56:], 2)
	bo.PutUint32(b[120:], 0x6474e553)
	bo.PutUint64(b[128:], 256)
	bo.PutUint64(b[152:], 32)
	bo.PutUint32(b[256:], 4)
	bo.PutUint32(b[260:], 16)
	bo.PutUint32(b[264:], 5)
	copy(b[268:], "GNU\x00")
	bo.PutUint32(b[272:], 0xc0008002)
	bo.PutUint32(b[276:], 4)
	bo.PutUint32(b[280:], 4)
	o := DefaultOptions()
	o.Dependencies = true
	o.ABI = true
	r := scanFixture(t, cfg("/app"), "amd64", o, file("app", b))
	if r.Status != Unknown || !codePresent(r, "CPU_TARGET_UNSPECIFIED") {
		t.Fatalf("%+v", r)
	}
	o.AMD64Level = 2
	r = scanFixture(t, cfg("/app"), "amd64", o, file("app", b))
	if r.Status != Fail || !codePresent(r, "CPU_ISA_MISMATCH") {
		t.Fatalf("%+v", r)
	}
	o.AMD64Level = 3
	r = scanFixture(t, cfg("/app"), "amd64", o, file("app", b))
	if r.Status != Pass {
		t.Fatalf("%+v", r)
	}
}
func FuzzInspectABI(f *testing.F) {
	f.Add(elf(62, ""))
	f.Add(dynamicELF(62, glibcLoader, false, []string{"libx.so"}, "", ""))
	f.Add([]byte{0x7f, 'E', 'L', 'F'})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		d := inspectDynamic(b, int64(len(b)))
		_ = inspectABI(b, int64(len(b)), d)
	})
}
func FuzzArchive(f *testing.F) {
	f.Add([]byte("PK"))
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("lib.so")
	w.Write(elf(62, ""))
	z.Close()
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = inspectArchive(b, int64(len(b)))
	})
}

func TestRenderedYAMLAndStrictPermissions(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, regular("app", elf(62, ""), 0700)))
	dir := f.finish()
	opts := DefaultOptions()
	r := Scan(context.Background(), "", dir, opts)
	body := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ignored\n---\napiVersion: v1\nkind: Pod\nspec:\n  nodeSelector:\n    kubernetes.io/arch: amd64\n  securityContext:\n    supplementalGroupsPolicy: Strict\n    runAsUser: 2000\n    runAsGroup: 2000\n  containers:\n  - name: main\n    image: example.invalid/app@" + r.RootDigest + "\n    securityContext:\n      allowPrivilegeEscalation: false\n      capabilities:\n        drop: [ALL]\n")
	d, e := ParseDeployment(body, "main")
	if e != nil {
		t.Fatal(e)
	}
	opts.Deployment = d
	got := Scan(context.Background(), "", dir, opts)
	if got.Status != Fail || !codePresent(got.Results[0], "PERMISSION_MODE_DENIED") {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []string{"kind: Pod\nkind: Pod\n", "kind: &a Pod\nother: *a\n", "kind: Pod\nKIND: Pod\n"} {
		if _, e = ParseDeployment([]byte(bad), "main"); e == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
func TestFatArchiveInconclusiveByDefault(t *testing.T) {
	o := DefaultOptions()
	o.Scope = "/opt"
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("lib/arm64.so")
	w.Write(elf(183, ""))
	z.Close()
	r := scanFixture(t, cfg("/app"), "amd64", o, file("app", elf(62, "")), regular("opt/fat.jar", b.Bytes(), 0644))
	if r.Status != Unknown || !codePresent(r, "SCOPE_ARCH_MISMATCH") {
		t.Fatalf("%+v", r)
	}
}
func TestAdmissionPolicy(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	o := DefaultOptions()
	o.Dependencies = true
	r := Scan(context.Background(), "", f.finish(), o)
	r.ToolVersion = "v3.0.0"
	pub, priv, _ := ed25519.GenerateKey(nil)
	env, e := SignReport(r, r.ToolVersion, priv)
	if e != nil {
		t.Fatal(e)
	}
	p := AdmissionPolicy{Mode: "image", PolicyHash: r.PolicyHash, Platforms: []string{"linux/amd64"}, Checks: []string{"dependencies"}, Attestations: map[string]Envelope{r.RootDigest: env}}
	if e = ValidateAdmissionPolicy(p, pub); e != nil {
		t.Fatal(e)
	}
	review := func(arch, image, extra string) AdmissionReview {
		var req AdmissionReview
		raw := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"fixture","operation":"CREATE","resource":{"group":"","version":"v1","resource":"pods"},"object":{"kind":"Pod","spec":{"nodeSelector":{"kubernetes.io/arch":"` + arch + `"},"containers":[{"image":"` + image + `"}]` + extra + `}}}}`
		if e := json.Unmarshal([]byte(raw), &req); e != nil {
			t.Fatal(e)
		}
		return req
	}
	img := "fixture.invalid/app@" + r.RootDigest
	if x := EvaluateAdmission(review("amd64", img, ""), p, pub); !x.Response.Allowed || x.Response.UID != "fixture" {
		t.Fatalf("%+v", x)
	}
	for _, x := range []AdmissionReview{review("", img, ""), review("arm64", img, ""), review("amd64", "fixture:latest", ""), review("amd64", img, `,"initContainers":[{"image":"fixture:latest"}]`), review("amd64", img, `,"ephemeralContainers":[{"image":"fixture:latest"}]`)} {
		if x := EvaluateAdmission(x, p, pub); x.Response.Allowed {
			t.Fatal("admitted unsupported Pod")
		}
	}
}
func FuzzDeployment(f *testing.F) {
	f.Add([]byte("kind: Pod\nspec:\n  containers: []"))
	f.Add([]byte(`{"kind":"Pod","spec":{"containers":[{"name":"app","image":"repo:tag"}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			t.Skip()
		}
		_, _ = ParseDeployment(b, "app")
	})
}
func BenchmarkVerifiedLayerCache(b *testing.B) {
	fixture := newFixture(b)
	var payload bytes.Buffer
	for i := 0; i < 200; i++ {
		payload.WriteString(strings.Repeat("cache-fixture-", 1000))
	}
	base := tarBytes(b, regular("data", payload.Bytes(), 0644))
	fixture.addImage("amd64", "amd64", cfg("/app"), nil, base, tarBytes(b, file("app", elf(62, ""))))
	dir := fixture.finish()
	for _, warm := range []bool{false, true} {
		name := "cold"
		if warm {
			name = "warm"
		}
		b.Run(name, func(b *testing.B) {
			o := DefaultOptions()
			if warm {
				o.Cache = NewLayerCache(64 << 20)
				if r := Scan(context.Background(), "", dir, o); r.Status != Pass {
					b.Fatal(r)
				}
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if r := Scan(context.Background(), "", dir, o); r.Status != Pass {
					b.Fatal(r)
				}
			}
		})
	}
}

func TestPermissionSymlinkTraversal(t *testing.T) {
	o := DefaultOptions()
	o.Permissions = true
	c := cfg("/alias/app")
	c.User = "2000:2000"
	// A publicly traversable alias is usable; an otherwise hidden alias prefix
	// remains inconclusive even when the physical target is executable.
	good := scanFixture(t, c, "amd64", o, item{name: "alias", kind: tar.TypeDir, mode: 0755}, link("alias/app", "/target"), file("target", elf(62, "")))
	if good.Status != Pass {
		t.Fatalf("%+v", good)
	}
	bad := scanFixture(t, c, "amd64", o, item{name: "alias", kind: tar.TypeDir, mode: 0700}, link("alias/app", "/target"), file("target", elf(62, "")))
	if bad.Status != Unknown || !codePresent(bad, "PERMISSION_TRAVERSAL_UNVERIFIED") {
		t.Fatalf("%+v", bad)
	}
}

func TestWhiteoutRegressionEvidence(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	f := newFixture(t)
	base := tarBytes(t, file("app", dynamicELF(62, glibcLoader, false, []string{"/lib/liba.so"}, "", "")), file(strings.TrimPrefix(glibcLoader, "/"), elf(62, "")), regular("lib/liba.so", dynamicELF(62, "", true, nil, "", ""), 0644))
	f.addImage("amd64", "amd64", cfg("/app"), nil, base, tarBytes(t, regular("lib/.wh.liba.so", nil, 0644)))
	r := Scan(context.Background(), "", f.finish(), o).Results[0]
	if r.Status != Fail || r.Findings[0].Target != "/lib/liba.so" || !validDigest(r.Findings[0].EvidenceLayer) {
		t.Fatalf("%+v", r)
	}
}

func TestDeclaredPluginContract(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	o.Plugins = "/opt/native.so"
	o.PluginLoader = glibcLoader
	common := []item{file("app", elf(62, "")), file(strings.TrimPrefix(glibcLoader, "/"), elf(62, "")), regular("opt/native.so", dynamicELF(62, "", true, []string{"/lib/liba.so"}, "", ""), 0644)}
	got := scanFixture(t, cfg("/app"), "amd64", o, common...)
	if got.Status != Fail || !codePresent(got, "LIBRARY_MISSING") {
		t.Fatalf("%+v", got)
	}
	good := append(common, regular("lib/liba.so", dynamicELF(62, "", true, nil, "", ""), 0644))
	got = scanFixture(t, cfg("/app"), "amd64", o, good...)
	if got.Status != Pass || !codePresent(got, "DECLARED_PLUGIN_DEPENDENCIES_MATCH") {
		t.Fatalf("%+v", got)
	}
}
