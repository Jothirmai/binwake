package binwake

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestDeploymentBoundAdmission(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	dir := f.finish()
	o := DefaultOptions()
	o.Dependencies = true
	o.Platform = "linux/amd64"
	o.RequirePlatforms = o.Platform
	base := Scan(context.Background(), "", dir, o)
	image := "example.invalid/work@" + base.RootDigest
	pod := fmt.Sprintf(`{"kind":"Pod","spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"name":"worker","image":%q,"env":[{"name":"BINARY","value":"/app"}],"command":["$(BINARY)"]}],"initContainers":[{"name":"init","image":%q}]}}`, image, image)
	ds, e := ParseWorkloads([]byte(pod))
	if e != nil || len(ds) != 2 {
		t.Fatalf("%+v %v", ds, e)
	}
	// JSON ordering/whitespace/metadata do not change exact normalized spec hashes.
	var obj map[string]any
	_ = json.Unmarshal([]byte(pod), &obj)
	obj["metadata"] = map[string]any{"resourceVersion": "1"}
	canonical, _ := json.MarshalIndent(obj, "", "  ")
	same, e := ParseWorkloads(canonical)
	if e != nil || same[0].Hash != ds[0].Hash {
		t.Fatal("canonical binding differs")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := AdmissionPolicy{Platforms: []string{o.Platform}, Checks: []string{"dependencies"}, Attestations: map[string]Envelope{}, TrustedKeys: map[string][]byte{keyID(pub): pub}}
	for _, d := range ds {
		opt := o
		opt.Deployment = d
		r := Scan(context.Background(), "", dir, opt)
		r.ToolVersion = "v4-test"
		if r.Status != Pass {
			t.Fatalf("%+v", r)
		}
		p.PolicyHash = r.PolicyHash
		env, e := SignReport(r, r.ToolVersion, priv)
		if e != nil {
			t.Fatal(e)
		}
		p.Attestations[d.Hash] = env
	}
	if e := ValidateAdmissionPolicy(p, nil); e != nil {
		t.Fatal(e)
	}
	review := func(body string) AdmissionReview {
		var r AdmissionReview
		e := json.Unmarshal([]byte(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"test","operation":"CREATE","resource":{"group":"","version":"v1","resource":"pods"},"object":`+body+`}}`), &r)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	if r := EvaluateAdmission(review(pod), p, nil); !r.Response.Allowed {
		t.Fatalf("%+v", r.Response)
	}
	for _, mutated := range []string{
		strings.Replace(pod, "$(BINARY)", "/missing", 1),
		strings.Replace(pod, "/app", "/other", 1),
		strings.Replace(pod, `"name":"init"`, `"name":"new-init"`, 1),
		strings.Replace(pod, `"name":"worker"`, `"name":"worker","securityContext":{"runAsUser":1000}`, 1),
		strings.Replace(pod, `"name":"worker"`, `"name":"worker","volumeMounts":[{"mountPath":"/app","name":"danger"}]`, 1),
	} {
		if r := EvaluateAdmission(review(mutated), p, nil); r.Response.Allowed {
			t.Fatal("mutated Pod admitted")
		}
	}
	// Deployment admission can require separate trusted native runtime
	// evidence for the same digest/platform in addition to each Pod contract.
	base.ToolVersion = "v4-test"
	base.Checks = append(base.Checks, "native-runtime-exit")
	base.PolicyHash = shaBytes([]byte("runtime-profile"))
	p.RuntimePolicies = map[string]string{o.Platform: base.PolicyHash}
	p.RuntimeMode = "exit"
	if r := EvaluateAdmission(review(pod), p, nil); r.Response.Allowed {
		t.Fatal("required runtime evidence missing")
	}
	runtimeEnv, e := SignReport(base, base.ToolVersion, priv)
	if e != nil {
		t.Fatal(e)
	}
	p.RuntimeAttestations = map[string]Envelope{o.Platform + "@" + base.RootDigest: runtimeEnv}
	if e = ValidateAdmissionPolicy(p, nil); e != nil {
		t.Fatal(e)
	}
	if r := EvaluateAdmission(review(pod), p, nil); !r.Response.Allowed {
		t.Fatalf("%+v", r.Response)
	}
	// Revocation applies at request time without a restart.
	p.RevokedKeys = []string{keyID(pub)}
	if r := EvaluateAdmission(review(pod), p, nil); r.Response.Allowed {
		t.Fatal("revoked key admitted")
	}
}
func TestAttestationExpiryRotation(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	r := Scan(context.Background(), "", f.finish(), DefaultOptions())
	r.ToolVersion = "v4-test"
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC()
	env, e := SignReportUntil(r, r.ToolVersion, priv, now, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	p := VerificationPolicy{Digest: r.RootDigest, PolicyHash: r.PolicyHash, Platforms: []string{"linux/amd64"}, Checks: []string{"startup"}, Now: now.Add(time.Minute), RequireExpiry: true, AllowedVersions: []string{"v4-test"}}
	if _, e = VerifyReport(env, pub, p); e != nil {
		t.Fatal(e)
	}
	p.Now = now.Add(time.Hour)
	if _, e = VerifyReport(env, pub, p); e == nil {
		t.Fatal("expired accepted")
	}
	p.Now = now.Add(time.Minute)
	p.MaxAge = time.Second
	if _, e = VerifyReport(env, pub, p); e == nil {
		t.Fatal("stale accepted")
	}
	p.MaxAge = 0
	p.AllowedVersions = []string{"other"}
	if _, e = VerifyReport(env, pub, p); e == nil {
		t.Fatal("unapproved scanner accepted")
	}
}
func TestPersistentCacheAcrossInstances(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	dir := f.finish()
	root := filepath.Join(t.TempDir(), "cache")
	o := DefaultOptions()
	run := func() (Report, int64, int64) {
		c, e := NewPersistentCache(root, 1<<20)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		o.DiskCache = c
		r := Scan(context.Background(), "", dir, o)
		h, m := c.Stats()
		return r, h, m
	}
	a, h, m := run()
	if a.Status != Pass || h != 0 || m == 0 {
		t.Fatalf("%+v %d %d", a, h, m)
	}
	b, h, m := run()
	if b.Status != Pass || h == 0 || m != 0 || a.PolicyHash != b.PolicyHash {
		t.Fatalf("%+v %d %d", b, h, m)
	}
	files, e := os.ReadDir(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range files {
		if len(file.Name()) == 64 {
			path := filepath.Join(root, file.Name())
			body, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			body[len(body)/2] ^= 0xff
			if e = os.WriteFile(path, body, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	c, _, _ := run()
	if c.Status == Pass {
		t.Fatal("tampered cache produced PASS")
	}
	d, _, _ := run()
	if d.Status != Pass {
		t.Fatalf("cache miss did not recover: %+v", d)
	}
}
func TestRegistryEvidenceRoundTrip(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	repo := strings.TrimPrefix(srv.URL, "http://") + "/fixture"
	tag, e := name.NewTag(repo + ":subject")
	if e != nil {
		t.Fatal(e)
	}
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	lay, e := layout.FromPath(f.finish())
	if e != nil {
		t.Fatal(e)
	}
	idx, e := lay.ImageIndex()
	if e != nil {
		t.Fatal(e)
	}
	if e = remote.WriteIndex(tag, idx); e != nil {
		t.Fatal(e)
	}
	o := DefaultOptions()
	r := Scan(context.Background(), tag.Name(), "", o)
	r.ToolVersion = "v4-test"
	if r.Status != Pass {
		t.Fatalf("%+v", r)
	}
	ref := repo + "@" + r.RootDigest
	pub, priv, _ := ed25519.GenerateKey(nil)
	env, e := SignReport(r, r.ToolVersion, priv)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = PublishEvidence(context.Background(), ref, env); e != nil {
		t.Fatal(e)
	}
	envs, e := DiscoverEvidence(context.Background(), ref)
	if e != nil || len(envs) != 1 {
		t.Fatalf("discover %d %v", len(envs), e)
	}
	vp := VerificationPolicy{Digest: r.RootDigest, PolicyHash: r.PolicyHash, Platforms: []string{"linux/amd64"}, Checks: []string{"startup"}, RequireExpiry: true}
	if _, e = VerifyReport(envs[0], pub, vp); e != nil {
		t.Fatal(e)
	}
	p := AdmissionPolicy{Mode: "image", PolicyHash: r.PolicyHash, Platforms: vp.Platforms, Checks: vp.Checks, RegistryRepositories: []string{repo}}
	if e = ValidateAdmissionPolicy(p, pub); e != nil {
		t.Fatal(e)
	}
	var review AdmissionReview
	_ = json.Unmarshal([]byte(fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"fixture","operation":"CREATE","resource":{"group":"","version":"v1","resource":"pods"},"object":{"kind":"Pod","spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"image":%q}]}}}}`, ref)), &review)
	if r := EvaluateAdmission(review, p, pub); !r.Response.Allowed {
		t.Fatalf("%+v", r.Response)
	}
	p.RegistryRepositories = []string{"example.invalid/fixture"}
	if r := EvaluateAdmission(review, p, pub); r.Response.Allowed {
		t.Fatal("unapproved registry admitted")
	}
}
func TestAdditionalArchitectures(t *testing.T) {
	for _, x := range []struct {
		arch    string
		machine uint16
	}{{"riscv64", 243}, {"ppc64le", 21}, {"s390x", 22}} {
		b := elf(x.machine, "")
		if x.arch == "s390x" {
			b[5] = 2
			for _, off := range []int{16, 18, 52, 54, 56} {
				v := binary.LittleEndian.Uint16(b[off:])
				binary.BigEndian.PutUint16(b[off:], v)
			}
			for _, off := range []int{20, 64, 68} {
				v := binary.LittleEndian.Uint32(b[off:])
				binary.BigEndian.PutUint32(b[off:], v)
			}
			for _, off := range []int{24, 32, 80, 96, 104} {
				v := binary.LittleEndian.Uint64(b[off:])
				binary.BigEndian.PutUint64(b[off:], v)
			}
		}
		o := DefaultOptions()
		o.Platform = "linux/" + x.arch
		r := scanFixture(t, cfg("/app"), x.arch, o, file("app", b))
		if r.Status != Pass {
			t.Fatalf("%s %+v", x.arch, r)
		}
		r = scanFixture(t, cfg("/app"), x.arch, o, file("app", elf(62, "")))
		if r.Status != Fail {
			t.Fatalf("wrong arch %+v", r)
		}
		o.Dependencies = true
		r = scanFixture(t, cfg("/app"), x.arch, o, file("app", b))
		if r.Status != Unknown {
			t.Fatalf("unsupported loader %+v", r)
		}
	}
}
func TestARMTargets(t *testing.T) {
	a := &abiInfo{armLevel: "v8.2,lse,crypto"}
	o := DefaultOptions()
	o.ARM64Target = "v8.0"
	if f := checkCPU(a, o, "/app"); f == nil || f.status != Fail {
		t.Fatal("unsupported ARM CPU passed")
	}
	o.ARM64Target = "v9.0,crypto"
	if f := checkCPU(a, o, "/app"); f != nil {
		t.Fatalf("%+v", f)
	}
	o.ARM64Target = ""
	if f := checkCPU(a, o, "/app"); f == nil || f.status != Unknown {
		t.Fatal("undeclared CPU target passed")
	}
}

func TestDiscoverNativePlugin(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	o.DiscoverPlugins = true
	o.PluginLoader = glibcLoader
	items := []item{file("app", elf(62, "")), file(strings.TrimPrefix(glibcLoader, "/"), elf(62, "")), regular("usr/lib/python3/site-packages/native.so", dynamicELF(62, "", true, []string{"/lib/liba.so"}, "", ""), 0644)}
	r := scanFixture(t, cfg("/app"), "amd64", o, items...)
	if r.Status != Fail || !codePresent(r, "LIBRARY_MISSING") {
		t.Fatalf("%+v", r)
	}
	items = append(items, regular("lib/liba.so", dynamicELF(62, "", true, nil, "", ""), 0644))
	r = scanFixture(t, cfg("/app"), "amd64", o, items...)
	if r.Status != Pass || !codePresent(r, "DECLARED_PLUGIN_DEPENDENCIES_MATCH") {
		t.Fatalf("%+v", r)
	}
}
