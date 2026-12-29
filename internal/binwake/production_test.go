package binwake

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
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
	// A failing external-resource resolver must not affect unrelated Pods.
	noContext := AdmissionResolvers{Context: func(context.Context, *Deployment) error {
		t.Fatal("unneeded external context resolver called")
		return fmt.Errorf("unavailable")
	}}
	if !EvaluateAdmissionWithResolvers(context.Background(), review(pod), p, nil, noContext).Response.Allowed {
		t.Fatal("unrelated context resolver outage denied Pod")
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
	// An existing scheduled Pod can receive metadata changes without a new
	// launch authorization; spec changes need old identity and verified node.
	scheduled := strings.Replace(pod, `"kind":"Pod","spec":{`, `"kind":"Pod","metadata":{"name":"fixture","namespace":"trial","uid":"uid-1"},"spec":{"nodeName":"worker-node",`, 1)
	meta := strings.Replace(scheduled, `"uid":"uid-1"`, `"uid":"uid-1","labels":{"test":"yes"}`, 1)
	update := func(old, next string, sub string) AdmissionReview {
		x := review(next)
		x.Request.Operation = "UPDATE"
		x.Request.OldObject = json.RawMessage(old)
		x.Request.SubResource = sub
		return x
	}
	if !EvaluateAdmission(update(scheduled, meta, ""), p, nil).Response.Allowed {
		t.Fatal("scheduled metadata update rejected")
	}
	if EvaluateAdmission(review(scheduled), p, nil).Response.Allowed {
		t.Fatal("direct node assignment admitted on create")
	}
	changed := strings.Replace(scheduled, "$(BINARY)", "/missing", 1)
	if EvaluateAdmission(update(scheduled, changed, ""), p, nil).Response.Allowed {
		t.Fatal("unverified scheduled mutation admitted")
	}
	resolver := AdmissionResolvers{NodePlatform: func(context.Context, string) (string, error) { return "linux/amd64", nil }}
	if EvaluateAdmissionWithResolvers(context.Background(), update(scheduled, changed, ""), p, nil, resolver).Response.Allowed {
		t.Fatal("unsigned scheduled mutation admitted")
	}
	if !EvaluateAdmissionWithResolvers(context.Background(), update(scheduled, scheduled, "ephemeralcontainers"), p, nil, resolver).Response.Allowed {
		t.Fatal("existing signed contract with trusted node not recognized")
	}
	wrong := AdmissionResolvers{NodePlatform: func(context.Context, string) (string, error) { return "linux/arm64", nil }}
	if EvaluateAdmissionWithResolvers(context.Background(), update(scheduled, scheduled, "ephemeralcontainers"), p, nil, wrong).Response.Allowed {
		t.Fatal("wrong scheduled architecture admitted")
	}
	// One stale local entry must not prevent independent valid evidence.
	var statement Statement
	if e := json.Unmarshal(p.Attestations[ds[0].Hash].Payload, &statement); e != nil {
		t.Fatal(e)
	}
	stale, e := SignReportUntil(statement.Predicate.Report, statement.Predicate.Version, priv, time.Now().Add(-2*time.Hour), time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	current := p.Attestations[ds[0].Hash]
	p.Attestations[ds[0].Hash] = stale
	if e = ValidateAdmissionPolicy(p, nil); e != nil {
		t.Fatalf("stale local entry prevented service readiness: %v", e)
	}
	if EvaluateAdmission(review(pod), p, nil).Response.Allowed {
		t.Fatal("stale evidence admitted")
	}
	if p.verify(p.Attestations[ds[1].Hash], nil, p.verifier(base.RootDigest, ds[1].Hash, o.Platform)) != nil {
		t.Fatal("unrelated valid evidence unavailable")
	}
	p.Attestations[ds[0].Hash] = current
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
		if r.Status != Pass {
			t.Fatalf("static deep verification %+v", r)
		}
		o.ABI = true
		if r = scanFixture(t, cfg("/app"), x.arch, o, file("app", b)); r.Status != Pass {
			t.Fatalf("static ABI %+v", r)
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

func TestImmutableContextAndExecHooks(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	dir := f.finish()
	o := DefaultOptions()
	o.ABI = true
	o.Dependencies = true
	o.Platform = "linux/amd64"
	base := Scan(context.Background(), "", dir, o)
	pod := fmt.Sprintf(`{"kind":"Pod","metadata":{"namespace":"trial"},"spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"name":"fixture","image":"example.invalid/fixture@%s","command":["$(BINARY)"],"envFrom":[{"configMapRef":{"name":"config"}}],"env":[{"name":"PASSWORD","valueFrom":{"secretKeyRef":{"name":"secret","key":"pass"}}}],"volumeMounts":[{"name":"config","mountPath":"/config"}],"readinessProbe":{"exec":{"command":["/config/probe"]}}}],"volumes":[{"name":"config","configMap":{"name":"config","items":[{"key":"probe","path":"probe","mode":493}]}}]}}`, base.RootDigest)
	cm := json.RawMessage(fmt.Sprintf(`{"kind":"ConfigMap","metadata":{"namespace":"trial","name":"config","uid":"cm-1"},"immutable":true,"data":{"BINARY":"/app"},"binaryData":{"probe":%q}}`, base64.StdEncoding.EncodeToString(elf(62, ""))))
	secret := json.RawMessage(`{"kind":"Secret","metadata":{"namespace":"trial","name":"secret","uid":"secret-1"},"immutable":true,"data":{"pass":"c2VjcmV0LXN1cGVyLXNlbnNpdGl2ZQ=="}}`)
	key := make([]byte, 32)
	key[0] = 1
	parse := func(body string) *Deployment {
		ds, e := ParseWorkloads([]byte(body))
		if e != nil || len(ds) != 1 {
			t.Fatalf("parse: %v", e)
		}
		return ds[0]
	}
	d := parse(pod)
	o.Deployment = d
	if r := Scan(context.Background(), "", dir, o); r.Status == Pass {
		t.Fatal("unbound context passed")
	}
	if e := d.BindContext([]json.RawMessage{cm, secret}, key); e != nil {
		t.Fatal(e)
	}
	r := Scan(context.Background(), "", dir, o)
	if r.Status != Pass || !containsString(r.Checks, "external-context") || !containsString(r.Checks, "deployment-exec-hooks") {
		t.Fatalf("%+v %+v", r, r.Results)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "secret-super-sensitive") || strings.Contains(string(b), "/config/probe") {
		t.Fatal("sensitive context leaked")
	}
	changed := parse(pod)
	if e := changed.BindContext([]json.RawMessage{json.RawMessage(strings.Replace(string(cm), "cm-1", "cm-2", 1)), secret}, key); e != nil || changed.Hash == d.Hash {
		t.Fatal("resource identity did not bind")
	}
	if e := parse(pod).BindContext([]json.RawMessage{cm, secret}, nil); e == nil {
		t.Fatal("unkeyed secret accepted")
	}
	if e := parse(pod).BindContext([]json.RawMessage{json.RawMessage(strings.Replace(string(cm), "true", "false", 1)), secret}, key); e == nil {
		t.Fatal("mutable context accepted")
	}
	broken := parse(strings.Replace(pod, "/config/probe", "/missing", 1))
	if e := broken.BindContext([]json.RawMessage{cm, secret}, key); e != nil {
		t.Fatal(e)
	}
	o.Deployment = broken
	if r := Scan(context.Background(), "", dir, o); r.Status != Fail {
		t.Fatalf("missing hook passed: %+v", r.Results)
	}
}

func TestKeylessAdmissionPolicy(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	o := DefaultOptions()
	o.Platform = "linux/amd64"
	r := Scan(context.Background(), "", f.finish(), o)
	r.ToolVersion = "v4-test"
	pred, e := NewPredicate(r, r.ToolVersion)
	if e != nil {
		t.Fatal(e)
	}
	s := Statement{Type: "https://in-toto.io/Statement/v1", Subject: []Subject{{Name: "fixture", Digest: map[string]string{"sha256": r.RootDigest[7:]}}}, PredicateType: PredicateType, Predicate: pred}
	p := AdmissionPolicy{Mode: "image", PolicyHash: r.PolicyHash, Platforms: []string{o.Platform}, Checks: []string{"startup"}, RegistryRepositories: []string{"example.invalid/fixture"}, KeylessIdentity: "https://example.invalid/workflow", KeylessIssuer: "https://issuer.invalid"}
	if e := ValidateAdmissionPolicy(p, nil); e != nil {
		t.Fatal(e)
	}
	var review AdmissionReview
	_ = json.Unmarshal([]byte(fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"uid","operation":"CREATE","resource":{"version":"v1","resource":"pods"},"object":{"kind":"Pod","spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"name":"app","image":"example.invalid/fixture@%s"}]}}}}`, r.RootDigest)), &review)
	evidence := shaBytes([]byte("verified payload"))
	resolver := AdmissionResolvers{Keyless: func(_ context.Context, ref, id, issuer string, v VerificationPolicy) (Statement, string, error) {
		if id != p.KeylessIdentity || issuer != p.KeylessIssuer || !strings.HasSuffix(ref, r.RootDigest) {
			t.Fatal("unbound keyless lookup")
		}
		return s, evidence, nil
	}}
	if !EvaluateAdmissionWithResolvers(context.Background(), review, p, nil, resolver).Response.Allowed {
		t.Fatal("valid keyless evidence denied")
	}
	if EvaluateAdmission(review, p, nil).Response.Allowed {
		t.Fatal("keyless without verifier passed")
	}
	p.RevokedEvidence = []string{evidence}
	if EvaluateAdmissionWithResolvers(context.Background(), review, p, nil, resolver).Response.Allowed {
		t.Fatal("revoked keyless evidence passed")
	}
	p.RevokedEvidence = nil
	p.RegistryRepositories = []string{"other.invalid/fixture"}
	if EvaluateAdmissionWithResolvers(context.Background(), review, p, nil, resolver).Response.Allowed {
		t.Fatal("unapproved keyless repository passed")
	}
}

func TestExtraArchitectureDynamic(t *testing.T) {
	for _, x := range []struct {
		arch, loader string
		machine      uint16
		flags        uint32
	}{
		{"riscv64", "/lib/ld-linux-riscv64-lp64d.so.1", 243, 4},
		{"ppc64le", "/lib64/ld64.so.2", 21, 2},
		{"s390x", "/lib/ld64.so.1", 22, 0},
	} {
		t.Run(x.arch, func(t *testing.T) {
			convert := func(b []byte) []byte {
				le := binary.LittleEndian
				le.PutUint32(b[48:], x.flags)
				if x.arch != "s390x" {
					return b
				}
				n := int(le.Uint16(b[56:]))
				be := binary.BigEndian
				b[5] = 2
				for _, off := range []int{16, 18, 52, 54, 56, 58, 60, 62} {
					be.PutUint16(b[off:], le.Uint16(b[off:]))
				}
				for _, off := range []int{20, 48} {
					be.PutUint32(b[off:], le.Uint32(b[off:]))
				}
				for _, off := range []int{24, 32, 40} {
					be.PutUint64(b[off:], le.Uint64(b[off:]))
				}
				for i := 0; i < n; i++ {
					p := 64 + 56*i
					typ := le.Uint32(b[p:])
					if typ == 2 {
						off := int(le.Uint64(b[p+8:]))
						size := int(le.Uint64(b[p+32:]))
						for k := off; k < off+size; k += 8 {
							be.PutUint64(b[k:], le.Uint64(b[k:]))
						}
					}
					for _, j := range []int{0, 4} {
						be.PutUint32(b[p+j:], le.Uint32(b[p+j:]))
					}
					for _, j := range []int{8, 16, 24, 32, 40, 48} {
						be.PutUint64(b[p+j:], le.Uint64(b[p+j:]))
					}
				}
				return b
			}
			o := DefaultOptions()
			o.ABI = false
			o.Dependencies = true
			o.Platform = "linux/" + x.arch
			app := file("app", convert(dynamicELF(x.machine, x.loader, false, []string{"/lib/liba.so"}, "", "")))
			loader := file(strings.TrimPrefix(x.loader, "/"), convert(dynamicELF(x.machine, "", false, nil, "", "")))
			lib := regular("lib/liba.so", convert(dynamicELF(x.machine, "", true, nil, "", "liba.so")), 0644)
			if r := scanFixture(t, cfg("/app"), x.arch, o, app, loader, lib); r.Status != Pass {
				t.Fatalf("valid dynamic fixture %+v", r)
			}
			o.ABI = true
			expect(t, scanFixture(t, cfg("/app"), x.arch, o, app, loader, lib), Unknown, "ABI_METADATA_INCOMPLETE")
			o.ABI = false
			expect(t, scanFixture(t, cfg("/app"), x.arch, o, app, loader), Fail, "LIBRARY_MISSING")
			expect(t, scanFixture(t, cfg("/app"), x.arch, o, app, loader, regular("lib/liba.so", dynamicELF(62, "", true, nil, "", ""), 0644)), Fail, "LIBRARY_ARCH_MISMATCH")
		})
	}
}

func TestProjectedArchiveScopeAndPhysicalOrigin(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	dir := f.finish()
	o := DefaultOptions()
	o.Platform = "linux/amd64"
	base := Scan(context.Background(), "", dir, o)
	pod := fmt.Sprintf(`{"kind":"Pod","metadata":{"namespace":"trial"},"spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"name":"app","image":"example.invalid/fixture@%s","volumeMounts":[{"name":"config","mountPath":"/config"}]}],"volumes":[{"name":"config","configMap":{"name":"config","defaultMode":493}}]}}`, base.RootDigest)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, e := z.Create("lib/wrong.so")
	if e != nil {
		t.Fatal(e)
	}
	_, _ = w.Write(elf(183, ""))
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	cm := func(name string, b []byte) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"kind":"ConfigMap","metadata":{"name":"config","namespace":"trial","uid":"config-1"},"immutable":true,"binaryData":{%q:%q}}`, name, base64.StdEncoding.EncodeToString(b)))
	}
	d, e := ParseDeployment([]byte(pod), "app")
	if e != nil {
		t.Fatal(e)
	}
	if e = d.BindContext([]json.RawMessage{cm("wrong.jar", buf.Bytes())}, nil); e != nil {
		t.Fatal(e)
	}
	o.Deployment = d
	o.Scope = "/config"
	o.ArchiveStrict = true
	r := Scan(context.Background(), "", dir, o)
	if r.Status != Fail || !codePresent(r.Results[0], "SCOPE_ARCH_MISMATCH") {
		t.Fatalf("projected archive skipped: %+v", r.Results)
	}
	d, e = ParseDeployment([]byte(strings.Replace(pod, `"name":"app","image"`, `"name":"app","command":["/config/dynamic"],"image"`, 1)), "app")
	if e != nil {
		t.Fatal(e)
	}
	b := dynamicELF(62, glibcLoader, false, []string{"libfixture.so"}, "$ORIGIN/../lib", "")
	if e = d.BindContext([]json.RawMessage{cm("dynamic", b)}, nil); e != nil {
		t.Fatal(e)
	}
	fs := newFS(100)
	fs.options = o
	fs.dependencies = true
	if fail := d.overlay(fs); fail != nil {
		t.Fatal(fail)
	}
	if n := fs.nodes["/config/dynamic"]; n == nil || n.dyn == nil || n.dyn.problem == "" {
		t.Fatal("projected physical origin not guarded")
	}
	if portableEnvName("bad-name") || !portableEnvName("BINARY_2") {
		t.Fatal("nonportable EnvFrom name accepted")
	}
}

func TestAdmissionContextPodWideBudget(t *testing.T) {
	digest := shaBytes([]byte("image"))
	containers := []map[string]any{}
	for i := 0; i < 34; i++ {
		containers = append(containers, map[string]any{"name": fmt.Sprintf("c%d", i), "image": "example.invalid/fixture@" + digest, "envFrom": []any{map[string]any{"configMapRef": map[string]any{"name": "config"}}}})
	}
	pod := map[string]any{"kind": "Pod", "metadata": map[string]any{"namespace": "trial"}, "spec": map[string]any{"nodeSelector": map[string]string{"kubernetes.io/arch": "amd64"}, "containers": containers}}
	raw, _ := json.Marshal(pod)
	var review AdmissionReview
	_ = json.Unmarshal([]byte(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"test","operation":"CREATE","resource":{"version":"v1","resource":"pods"},"object":`+string(raw)+`}}`), &review)
	p := AdmissionPolicy{Platforms: []string{"linux/amd64"}}
	count := 0
	resolver := AdmissionResolvers{Context: func(_ context.Context, d *Deployment) error {
		count++
		return d.BindContext([]json.RawMessage{json.RawMessage(`{"kind":"ConfigMap","metadata":{"name":"config","namespace":"trial","uid":"cm-1"},"immutable":true,"data":{"V":"fixture"}}`)}, nil)
	}}
	result := EvaluateAdmissionWithResolvers(context.Background(), review, p, nil, resolver)
	if result.Response.Allowed || count != 32 || !strings.Contains(result.Response.Status.Message, "reference budget") {
		t.Fatalf("unexpected budget result %d %+v", count, result.Response)
	}
	count = 0
	resolver.Context = func(context.Context, *Deployment) error { count++; return nil }
	result = EvaluateAdmissionWithResolvers(context.Background(), review, p, nil, resolver)
	if result.Response.Allowed || count != 1 || !strings.Contains(result.Response.Status.Message, "could not be verified") {
		t.Fatal("unbound resolver success accepted")
	}
	// Each object is individually small enough; the Pod aggregate is not.
	data := map[string]string{"V": "ok"}
	for i := 0; i < 15; i++ {
		data[fmt.Sprintf("F%d", i)] = strings.Repeat("a", 60000)
	}
	obj, _ := json.Marshal(map[string]any{"kind": "ConfigMap", "metadata": map[string]string{"name": "config", "namespace": "trial", "uid": "cm-1"}, "immutable": true, "data": data})
	resolver.Context = func(_ context.Context, d *Deployment) error { return d.BindContext([]json.RawMessage{obj}, nil) }
	result = EvaluateAdmissionWithResolvers(context.Background(), review, p, nil, resolver)
	if result.Response.Allowed || !strings.Contains(result.Response.Status.Message, "byte budget") {
		t.Fatalf("aggregate context bytes not bounded: %+v", result.Response)
	}

}
