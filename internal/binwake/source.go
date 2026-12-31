package binwake

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const maxManifestSize = 16 << 20

type scanner struct {
	ctx       context.Context
	o         Options
	report    *Report
	count     int
	visited   int
	exhausted bool
	jobs      []imageTask
	layoutDir string
}

// Scan accepts a normal registry image reference or an OCI layout directory.
// Registry access is read-only and uses standard Docker credential config.
func Scan(ctx context.Context, ref, layoutDir string, o Options) Report {
	label := ref
	if layoutDir != "" {
		label = "oci-layout:" + layoutDir
	}
	r := Report{SchemaVersion: 1, Image: label, Results: []Result{}, CommandOverride: o.Command, TargetProfileHash: o.TargetProfileHash, TargetKernel: o.TargetKernel}
	// Hash semantic check options; execution strategy/cache do not affect policy.
	policy := o
	policy.Cache = nil
	policy.DiskCache = nil
	policy.Parallel = 0
	policy.Deployment = nil
	policyBytes, _ := json.Marshal(policy)
	r.PolicyHash = shaBytes(policyBytes)
	s := scanner{ctx: ctx, o: o, report: &r, layoutDir: layoutDir}
	if o.Dependencies || o.ShellDelegation || o.RequirePlatforms != "" || o.Scope != "" || o.Permissions || o.Deployment != nil || len(o.Assertions) > 0 || o.MaxDiscardedPayloadBytes != nil {
		r.Checks = []string{"startup"}
		if len(o.Assertions) > 0 {
			r.Checks = append(r.Checks, "image-assertions")
		}
		if o.MaxDiscardedPayloadBytes != nil {
			r.Checks = append(r.Checks, "layer-payload-budget")
		}
		if o.gpu != nil {
			r.Checks = append(r.Checks, "gpu-projected-libraries")
			r.ContractHash = o.GPUContractHash
		}
		if o.Dependencies {
			r.Checks = append(r.Checks, "dependencies", "gnu-versions")
		}
		if o.ABI {
			r.Checks = append(r.Checks, "symbol-availability", "declared-amd64-isa")
		}
		if o.StrictBinding {
			r.Checks = append(r.Checks, "strict-symbol-types")
		}
		if o.ARM64Target != "" {
			r.Checks = append(r.Checks, "declared-arm64-isa")
		}
		if o.DiscoverPlugins {
			r.Checks = append(r.Checks, "discovered-native-plugins")
		}
		if o.Plugins != "" {
			r.Checks = append(r.Checks, "declared-plugins")
		}
		if o.Scope != "" {
			r.Checks = append(r.Checks, "scope-architecture")
		}
		if o.Permissions || o.Deployment != nil {
			r.Checks = append(r.Checks, "launch-permissions")
		}
		if o.Deployment != nil {
			r.Checks = append(r.Checks, "deployment-context", "pod-spec-contract")
			r.ContractHash = o.Deployment.Hash
			if o.Deployment.HasExecHooks() {
				r.Checks = append(r.Checks, "deployment-exec-hooks")
			}
			if o.Deployment.context != nil {
				r.Checks = append(r.Checks, "external-context")
			}
		}
		if o.ShellDelegation {
			r.Checks = append(r.Checks, "shell-delegation")
			if o.ShellAnalysis {
				r.Checks = append(r.Checks, "bounded-shell-analysis")
			}
		}
		if o.RequirePlatforms != "" {
			r.Checks = append(r.Checks, "required-platforms")
		}
	}
	finish := func() Report {
		s.completeJobs()
		required, _ := o.required()
		r.applyRequired(required)
		r.finish()
		if o.Deployment != nil && o.Deployment.context != nil && o.Deployment.context.sensitive {
			redactContextResult(&r)
		}
		return r
	}
	if err := o.Validate(); err != nil {
		s.add(result("", "", Unknown, "OPTIONS", err.Error()))
		return finish()
	}
	if layoutDir != "" {
		// Reject oversized or nonregular local index metadata before the
		// OCI library reads it into memory.
		st, statErr := os.Lstat(filepath.Join(layoutDir, "index.json"))
		if statErr != nil || !st.Mode().IsRegular() || st.Size() > maxManifestSize {
			s.error("", "", fmt.Errorf("local OCI index metadata is unavailable or exceeds size limit"))
			return finish()
		}
		p, err := layout.FromPath(filepath.Clean(layoutDir))
		if err != nil {
			s.error("", "", err)
			return finish()
		}
		idx, err := p.ImageIndex()
		if err != nil {
			s.error("", "", err)
			return finish()
		}
		dg, err := idx.Digest()
		if err != nil {
			s.error("", "", err)
			return finish()
		}
		r.RootDigest = dg.String()
		s.index(idx, dg, -1, 0)
	} else {
		parsed, err := name.ParseReference(ref)
		if err != nil {
			s.error("", "", err)
			return finish()
		}
		d, err := remote.Get(parsed, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
		if err != nil {
			s.error("", "", err)
			return finish()
		}
		if err = checkDigest(d.Digest, d.Manifest); err != nil {
			s.error("", "", err)
			return finish()
		}
		r.RootDigest = d.Digest.String()
		if requested, ok := parsed.(name.Digest); ok && requested.DigestStr() != r.RootDigest {
			s.error("", r.RootDigest, fmt.Errorf("requested digest does not match received manifest"))
			return finish()
		}
		if d.MediaType.IsIndex() {
			idx, e := d.ImageIndex()
			if e != nil {
				s.error("", r.RootDigest, e)
			} else {
				s.index(idx, d.Digest, d.Size, 0)
			}
		} else if d.MediaType.IsImage() {
			img, e := d.Image()
			if e != nil {
				s.error("", r.RootDigest, e)
			} else {
				s.dispatch(img, d.Digest, d.Size, nil)
			}
		} else {
			s.add(result("", r.RootDigest, Unknown, "UNSUPPORTED_MANIFEST", "Unsupported manifest media type "+string(d.MediaType)))
		}
	}
	return finish()
}
func (s *scanner) add(r Result) { s.report.Results = append(s.report.Results, r) }
func (s *scanner) error(platform, digest string, err error) {
	s.add(result(platform, digest, Unknown, "INSPECTION_ERROR", err.Error()))
}
func platformName(p *v1.Platform) string {
	if p == nil {
		return ""
	}
	return p.OS + "/" + p.Architecture
}

// Platform is optional on index descriptors, but if provided its OS and
// architecture must both be meaningful before it can be filtered as out of scope.
func incompletePlatform(os, arch string) bool {
	return os == "" || arch == "" || os == "unknown" || arch == "unknown" ||
		strings.TrimSpace(os) != os || strings.TrimSpace(arch) != arch
}
func compatibleVariant(arch, variant string) bool {
	return variant == "" || (arch == "arm64" && variant == "v8") || (arch == "amd64" && variant == "v1")
}
func verifyManifest(raw []byte, digest v1.Hash, size int64) error {
	if len(raw) > maxManifestSize {
		return fmt.Errorf("manifest exceeds inspection size limit")
	}
	if size >= 0 && int64(len(raw)) != size {
		return fmt.Errorf("manifest size mismatch")
	}
	return checkDigest(digest, raw)
}
func (s *scanner) index(idx v1.ImageIndex, digest v1.Hash, size int64, depth int) {
	if s.exhausted {
		return
	}
	if depth > 8 {
		s.error("", digest.String(), fmt.Errorf("nested index depth exceeded"))
		return
	}
	raw, err := idx.RawManifest()
	if err != nil {
		s.error("", digest.String(), err)
		return
	}
	if err = verifyManifest(raw, digest, size); err != nil {
		s.error("", digest.String(), err)
		return
	}
	var im v1.IndexManifest
	if err = json.Unmarshal(raw, &im); err != nil {
		s.error("", digest.String(), err)
		return
	}
	if im.SchemaVersion != 2 {
		s.error("", digest.String(), fmt.Errorf("unsupported index schema"))
		return
	}
	if len(im.Manifests) == 0 {
		s.add(result("", digest.String(), Unknown, "EMPTY_INDEX", "Image index has no child descriptors to inspect."))
		return
	}
	for _, d := range im.Manifests {
		if s.exhausted {
			return
		}
		s.visited++
		if s.visited > s.o.MaxImages*8 {
			s.error("", digest.String(), fmt.Errorf("index descriptor budget exceeded"))
			s.exhausted = true
			return
		}
		if err := s.ctx.Err(); err != nil {
			s.error("", digest.String(), err)
			s.exhausted = true
			return
		}
		p := platformName(d.Platform)
		// OCI permits artifactType to equal the image config media type.
		// Never skip a descriptor claiming a real platform solely on a label:
		// dispatch validates its digest-bound config and native startup.
		runtimeType := types.MediaType(d.ArtifactType).IsConfig()
		artifact := d.Annotations["vnd.docker.reference.type"] == "attestation-manifest" ||
			(d.ArtifactType != "" && !runtimeType)
		if artifact && !runtimeType && (d.Platform == nil || p == "unknown/unknown" || p == "/") {
			s.add(result(p, d.Digest.String(), Skipped, "NON_RUNTIME_ARTIFACT", "Explicitly identified non-runtime artifact."))
			continue
		}
		if p == "unknown/unknown" {
			s.add(result(p, d.Digest.String(), Unknown, "UNKNOWN_PLATFORM", "Unknown platform without explicit non-runtime artifact metadata."))
			continue
		}
		if d.Platform != nil && incompletePlatform(d.Platform.OS, d.Platform.Architecture) {
			s.add(result(p, d.Digest.String(), Unknown, "INCOMPLETE_PLATFORM_METADATA", "Index platform lacks a meaningful OS or architecture without explicit non-runtime artifact metadata."))
			continue
		}
		if d.Size < 0 || d.Size > maxManifestSize {
			s.add(result(p, d.Digest.String(), Unknown, "DESCRIPTOR_SIZE", "Invalid or oversized manifest descriptor."))
			continue
		}
		if d.Platform != nil && p != "/" && (!selected(p, s.o) || !compatibleVariant(d.Platform.Architecture, d.Platform.Variant)) {
			s.add(result(p, d.Digest.String(), Skipped, "PLATFORM_OUT_OF_SCOPE", "Platform or CPU variant outside selected native Linux AMD64/ARM64 scope."))
			continue
		}
		if len(d.URLs) > 0 {
			s.add(result(p, d.Digest.String(), Unknown, "EXTERNAL_DESCRIPTOR", "External descriptor URLs are not followed."))
			continue
		}
		if s.layoutDir != "" && (d.MediaType.IsIndex() || d.MediaType.IsImage()) {
			if err := s.checkLocalMetadata(d); err != nil {
				s.error(p, d.Digest.String(), err)
				continue
			}
		}
		if d.MediaType.IsIndex() {
			child, e := idx.ImageIndex(d.Digest)
			if e != nil {
				s.error(p, d.Digest.String(), e)
			} else {
				s.index(child, d.Digest, d.Size, depth+1)
			}
		} else if d.MediaType.IsImage() {
			if s.count >= s.o.MaxImages {
				s.error(p, d.Digest.String(), fmt.Errorf("image platform budget exceeded"))
				s.exhausted = true
				return
			}
			s.count++
			img, e := idx.Image(d.Digest)
			if e != nil {
				s.error(p, d.Digest.String(), e)
			} else {
				s.dispatch(img, d.Digest, d.Size, d.Platform)
			}
		} else {
			s.add(result(p, d.Digest.String(), Unknown, "UNSUPPORTED_DESCRIPTOR", "Unsupported index child media type "+string(d.MediaType)))
		}
	}
}
func (s *scanner) image(img v1.Image, digest v1.Hash, size int64, expected *v1.Platform) {
	p := platformName(expected)
	d := digest.String()
	raw, err := img.RawManifest()
	if err != nil {
		s.error(p, d, err)
		return
	}
	if err = verifyManifest(raw, digest, size); err != nil {
		s.error(p, d, err)
		return
	}
	var m v1.Manifest
	if err = json.Unmarshal(raw, &m); err != nil {
		s.error(p, d, err)
		return
	}
	if m.SchemaVersion != 2 {
		s.error(p, d, fmt.Errorf("unsupported image schema"))
		return
	}
	if !m.Config.MediaType.IsConfig() {
		s.error(p, d, fmt.Errorf("image descriptor does not contain a supported runtime config"))
		return
	}
	if len(m.Config.URLs) > 0 {
		s.error(p, d, fmt.Errorf("external config URLs are not followed"))
		return
	}
	if m.Config.Size < 0 || m.Config.Size > maxManifestSize {
		s.error(p, d, fmt.Errorf("config size outside inspection limit"))
		return
	}
	if s.layoutDir != "" {
		if err := s.checkLocalMetadata(m.Config); err != nil {
			s.error(p, d, err)
			return
		}
	}
	b, err := img.RawConfigFile()
	if err != nil {
		s.error(p, d, err)
		return
	}
	if err = verifyManifest(b, m.Config.Digest, m.Config.Size); err != nil {
		s.error(p, d, err)
		return
	}
	var cfg v1.ConfigFile
	if err = json.Unmarshal(b, &cfg); err != nil {
		s.error(p, d, err)
		return
	}
	actual := cfg.OS + "/" + cfg.Architecture
	if incompletePlatform(cfg.OS, cfg.Architecture) {
		s.add(result(actual, d, Unknown, "INCOMPLETE_PLATFORM_METADATA", "Image config lacks a meaningful OS or architecture."))
		return
	}
	if expected != nil && p != "/" && p != actual {
		r := result(p, d, Fail, "CONFIG_PLATFORM_MISMATCH", "Index platform and image config architecture/OS disagree.")
		r.Findings[0].Expected = p
		r.Findings[0].Actual = actual
		s.add(r)
		return
	}
	p = actual
	if !selected(p, s.o) || !compatibleVariant(cfg.Architecture, cfg.Variant) {
		s.add(result(p, d, Skipped, "PLATFORM_OUT_OF_SCOPE", "Platform or CPU variant outside selected native Linux AMD64/ARM64 scope."))
		return
	}
	r := Result{Platform: p, Digest: d, ConfigDigest: m.Config.Digest.String(), Status: Unknown, Findings: []Finding{}}
	if expected != nil && expected.Variant != "" && cfg.Variant != "" && expected.Variant != cfg.Variant {
		s.add(result(p, d, Unknown, "VARIANT_MISMATCH", "Index and config CPU variants differ."))
		return
	}
	for _, l := range m.Layers {
		if len(l.URLs) > 0 {
			s.add(result(p, d, Unknown, "EXTERNAL_LAYER", "External layer URLs are not followed."))
			return
		}
	}
	if s.o.Deployment == nil && s.o.Command == "" && len(cfg.Config.Entrypoint) == 0 && len(cfg.Config.Cmd) == 0 && len(s.o.Assertions) == 0 && s.o.MaxDiscardedPayloadBytes == nil {
		s.add(result(p, d, Unknown, "NO_STARTUP", "Image has no default command; use --command."))
		return
	}
	f, err := loadFS(s.ctx, img, &m, &cfg, s.o, &r)
	if err != nil {
		r.Findings = append(r.Findings, Finding{Code: "INSPECTION_INCOMPLETE", Message: err.Error()})
		s.add(r)
		return
	}
	assertionStatus, assertionFindings := f.assertImage(&cfg, s.o.Assertions)
	if r.LayerAccounting != nil && r.LayerAccounting.DiscardedPayloadBytes > *s.o.MaxDiscardedPayloadBytes {
		assertionStatus = Fail
		assertionFindings = append(assertionFindings, Finding{Code: "LAYER_PAYLOAD_BUDGET_EXCEEDED", Message: "Discarded regular-file payload exceeds declared byte budget", Expected: fmt.Sprint(*s.o.MaxDiscardedPayloadBytes), Actual: fmt.Sprint(r.LayerAccounting.DiscardedPayloadBytes)})
	}
	if s.o.Deployment != nil {
		if failure := s.o.Deployment.apply(&cfg, p, s.report.RootDigest); failure != nil {
			r.Status = failure.status
			r.Findings = append(r.Findings, failure.finding)
			mergeChecks(&r, assertionStatus, assertionFindings)
			s.add(r)
			return
		}
		if fail := s.o.Deployment.overlay(f); fail != nil {
			r.Status = fail.status
			r.Findings = append(r.Findings, fail.finding)
			mergeChecks(&r, assertionStatus, assertionFindings)
			s.add(r)
			return
		}
	}
	if s.o.gpu != nil {
		if failure := s.o.gpu.overlay(f, p, s.report.RootDigest, d); failure != nil {
			r.Status = failure.status
			r.Findings = append(r.Findings, failure.finding)
			s.add(r)
			return
		}
	}
	f.recordAccess = s.o.Permissions || s.o.Deployment != nil
	f.check(&cfg, strings.TrimPrefix(p, "linux/"), s.o.Command, &r)
	if r.Status == Pass && s.o.Deployment != nil {
		s.o.Deployment.checkHooks(f, &cfg, strings.TrimPrefix(p, "linux/"), &r)
	}
	if r.Status == Pass && (s.o.Plugins != "" || s.o.DiscoverPlugins) {
		f.checkDeclaredPlugins(&cfg, strings.TrimPrefix(p, "linux/"), &r)
	}
	if r.Status == Pass && (s.o.Permissions || s.o.Deployment != nil) {
		wd := cfg.Config.WorkingDir
		if wd == "" {
			wd = "/"
		}
		if failure := f.checkPermissions(&cfg, wd, &r); failure != nil {
			r.Status = failure.status
			r.Findings = append(r.Findings, failure.finding)
		}
	}
	f.inspectScope(&cfg, strings.TrimPrefix(p, "linux/"), &r)
	mergeChecks(&r, assertionStatus, assertionFindings)
	s.add(r)
}

type imageTask struct {
	image    v1.Image
	digest   v1.Hash
	size     int64
	platform *v1.Platform
	slot     int
}

func (s *scanner) dispatch(img v1.Image, d v1.Hash, size int64, p *v1.Platform) {
	if s.o.Parallel <= 1 {
		s.image(img, d, size, p)
		return
	}
	slot := len(s.report.Results)
	s.report.Results = append(s.report.Results, Result{})
	s.jobs = append(s.jobs, imageTask{img, d, size, p, slot})
}
func (s *scanner) completeJobs() {
	if len(s.jobs) == 0 {
		return
	}
	tasks := make(chan imageTask, len(s.jobs))
	for _, j := range s.jobs {
		tasks <- j
	}
	close(tasks)
	var wg sync.WaitGroup
	for i := 0; i < min(s.o.Parallel, len(s.jobs)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range tasks {
				r := Report{RootDigest: s.report.RootDigest}
				child := scanner{ctx: s.ctx, o: s.o, report: &r, layoutDir: s.layoutDir}
				child.image(j.image, j.digest, j.size, j.platform)
				if len(r.Results) != 1 {
					s.report.Results[j.slot] = result(platformName(j.platform), j.digest.String(), Unknown, "INSPECTION_ERROR", "Unexpected parallel result count")
				} else {
					s.report.Results[j.slot] = r.Results[0]
				}
			}
		}()
	}
	wg.Wait()
	s.jobs = nil
}

// checkLocalMetadata bounds the OCI library's eager metadata reads. Layout
// blobs are still independently digest-verified by the scanner.
func (s *scanner) checkLocalMetadata(d v1.Descriptor) error {
	if !validDigest(d.Digest.String()) || d.Size < 0 || d.Size > maxManifestSize {
		return fmt.Errorf("invalid local OCI metadata descriptor")
	}
	st, err := os.Lstat(filepath.Join(s.layoutDir, "blobs", "sha256", d.Digest.Hex))
	if err != nil || !st.Mode().IsRegular() || st.Size() != d.Size {
		return fmt.Errorf("local OCI metadata blob missing or size mismatched")
	}
	return nil
}

