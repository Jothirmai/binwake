package binwake

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Deployment mode binds the exact normalized admitted PodSpec per named
// container. Legacy image-only enforcement must be explicitly selected.
type AdmissionPolicy struct {
	Mode                 string              `json:"mode,omitempty"`
	PolicyHash           string              `json:"policy_hash,omitempty"`
	PlatformPolicies     map[string]string   `json:"platform_policies,omitempty"`
	Platforms            []string            `json:"platforms"`
	Checks               []string            `json:"checks"`
	Attestations         map[string]Envelope `json:"attestations"`
	TrustedKeys          map[string][]byte   `json:"trusted_keys,omitempty"`
	RevokedKeys          []string            `json:"revoked_keys,omitempty"`
	RevokedEvidence      []string            `json:"revoked_evidence,omitempty"`
	AllowedVersions      []string            `json:"allowed_versions,omitempty"`
	MaxAgeSeconds        int64               `json:"max_age_seconds,omitempty"`
	RuntimePolicies      map[string]string   `json:"runtime_policy_hashes,omitempty"`
	RuntimeMode          string              `json:"runtime_mode,omitempty"`
	RuntimeAttestations  map[string]Envelope `json:"runtime_attestations,omitempty"`
	RegistryRepositories []string            `json:"registry_repositories,omitempty"`
}
type admissionRequest struct {
	UID       string                                    `json:"uid"`
	Operation string                                    `json:"operation"`
	Resource  struct{ Group, Version, Resource string } `json:"resource"`
	Object    json.RawMessage                           `json:"object"`
}
type AdmissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *admissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}
type AdmissionResponse struct {
	UID     string           `json:"uid"`
	Allowed bool             `json:"allowed"`
	Status  *AdmissionStatus `json:"status,omitempty"`
}
type AdmissionStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (p AdmissionPolicy) imageOnly() bool { return p.Mode == "image" }
func (p AdmissionPolicy) policyFor(platform string) string {
	if v := p.PlatformPolicies[platform]; v != "" {
		return v
	}
	return p.PolicyHash
}
func keyID(key ed25519.PublicKey) string { return shaBytes(key) }
func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
func (p AdmissionPolicy) keys(legacy ed25519.PublicKey) []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	if len(legacy) == ed25519.PublicKeySize && !containsString(p.RevokedKeys, keyID(legacy)) {
		keys = append(keys, legacy)
	}
	for id, raw := range p.TrustedKeys {
		if len(raw) == ed25519.PublicKeySize && id == keyID(raw) && !containsString(p.RevokedKeys, id) {
			keys = append(keys, ed25519.PublicKey(raw))
		}
	}
	return keys
}
func (p AdmissionPolicy) verifier(digest, contract, platform string) VerificationPolicy {
	checks := append([]string{}, p.Checks...)
	if !p.imageOnly() {
		checks = append(checks, "deployment-context", "pod-spec-contract", "launch-permissions")
	}
	age := p.MaxAgeSeconds
	if age == 0 && !p.imageOnly() {
		age = 86400
	}
	plats := []string{platform}
	if p.imageOnly() {
		plats = p.Platforms
	}
	return VerificationPolicy{Digest: digest, ContractHash: contract, PolicyHash: p.policyFor(platform), Platforms: plats, Checks: checks, MaxAge: time.Duration(age) * time.Second, RequireExpiry: !p.imageOnly() || age != 0, AllowedVersions: p.AllowedVersions}
}
func (p AdmissionPolicy) verify(env Envelope, key ed25519.PublicKey, policy VerificationPolicy) error {
	if containsString(p.RevokedEvidence, shaBytes(env.Payload)) {
		return fmt.Errorf("evidence revoked")
	}
	for _, k := range p.keys(key) {
		if _, e := VerifyReport(env, k, policy); e == nil {
			return nil
		}
	}
	return fmt.Errorf("no trusted fresh evidence satisfies policy")
}
func ValidateAdmissionPolicy(p AdmissionPolicy, key ed25519.PublicKey) error {
	if p.Mode != "" && p.Mode != "deployment" && p.Mode != "image" || len(p.Platforms) == 0 || len(p.Platforms) > 8 || len(p.Checks) == 0 || len(p.Checks) > 32 || len(p.Attestations) > 256 || len(p.Attestations) == 0 && len(p.RegistryRepositories) == 0 || len(p.TrustedKeys) > 16 || len(p.keys(key)) == 0 || p.MaxAgeSeconds < 0 || p.MaxAgeSeconds > 30*86400 || len(p.RevokedKeys) > 256 || len(p.RevokedEvidence) > 4096 || len(p.AllowedVersions) > 32 || len(p.RegistryRepositories) > 32 {
		return fmt.Errorf("invalid admission policy: require platforms, checks, trusted keys and bounded evidence sources")
	}
	for _, platform := range p.Platforms {
		if !supported(platform) || !validDigest(p.policyFor(platform)) {
			return fmt.Errorf("invalid admission platform or policy hash")
		}
	}
	if p.imageOnly() && len(p.PlatformPolicies) > 0 {
		return fmt.Errorf("image mode uses one policy covering all required platforms")
	}
	for id, k := range p.TrustedKeys {
		if len(k) != ed25519.PublicKeySize || id != keyID(k) {
			return fmt.Errorf("invalid trusted key fingerprint")
		}
	}
	for _, x := range append(append([]string{}, p.RevokedKeys...), p.RevokedEvidence...) {
		if !validDigest(x) {
			return fmt.Errorf("invalid revocation digest")
		}
	}
	for _, repo := range p.RegistryRepositories {
		if !validEvidenceRepo(repo) {
			return fmt.Errorf("invalid registry evidence repository")
		}
	}
	if len(p.RuntimePolicies) > 0 {
		if p.imageOnly() || p.RuntimeMode != "exit" && p.RuntimeMode != "health" || len(p.RuntimeAttestations) > 256 {
			return fmt.Errorf("runtime evidence requires deployment mode and one runtime mode")
		}
		for _, plat := range p.Platforms {
			if !validDigest(p.RuntimePolicies[plat]) {
				return fmt.Errorf("missing native runtime policy for platform")
			}
		}
		for id, env := range p.RuntimeAttestations {
			platform, digest, ok := strings.Cut(id, "@")
			if !ok || !containsString(p.Platforms, platform) || !validDigest(digest) || p.verify(env, key, p.runtimeVerifier(digest, platform)) != nil {
				return fmt.Errorf("invalid runtime attestation")
			}
		}
	} else if len(p.RuntimeAttestations) > 0 || p.RuntimeMode != "" {
		return fmt.Errorf("runtime mode and evidence require runtime policy hashes")
	}
	// Check local envelope signatures and binding on startup, but expire/revoke
	// dynamically at request time as well. A bad entry never becomes an allow.
	for id, env := range p.Attestations {
		if !validDigest(id) || len(env.Payload) > 32<<20 {
			return fmt.Errorf("invalid policy envelope")
		}
		var s Statement
		if e := json.Unmarshal(env.Payload, &s); e != nil {
			return fmt.Errorf("invalid policy envelope")
		}
		r := s.Predicate.Report
		if p.imageOnly() && id != r.RootDigest || !p.imageOnly() && id != r.ContractHash {
			return fmt.Errorf("policy envelope key does not bind evidence")
		}
		ok := false
		for _, plat := range p.Platforms {
			if p.verify(env, key, p.verifier(r.RootDigest, r.ContractHash, plat)) == nil {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("invalid or expired local attestation")
		}
	}
	return nil
}

func EvaluateAdmission(review AdmissionReview, p AdmissionPolicy, key ed25519.PublicKey) AdmissionReview {
	return EvaluateAdmissionContext(context.Background(), review, p, key)
}
func EvaluateAdmissionContext(ctx context.Context, review AdmissionReview, p AdmissionPolicy, key ed25519.PublicKey) AdmissionReview {
	out := AdmissionReview{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: &AdmissionResponse{}}
	deny := func(msg string) AdmissionReview {
		out.Response.Status = &AdmissionStatus{Code: 403, Message: msg}
		return out
	}
	req := review.Request
	if req == nil {
		return deny("missing admission request")
	}
	out.Response.UID = req.UID
	if review.APIVersion != "admission.k8s.io/v1" || review.Kind != "AdmissionReview" || req.UID == "" || req.Resource.Group != "" || req.Resource.Version != "v1" || req.Resource.Resource != "pods" || (req.Operation != "CREATE" && req.Operation != "UPDATE") {
		return deny("unsupported admission request")
	}
	var pod struct {
		Kind string
		Spec struct {
			Containers, InitContainers, EphemeralContainers []struct{ Image string }
			NodeSelector                                    map[string]string
			OS                                              struct{ Name string }
		}
	}
	if err := json.Unmarshal(req.Object, &pod); err != nil || pod.Kind != "Pod" || len(pod.Spec.Containers) == 0 {
		return deny("invalid Pod admission object")
	}
	if os := pod.Spec.NodeSelector["kubernetes.io/os"]; os != "" && os != "linux" || pod.Spec.OS.Name != "" && pod.Spec.OS.Name != "linux" {
		return deny("unsupported Pod operating system")
	}
	arch := pod.Spec.NodeSelector["kubernetes.io/arch"]
	platform := "linux/" + arch
	if arch == "" || !containsString(p.Platforms, platform) {
		return deny("Pod must declare a verified architecture node selector")
	}
	type target struct{ image, contract string }
	var targets []target
	if p.imageOnly() {
		for _, c := range append(append(pod.Spec.Containers, pod.Spec.InitContainers...), pod.Spec.EphemeralContainers...) {
			targets = append(targets, target{c.Image, ""})
		}
	} else {
		ds, e := ParseWorkloads(req.Object)
		if e != nil {
			return deny("Pod launch contract could not be normalized")
		}
		for _, d := range ds {
			if d.pod.NodeName != "" || d.pod.SchedulerName != "" && d.pod.SchedulerName != "default-scheduler" {
				return deny("direct node assignment or custom scheduling is not verified")
			}
			if d.Platform != platform {
				return deny("Pod platform contract mismatch")
			}
			targets = append(targets, target{d.Image(), d.Hash})
		}
	}
	if len(targets) == 0 || len(targets) > 256 {
		return deny("Pod container count exceeds compatibility policy budget")
	}
	checked := map[string]bool{}
	discovered := map[string][]Envelope{}
	for _, t := range targets {
		_, digest, ok := strings.Cut(t.image, "@")
		if !ok || !validDigest(digest) {
			return deny("all Pod images must be pinned to an immutable sha256 digest")
		}
		id := digest
		if !p.imageOnly() {
			id = t.contract
		}
		if checked[id] {
			continue
		}
		vp := p.verifier(digest, t.contract, platform)
		if env, ok := p.Attestations[id]; ok && p.verify(env, key, vp) == nil {
			checked[id] = true
		}
		// Registry access is only permitted for explicitly allowlisted repos.
		lookup := func() ([]Envelope, error) {
			if !p.allowedRepo(t.image) {
				return nil, fmt.Errorf("registry not approved")
			}
			envs, ok := discovered[t.image]
			if ok {
				return envs, nil
			}
			if len(discovered) >= 8 {
				return nil, fmt.Errorf("registry lookup budget")
			}
			envs, e := DiscoverEvidence(ctx, t.image)
			if e == nil {
				discovered[t.image] = envs
			}
			return envs, e
		}
		if !checked[id] {
			envs, e := lookup()
			if e != nil {
				return deny("no trusted Binwake evidence for admitted container contract")
			}
			for _, env := range envs {
				if p.verify(env, key, vp) == nil {
					checked[id] = true
					break
				}
			}
		}
		if !checked[id] {
			return deny("no trusted fresh evidence matches admitted container contract")
		}
		if len(p.RuntimePolicies) > 0 {
			runtimeID := platform + "@" + digest
			if checked[runtimeID] {
				continue
			}
			rp := p.runtimeVerifier(digest, platform)
			if env, ok := p.RuntimeAttestations[runtimeID]; ok && p.verify(env, key, rp) == nil {
				checked[runtimeID] = true
			}
			if !checked[runtimeID] {
				envs, e := lookup()
				if e != nil {
					return deny("required native runtime evidence unavailable")
				}
				for _, env := range envs {
					if p.verify(env, key, rp) == nil {
						checked[runtimeID] = true
						break
					}
				}
			}
			if !checked[runtimeID] {
				return deny("required native runtime evidence not verified")
			}
		}

	}
	out.Response.Allowed = true
	return out
}

func (p AdmissionPolicy) runtimeVerifier(digest, platform string) VerificationPolicy {
	age := p.MaxAgeSeconds
	if age == 0 {
		age = 86400
	}
	return VerificationPolicy{Digest: digest, PolicyHash: p.RuntimePolicies[platform], Platforms: []string{platform}, Checks: []string{"startup", "native-runtime-" + p.RuntimeMode}, MaxAge: time.Duration(age) * time.Second, RequireExpiry: true, AllowedVersions: p.AllowedVersions}
}
