package binwake

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
)

// AdmissionPolicy is trusted, operator-provisioned evidence for immutable
// images. This gate verifies image-only contracts, not mutated Pod launches.
// A policy reload requires restarting the process.
type AdmissionPolicy struct {
	PolicyHash   string              `json:"policy_hash"`
	Platforms    []string            `json:"platforms"`
	Checks       []string            `json:"checks"`
	Attestations map[string]Envelope `json:"attestations"`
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

func ValidateAdmissionPolicy(p AdmissionPolicy, key ed25519.PublicKey) error {
	if !validDigest(p.PolicyHash) || len(p.Platforms) == 0 || len(p.Platforms) > 2 || len(p.Checks) == 0 || len(p.Checks) > 32 || len(p.Attestations) == 0 || len(p.Attestations) > 128 {
		return fmt.Errorf("admission policy requires a trusted scan policy hash, platforms, checks and 1-128 attestations")
	}
	for _, platform := range p.Platforms {
		if !supported(platform) {
			return fmt.Errorf("invalid admission platform")
		}
	}
	for digest, env := range p.Attestations {
		if _, err := VerifyReport(env, key, VerificationPolicy{Digest: digest, PolicyHash: p.PolicyHash, Platforms: p.Platforms, Checks: p.Checks}); err != nil {
			return fmt.Errorf("invalid policy attestation for %s: %w", digest, err)
		}
	}
	return nil
}
func EvaluateAdmission(review AdmissionReview, p AdmissionPolicy, key ed25519.PublicKey) AdmissionReview {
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
		}
	}
	if err := json.Unmarshal(req.Object, &pod); err != nil || pod.Kind != "Pod" || len(pod.Spec.Containers) == 0 {
		return deny("invalid Pod admission object")
	}
	if os := pod.Spec.NodeSelector["kubernetes.io/os"]; os != "" && os != "linux" {
		return deny("unsupported Pod operating system")
	}
	if arch := pod.Spec.NodeSelector["kubernetes.io/arch"]; arch != "" {
		found := false
		for _, platform := range p.Platforms {
			if platform == "linux/"+arch {
				found = true
			}
		}
		if !found {
			return deny("Pod architecture not in trusted compatibility policy")
		}
	} else {
		return deny("Pod must declare a verified kubernetes.io/arch node selector")
	}
	// All image-bearing container roles, including ephemeral containers.
	images := append(append(pod.Spec.Containers, pod.Spec.InitContainers...), pod.Spec.EphemeralContainers...)
	if len(images) > 256 {
		return deny("Pod container count exceeds compatibility policy budget")
	}
	verified := map[string]bool{}
	for _, c := range images {
		_, digest, ok := strings.Cut(c.Image, "@")
		if !ok || !validDigest(digest) {
			return deny("all Pod images must be pinned to an immutable sha256 digest")
		}
		if verified[digest] {
			continue
		}
		env, ok := p.Attestations[digest]
		if !ok {
			return deny("no trusted Binwake evidence for a Pod image digest")
		}
		if _, err := VerifyReport(env, key, VerificationPolicy{Digest: digest, PolicyHash: p.PolicyHash, Platforms: p.Platforms, Checks: p.Checks}); err != nil {
			return deny("Pod image compatibility attestation does not satisfy policy")
		}
		verified[digest] = true
	}
	out.Response.Allowed = true
	return out
}
