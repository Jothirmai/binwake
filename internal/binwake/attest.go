package binwake

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"time"
)

const PredicateType = "https://github.com/Jothirmai/binwake/startup-contract/v1"
const signatureDomain = "binwake-startup-contract-v1\x00"

type Predicate struct {
	Version   string    `json:"tool_version"`
	Report    Report    `json:"report"`
	IssuedAt  time.Time `json:"issued_at,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}
type VerificationPolicy struct {
	Digest, PolicyHash, ContractHash string
	Platforms, Checks                []string
	MaxAge                           time.Duration
	Now                              time.Time
	AllowedVersions                  []string
	RequireExpiry                    bool
}

func validateReport(r Report) error {
	if r.SchemaVersion != 1 || r.Status != Pass || !validDigest(r.RootDigest) || !validDigest(r.PolicyHash) || r.ContractHash != "" && !validDigest(r.ContractHash) {
		return fmt.Errorf("attestation requires a passing digest-bound report with a valid policy hash")
	}
	seen := map[string]bool{}
	for _, x := range r.Results {
		if x.Status == Skipped {
			continue
		}
		if x.Status != Pass || !supported(x.Platform) || !validDigest(x.Digest) || seen[x.Platform] || len(x.Findings) == 0 {
			return fmt.Errorf("report has incomplete, duplicate or invalid platform evidence")
		}
		seen[x.Platform] = true
	}
	if len(seen) == 0 {
		return fmt.Errorf("no passing native platforms")
	}
	for _, p := range r.RequiredPlatforms {
		if !seen[p] {
			return fmt.Errorf("required platform %s missing", p)
		}
	}
	return nil
}
func NewPredicate(r Report, version string) (Predicate, error) {
	if err := validateReport(r); err != nil {
		return Predicate{}, err
	}
	if version == "" || version == "dev" || r.ToolVersion != version {
		return Predicate{}, fmt.Errorf("attestation requires a versioned build")
	}
	now := time.Now().UTC()
	return Predicate{Version: version, Report: r, IssuedAt: now, ExpiresAt: now.Add(24 * time.Hour)}, nil
}
func SignReport(r Report, version string, key ed25519.PrivateKey) (Envelope, error) {
	return SignReportUntil(r, version, key, time.Now().UTC(), 24*time.Hour)
}

func SignReportUntil(r Report, version string, key ed25519.PrivateKey, now time.Time, lifetime time.Duration) (Envelope, error) {
	if lifetime <= 0 || lifetime > 30*24*time.Hour || now.IsZero() {
		return Envelope{}, fmt.Errorf("invalid attestation lifetime")
	}
	p, e := NewPredicate(r, version)
	p.IssuedAt = now.UTC()
	p.ExpiresAt = p.IssuedAt.Add(lifetime)
	if e != nil {
		return Envelope{}, e
	}
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("invalid Ed25519 private key")
	}
	s := Statement{Type: "https://in-toto.io/Statement/v1", Subject: []Subject{{Name: r.Image, Digest: map[string]string{"sha256": r.RootDigest[7:]}}}, PredicateType: PredicateType, Predicate: p}
	b, e := json.Marshal(s)
	if e != nil {
		return Envelope{}, e
	}
	return Envelope{Payload: b, Signature: ed25519.Sign(key, append([]byte(signatureDomain), b...))}, nil
}
func VerifyReport(env Envelope, key ed25519.PublicKey, p VerificationPolicy) (Statement, error) {
	var s Statement
	if len(key) != ed25519.PublicKeySize || len(env.Signature) != ed25519.SignatureSize || len(env.Payload) > 32<<20 || !ed25519.Verify(key, append([]byte(signatureDomain), env.Payload...), env.Signature) {
		return s, fmt.Errorf("invalid attestation signature")
	}
	if err := json.Unmarshal(env.Payload, &s); err != nil {
		return s, err
	}
	return VerifyStatement(s, p)
}

// VerifyStatement checks policy on an already cryptographically verified statement.
// It must never be used as a substitute for verifying its signature.
func VerifyStatement(s Statement, p VerificationPolicy) (Statement, error) {
	r := s.Predicate.Report
	if (s.Type != "https://in-toto.io/Statement/v1" && s.Type != "https://in-toto.io/Statement/v0.1") || s.PredicateType != PredicateType || len(s.Subject) != 1 || !validDigest(r.RootDigest) || s.Subject[0].Digest["sha256"] != r.RootDigest[7:] {
		return s, fmt.Errorf("invalid in-toto subject")
	}
	if _, err := NewPredicate(r, s.Predicate.Version); err != nil {
		return s, err
	}
	if !validDigest(p.Digest) || !validDigest(p.PolicyHash) || r.RootDigest != p.Digest || r.PolicyHash != p.PolicyHash || r.ContractHash != p.ContractHash {
		return s, fmt.Errorf("attestation does not match expected image, scan policy or deployment context")
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	issued, expires := s.Predicate.IssuedAt, s.Predicate.ExpiresAt
	if issued.IsZero() || expires.IsZero() {
		if p.RequireExpiry || p.MaxAge > 0 {
			return s, fmt.Errorf("attestation missing signed freshness evidence")
		}
	} else if expires.Before(issued) || expires.Sub(issued) > 30*24*time.Hour || issued.After(now.Add(2*time.Minute)) || !now.Before(expires) || p.MaxAge > 0 && now.Sub(issued) > p.MaxAge {
		return s, fmt.Errorf("attestation expired, too old or has invalid timestamps")
	}
	if len(p.AllowedVersions) > 0 {
		ok := false
		for _, v := range p.AllowedVersions {
			if v == s.Predicate.Version {
				ok = true
			}
		}
		if !ok {
			return s, fmt.Errorf("scanner version not trusted")
		}
	}
	if len(p.Platforms) == 0 || len(p.Checks) == 0 {
		return s, fmt.Errorf("verification requires explicit platform and check policy")
	}
	seen := map[string]bool{}
	for _, x := range r.Results {
		if x.Status == Pass {
			seen[x.Platform] = true
		}
	}
	for _, x := range p.Platforms {
		if !seen[x] {
			return s, fmt.Errorf("required platform not verified: %s", x)
		}
	}
	checks := map[string]bool{"startup": true}
	for _, x := range r.Checks {
		checks[x] = true
	}
	for _, x := range p.Checks {
		if !checks[x] {
			return s, fmt.Errorf("required check not verified: %s", x)
		}
	}
	return s, nil
}
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(b)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("expected PKCS#8 PEM private key")
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, e
	}
	k, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 private key")
	}
	return k, nil
}
func ParsePublicKey(b []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(b)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("expected PKIX PEM public key")
	}
	key, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return nil, e
	}
	k, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 public key")
	}
	return k, nil
}
func sortedPlatforms(r Report) []string {
	p := []string{}
	for _, x := range r.Results {
		if x.Status == Pass {
			p = append(p, x.Platform)
		}
	}
	sort.Strings(p)
	return p
}
