package main

import (
	"binwake/internal/binwake"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestVerifiedCosignPayloadPolicy(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	p := "sha256:" + strings.Repeat("b", 64)
	r := binwake.Report{SchemaVersion: 1, ToolVersion: "test-version", RootDigest: d, PolicyHash: p, Image: "fixture", Status: binwake.Pass, Results: []binwake.Result{{Platform: "linux/amd64", Digest: d, Status: binwake.Pass, Findings: []binwake.Finding{{Code: "fixture"}}}}}
	_, key, _ := ed25519.GenerateKey(nil)
	env, e := binwake.SignReport(r, r.ToolVersion, key)
	if e != nil {
		t.Fatal(e)
	}
	// The parser receives already verified Cosign stdout; this test does not
	// simulate or claim that an external certificate was verified.
	dsse := map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": env.Payload}
	output, _ := json.Marshal([]any{map[string]any{"dsseEnvelope": dsse}})
	policy := binwake.VerificationPolicy{Digest: d, PolicyHash: p, Platforms: []string{"linux/amd64"}, Checks: []string{"startup"}, RequireExpiry: true, MaxAge: time.Hour}
	if _, e := verifyCosignPayloads(output, policy); e != nil {
		t.Fatal(e)
	}
	policy.Digest = p
	if _, e := verifyCosignPayloads(output, policy); e == nil {
		t.Fatal("wrong digest accepted")
	}
}
