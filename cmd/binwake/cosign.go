package main

import (
	"binwake/internal/binwake"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/google/go-containerregistry/pkg/name"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Delegate actual keyless signature/certificate/transparency verification to
// the operator-installed Cosign. Only then interpret verified DSSE predicates.
func cosignCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("verify-cosign", flag.ContinueOnError)
	f.SetOutput(errOut)
	image := f.String("image", "", "digest-pinned image")
	identity := f.String("identity", "", "exact trusted certificate identity")
	issuer := f.String("issuer", "", "exact trusted OIDC issuer")
	policy := f.String("policy-hash", "", "expected policy hash")
	contract := f.String("contract-hash", "", "expected context hash")
	platforms := f.String("platforms", "", "required platforms")
	checks := f.String("checks", "", "required checks")
	age := f.Duration("max-age", 24*time.Hour, "maximum evidence age")
	versions := f.String("versions", "", "allowed scanner versions")
	if f.Parse(args) != nil || f.NArg() != 0 || *identity == "" || *issuer == "" || *platforms == "" || *checks == "" || *age <= 0 || *age > 30*24*time.Hour {
		return 2
	}
	ref, e := name.NewDigest(*image)
	if e != nil {
		fmt.Fprintln(errOut, "digest-pinned image required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cosign", "verify-attestation", "--type", binwake.PredicateType, "--certificate-identity", *identity, "--certificate-oidc-issuer", *issuer, "--output", "json", "--", ref.Name())
	var stdout cappedOutput
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil || stdout.overflow {
		fmt.Fprintln(errOut, "Cosign keyless verification unavailable or failed")
		return 2
	}
	p := binwake.VerificationPolicy{Digest: ref.DigestStr(), PolicyHash: *policy, ContractHash: *contract, Platforms: splitNonempty(*platforms), Checks: splitNonempty(*checks), RequireExpiry: true, MaxAge: *age, AllowedVersions: splitNonempty(*versions)}
	s, e := verifyCosignPayloads(stdout.b, p)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	if e = json.NewEncoder(out).Encode(s); e != nil {
		return 2
	}
	return 0
}

type cappedOutput struct {
	b        []byte
	overflow bool
}

func (b *cappedOutput) Write(p []byte) (int, error) {
	if len(p) > 48<<20-len(b.b) {
		b.overflow = true
		return len(p), nil
	}
	b.b = append(b.b, p...)
	return len(p), nil
}
func verifyCosignPayloads(b []byte, p binwake.VerificationPolicy) (binwake.Statement, error) {
	type dsse struct {
		DSSEEnvelope *struct {
			Payload     []byte `json:"payload"`
			PayloadType string `json:"payloadType"`
		} `json:"dsseEnvelope,omitempty"`
		Payload     []byte `json:"payload"`
		PayloadType string `json:"payloadType"`
	}
	var candidates []dsse
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var raw json.RawMessage
		e := dec.Decode(&raw)
		if e == io.EOF {
			break
		}
		if e != nil {
			return binwake.Statement{}, fmt.Errorf("invalid verified Cosign output")
		}
		if strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
			var items []dsse
			if json.Unmarshal(raw, &items) != nil {
				return binwake.Statement{}, fmt.Errorf("invalid verified Cosign envelopes")
			}
			candidates = append(candidates, items...)
		} else {
			var item dsse
			if json.Unmarshal(raw, &item) != nil {
				return binwake.Statement{}, fmt.Errorf("invalid verified Cosign envelope")
			}
			candidates = append(candidates, item)
		}
		if len(candidates) > 64 {
			return binwake.Statement{}, fmt.Errorf("too many verified Cosign attestations")
		}
	}
	for _, env := range candidates {
		if env.DSSEEnvelope != nil {
			env.Payload = env.DSSEEnvelope.Payload
			env.PayloadType = env.DSSEEnvelope.PayloadType
		}
		if env.PayloadType != "application/vnd.in-toto+json" || len(env.Payload) > 32<<20 {
			continue
		}
		var s binwake.Statement
		if json.Unmarshal(env.Payload, &s) != nil {
			continue
		}
		if s, e := binwake.VerifyStatement(s, p); e == nil {
			return s, nil
		}
	}
	return binwake.Statement{}, fmt.Errorf("no verified Cosign predicate satisfies Binwake policy")
}
