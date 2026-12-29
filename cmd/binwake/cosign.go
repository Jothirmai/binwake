package main

import (
	"binwake/internal/binwake"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/google/go-containerregistry/pkg/name"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Delegate actual keyless signature/certificate/transparency verification to
// the operator-installed Cosign. Only then interpret verified DSSE predicates.
var errCosignUnavailable = errors.New("Cosign keyless verification unavailable or failed")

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
	p := binwake.VerificationPolicy{Digest: ref.DigestStr(), PolicyHash: *policy, ContractHash: *contract, Platforms: splitNonempty(*platforms), Checks: splitNonempty(*checks), RequireExpiry: true, MaxAge: *age, AllowedVersions: splitNonempty(*versions)}
	executable, e := exec.LookPath("cosign")
	if e != nil {
		fmt.Fprintln(errOut, "Cosign executable unavailable")
		return 2
	}
	s, _, e := runCosignVerified(ctx, executable, ref.Name(), *identity, *issuer, p, 48<<20)
	if e != nil {
		fmt.Fprintln(errOut, e)
		if errors.Is(e, errCosignUnavailable) {
			return 2
		}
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
	limit    int
}

func (b *cappedOutput) Write(p []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = 48 << 20
	}
	if len(p) > limit-len(b.b) {
		b.overflow = true
		return len(p), nil
	}
	b.b = append(b.b, p...)
	return len(p), nil
}
func runCosignVerified(ctx context.Context, path, image, identity, issuer string, p binwake.VerificationPolicy, limit int) (binwake.Statement, string, error) {
	ref, err := name.NewDigest(image)
	if err != nil {
		return binwake.Statement{}, "", fmt.Errorf("digest-pinned image required")
	}
	cmd := exec.CommandContext(ctx, path, "verify-attestation", "--type", binwake.PredicateType, "--certificate-identity", identity, "--certificate-oidc-issuer", issuer, "--output", "json", "--max-workers", "2", "--", ref.Name())
	stdout := cappedOutput{limit: limit}
	cmd.Stdout, cmd.Stderr = &stdout, io.Discard
	if err = cmd.Run(); err != nil || stdout.overflow {
		return binwake.Statement{}, "", errCosignUnavailable
	}
	return verifyCosignDetailed(stdout.b, p)
}

type cachedCosign struct {
	statement binwake.Statement
	digest    string
	until     time.Time
}

func keylessResolver(path string) (func(context.Context, string, string, string, binwake.VerificationPolicy) (binwake.Statement, string, error), error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("Cosign path must be absolute")
	}
	if _, err := exec.LookPath(path); err != nil {
		return nil, err
	}
	var mu sync.Mutex
	cache := map[string]cachedCosign{}
	cacheBytes := 0
	return func(ctx context.Context, image, identity, issuer string, p binwake.VerificationPolicy) (binwake.Statement, string, error) {
		raw, _ := json.Marshal([]any{image, identity, issuer, p})
		k := string(raw)
		mu.Lock()
		v, ok := cache[k]
		mu.Unlock()
		if ok && time.Now().Before(v.until) {
			if s, e := binwake.VerifyStatement(v.statement, p); e == nil {
				return s, v.digest, nil
			}
		}
		s, digest, e := runCosignVerified(ctx, path, image, identity, issuer, p, 4<<20)
		if e == nil {
			raw, _ := json.Marshal(s)
			mu.Lock()
			if len(cache) >= 64 || cacheBytes+len(raw) > 8<<20 {
				clear(cache)
				cacheBytes = 0
			}
			cacheBytes += len(raw)
			cache[k] = cachedCosign{s, digest, time.Now().Add(30 * time.Second)}
			mu.Unlock()
		}
		return s, digest, e
	}, nil
}
func verifyCosignPayloads(b []byte, p binwake.VerificationPolicy) (binwake.Statement, error) {
	s, _, err := verifyCosignDetailed(b, p)
	return s, err
}
func verifyCosignDetailed(b []byte, p binwake.VerificationPolicy) (binwake.Statement, string, error) {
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
			return binwake.Statement{}, "", fmt.Errorf("invalid verified Cosign output")
		}
		if strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
			var items []dsse
			if json.Unmarshal(raw, &items) != nil {
				return binwake.Statement{}, "", fmt.Errorf("invalid verified Cosign envelopes")
			}
			candidates = append(candidates, items...)
		} else {
			var item dsse
			if json.Unmarshal(raw, &item) != nil {
				return binwake.Statement{}, "", fmt.Errorf("invalid verified Cosign envelope")
			}
			candidates = append(candidates, item)
		}
		if len(candidates) > 64 {
			return binwake.Statement{}, "", fmt.Errorf("too many verified Cosign attestations")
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
			return s, fmt.Sprintf("sha256:%x", sha256.Sum256(env.Payload)), nil
		}
	}
	return binwake.Statement{}, "", fmt.Errorf("no verified Cosign predicate satisfies Binwake policy")
}
