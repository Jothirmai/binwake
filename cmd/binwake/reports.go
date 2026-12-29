package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"binwake/internal/binwake"
)

func readLimited(p string, max int64) ([]byte, error) {
	if p == "" {
		return nil, fmt.Errorf("input file path required")
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("input exceeds size limit")
	}
	return b, nil
}
func readJSON(path string, dst any) error {
	b, e := readLimited(path, 48<<20)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, dst)
}
func reportCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(errOut)
	fail := func(e error) int { fmt.Fprintln(errOut, e); return 2 }
	emit := func(v any) int {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		if err := e.Encode(v); err != nil {
			return fail(err)
		}
		return 0
	}
	parse := func() bool { return f.Parse(args[1:]) == nil && f.NArg() == 0 }
	switch args[0] {
	case "render":
		p := f.String("report", "", "JSON report")
		format := f.String("format", "", "junit, sarif or cyclonedx")
		if !parse() {
			return 2
		}
		var r binwake.Report
		if e := readJSON(*p, &r); e != nil {
			return fail(e)
		}
		var e error
		switch *format {
		case "junit":
			e = binwake.WriteJUnit(out, r)
		case "sarif":
			e = binwake.WriteSARIF(out, r)
		case "cyclonedx":
			e = binwake.WriteCycloneDX(out, r)
		default:
			return fail(fmt.Errorf("format must be junit, sarif or cyclonedx"))
		}
		if e != nil {
			return fail(e)
		}
		return 0
	case "compare":
		a, b := f.String("baseline", "", "baseline JSON report"), f.String("candidate", "", "candidate JSON report")
		if !parse() {
			return 2
		}
		var x, y binwake.Report
		if e := readJSON(*a, &x); e != nil {
			return fail(e)
		}
		if e := readJSON(*b, &y); e != nil {
			return fail(e)
		}
		c := binwake.Compare(x, y)
		if rc := emit(c); rc != 0 {
			return rc
		}
		return (binwake.Report{Status: c.Status}).ExitCode()
	case "predicate", "attest":
		p := f.String("report", "", "passing report JSON")
		var key *string
		var lifetime *time.Duration
		if args[0] == "attest" {
			key = f.String("key", "", "Ed25519 PKCS#8 private key PEM")
			lifetime = f.Duration("lifetime", 24*time.Hour, "signed evidence lifetime (max 30 days)")
		}
		if !parse() {
			return 2
		}
		var r binwake.Report
		if e := readJSON(*p, &r); e != nil {
			return fail(e)
		}
		if key == nil {
			v, e := binwake.NewPredicate(r, version)
			if e != nil {
				return fail(e)
			}
			return emit(v)
		}
		data, e := readLimited(*key, 16<<10)
		if e != nil {
			return fail(e)
		}
		k, e := binwake.ParsePrivateKey(data)
		if e != nil {
			return fail(e)
		}
		env, e := binwake.SignReportUntil(r, version, k, time.Now(), *lifetime)
		if e != nil {
			return fail(e)
		}
		return emit(env)
	case "publish", "discover":
		ref := f.String("image", "", "digest-pinned registry image")
		file := f.String("attestation", "", "signed envelope to publish")
		key := f.String("key", "", "trusted Ed25519 public key (publish)")
		if !parse() || *ref == "" {
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if args[0] == "discover" {
			envs, e := binwake.DiscoverEvidence(ctx, *ref)
			if e != nil {
				return fail(e)
			}
			return emit(envs)
		}
		var env binwake.Envelope
		if e := readJSON(*file, &env); e != nil {
			return fail(e)
		}
		b, e := readLimited(*key, 16<<10)
		if e != nil {
			return fail(e)
		}
		pub, e := binwake.ParsePublicKey(b)
		if e != nil {
			return fail(e)
		}
		var s binwake.Statement
		if e = json.Unmarshal(env.Payload, &s); e != nil {
			return fail(e)
		}
		r := s.Predicate.Report
		var platforms []string
		for _, v := range r.Results {
			if v.Status == binwake.Pass {
				platforms = append(platforms, v.Platform)
			}
		}
		checks := r.Checks
		if len(checks) == 0 {
			checks = []string{"startup"}
		}
		if _, e = binwake.VerifyReport(env, pub, binwake.VerificationPolicy{Digest: r.RootDigest, ContractHash: r.ContractHash, PolicyHash: r.PolicyHash, Platforms: platforms, Checks: checks, RequireExpiry: true}); e != nil {
			return fail(e)
		}
		artifact, e := binwake.PublishEvidence(ctx, *ref, env)
		if e != nil {
			return fail(e)
		}
		return emit(map[string]string{"artifact": artifact})
	case "verify":
		p := f.String("attestation", "", "signed envelope")
		key := f.String("key", "", "trusted Ed25519 public key PEM")
		digest := f.String("digest", "", "expected image digest")
		policy := f.String("policy-hash", "", "expected scan policy hash")
		contract := f.String("contract-hash", "", "expected deployment context hash (empty for image-only)")
		platforms := f.String("platforms", "", "required comma-separated platforms")
		checks := f.String("checks", "", "required comma-separated checks")
		maxAge := f.Duration("max-age", 0, "maximum signed evidence age (0: only enforce declared expiry)")
		versions := f.String("versions", "", "allowed scanner versions")
		if !parse() || *platforms == "" || *checks == "" {
			return 2
		}
		var env binwake.Envelope
		if e := readJSON(*p, &env); e != nil {
			return fail(e)
		}
		data, e := readLimited(*key, 16<<10)
		if e != nil {
			return fail(e)
		}
		k, e := binwake.ParsePublicKey(data)
		if e != nil {
			return fail(e)
		}
		s, e := binwake.VerifyReport(env, k, binwake.VerificationPolicy{Digest: *digest, PolicyHash: *policy, ContractHash: *contract, Platforms: strings.Split(*platforms, ","), Checks: strings.Split(*checks, ","), MaxAge: *maxAge, AllowedVersions: splitNonempty(*versions)})
		if e != nil {
			return fail(e)
		}
		return emit(s)
	}
	return 2
}

func splitNonempty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
