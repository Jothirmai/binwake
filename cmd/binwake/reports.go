package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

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
		format := f.String("format", "", "junit or sarif")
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
		default:
			return fail(fmt.Errorf("format must be junit or sarif"))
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
		if args[0] == "attest" {
			key = f.String("key", "", "Ed25519 PKCS#8 private key PEM")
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
		env, e := binwake.SignReport(r, version, k)
		if e != nil {
			return fail(e)
		}
		return emit(env)
	case "verify":
		p := f.String("attestation", "", "signed envelope")
		key := f.String("key", "", "trusted Ed25519 public key PEM")
		digest := f.String("digest", "", "expected image digest")
		policy := f.String("policy-hash", "", "expected scan policy hash")
		contract := f.String("contract-hash", "", "expected deployment context hash (empty for image-only)")
		platforms := f.String("platforms", "", "required comma-separated platforms")
		checks := f.String("checks", "", "required comma-separated checks")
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
		s, e := binwake.VerifyReport(env, k, binwake.VerificationPolicy{Digest: *digest, PolicyHash: *policy, ContractHash: *contract, Platforms: strings.Split(*platforms, ","), Checks: strings.Split(*checks, ",")})
		if e != nil {
			return fail(e)
		}
		return emit(s)
	}
	return 2
}
