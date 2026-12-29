package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"binwake/internal/binwake"
)

type runtimeProfile struct {
	SchemaVersion int      `json:"schema_version"`
	Args          []string `json:"args,omitempty"`        // replaces image CMD; preserves Entrypoint
	Environment   []string `json:"environment,omitempty"` // names only, inherited from trusted operator
}
type runtimeLaunch struct {
	profile  runtimeProfile
	env      map[string]string
	key      []byte
	extended *binwake.Report
	timeout  time.Duration
}

func validEnvName(n string) bool {
	if len(n) == 0 || len(n) > 128 {
		return false
	}
	for i, c := range n {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	// Do not let fallback observations inject loader/shell code or alter the
	// executable resolution assumed by the independent startup report.
	if strings.HasPrefix(n, "LD_") || strings.HasPrefix(n, "GLIBC_") || strings.HasPrefix(n, "BASH") {
		return false
	}
	switch n {
	case "PATH", "ENV", "SHELLOPTS", "IFS", "POSIXLY_CORRECT", "PS4", "CDPATH", "GLOBIGNORE":
		return false
	}
	return true
}
func readRuntimeLaunch(file, keyFile string, timeout time.Duration) (*runtimeLaunch, error) {
	b, e := readLimited(file, 32<<10)
	if e != nil {
		return nil, e
	}
	if !uniqueJSON(b) {
		return nil, fmt.Errorf("ambiguous runtime profile JSON")
	}
	p := runtimeProfile{}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return nil, e
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return nil, fmt.Errorf("invalid trailing runtime profile data")
	}
	if p.SchemaVersion != 1 || len(p.Args) > 128 || p.Args != nil && len(p.Args) == 0 || len(p.Environment) > 32 {
		return nil, fmt.Errorf("invalid runtime profile schema or limits")
	}
	for _, a := range p.Args {
		if len(a) > 4096 || strings.ContainsAny(a, "\x00\r\n") {
			return nil, fmt.Errorf("invalid runtime argument")
		}
	}
	l := &runtimeLaunch{profile: p, env: map[string]string{}, timeout: timeout}
	if len(p.Environment) > 0 {
		st, e := os.Lstat(keyFile)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("environment binding requires a private regular 32-byte --profile-key file")
		}
		key, e := readLimited(keyFile, 32)
		if e != nil || len(key) != 32 {
			return nil, fmt.Errorf("invalid runtime profile key")
		}
		l.key = key
	} else if keyFile != "" {
		return nil, fmt.Errorf("profile key is only used for inherited environment bindings")
	}
	for _, k := range p.Environment {
		if !validEnvName(k) {
			return nil, fmt.Errorf("unsupported runtime environment variable name")
		}
		if _, dup := l.env[k]; dup {
			return nil, fmt.Errorf("duplicate runtime environment name")
		}
		v, ok := os.LookupEnv(k)
		if !ok || len(v) > 4096 || strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("declared runtime environment value absent or oversized")
		}
		l.env[k] = v
	}
	return l, nil
}
func evidenceDigest(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != 71 {
		return false
	}
	_, err := hex.DecodeString(s[7:])
	return err == nil && s == strings.ToLower(s)
}

// Validate object keys before decoding security-relevant operator snapshots.
// Reject case-insensitive duplicates because encoding/json matches fields that way.
func uniqueJSON(b []byte) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				name = strings.ToLower(name)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !walk(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		case json.Delim('}'), json.Delim(']'):
			return false
		}
		return true
	}
	if !walk(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
func matchingImageReport(r binwake.Report, digest, platform, version string, allowUnknown bool) bool {
	if r.SchemaVersion != 1 || !evidenceDigest(digest) || r.RootDigest != digest || r.ToolVersion != version || r.ContractHash != "" || r.CommandOverride != "" || !evidenceDigest(r.PolicyHash) || r.Status != binwake.Pass && !(allowUnknown && r.Status == binwake.Unknown) {
		return false
	}
	count := 0
	for _, z := range r.Results {
		if z.Status == binwake.Skipped {
			continue
		}
		if z.Platform != platform || z.Status == binwake.Fail || z.Status != binwake.Pass && !(allowUnknown && z.Status == binwake.Unknown) {
			return false
		}
		count++
	}
	return count == 1
}
func profileBinding(l *runtimeLaunch, core binwake.Report, platform, kernel, mode string, expected int) string {
	extended := ""
	if l.extended != nil {
		extended = l.extended.PolicyHash
	}
	// Environment values are bound only with a secret HMAC key, never emitted
	// in JSON, CLI arguments, or logs. The profile is not an augmented report.
	b, _ := json.Marshal(struct {
		Version                                                string
		Image, Platform, Kernel, Mode, Core, Extended, Timeout string
		Expected                                               int
		Profile                                                runtimeProfile
		Environment                                            map[string]string
	}{"runtime-profile-v1", core.RootDigest, platform, kernel, mode, core.PolicyHash, extended, l.timeout.String(), expected, l.profile, l.env})
	if len(l.key) > 0 {
		h := hmac.New(sha256.New, l.key)
		h.Write(b)
		return fmt.Sprintf("hmac-sha256:%x", h.Sum(nil))
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}
