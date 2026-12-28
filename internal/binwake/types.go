// Package binwake statically checks the native startup chain of OCI images.
package binwake

import (
	"errors"
	"fmt"
	"strings"
)

type Status string

const (
	Pass    Status = "PASS"
	Fail    Status = "FAIL"
	Unknown Status = "INCONCLUSIVE"
	Skipped Status = "SKIPPED"
)

type Finding struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Path     string `json:"path,omitempty"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}
type Step struct {
	Role         string `json:"role"`
	Path         string `json:"path"`
	Format       string `json:"format"`
	Architecture string `json:"architecture,omitempty"`
	Layer        string `json:"layer,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	RequiredBy   string `json:"required_by,omitempty"`
	Needed       string `json:"needed,omitempty"`
	Process      string `json:"process,omitempty"`
}
type Result struct {
	Platform          string    `json:"platform"`
	Digest            string    `json:"digest,omitempty"`
	Status            Status    `json:"status"`
	Startup           string    `json:"startup,omitempty"`
	Findings          []Finding `json:"findings"`
	Chain             []Step    `json:"chain,omitempty"`
	CompressedBytes   int64     `json:"compressed_bytes,omitempty"`
	UncompressedBytes int64     `json:"uncompressed_bytes,omitempty"`
}
type Report struct {
	SchemaVersion     int      `json:"schema_version"`
	Image             string   `json:"image"`
	RootDigest        string   `json:"root_digest,omitempty"`
	Status            Status   `json:"status"`
	Results           []Result `json:"results"`
	RequiredPlatforms []string `json:"required_platforms,omitempty"`
	Checks            []string `json:"checks,omitempty"`
}

func (r *Report) finish() {
	r.Status = Pass
	inspected := false
	for _, x := range r.Results {
		switch x.Status {
		case Fail:
			r.Status = Fail
			inspected = true
		case Unknown:
			if r.Status != Fail {
				r.Status = Unknown
			}
			inspected = true
		case Pass:
			inspected = true
		}
	}
	if !inspected {
		r.Status = Unknown
		r.Results = append(r.Results, result("", "", Unknown, "NO_SUPPORTED_PLATFORM", "No selected Linux AMD64 or ARM64 image was inspected."))
	}
}
func (r Report) ExitCode() int {
	if r.Status == Pass {
		return 0
	}
	if r.Status == Fail {
		return 1
	}
	return 2
}
func result(p, d string, s Status, code, msg string) Result {
	return Result{Platform: p, Digest: d, Status: s, Findings: []Finding{{Code: code, Message: msg}}}
}

type Options struct {
	Platform         string // "all", "linux/amd64", or "linux/arm64"
	Command          string // optional literal executable override (no shell)
	MaxCompressed    int64
	MaxUncompressed  int64
	MaxEntries       int
	MaxImages        int
	Dependencies     bool   // opt-in static DT_NEEDED validation
	ShellDelegation  bool   // opt-in literal shell delegation
	RequirePlatforms string // comma-separated native platforms
}

func DefaultOptions() Options {
	return Options{Platform: "all", MaxCompressed: 512 << 20, MaxUncompressed: 2 << 30, MaxEntries: 250000, MaxImages: 32}
}
func (o Options) Validate() error {
	if o.Platform != "all" && o.Platform != "linux/amd64" && o.Platform != "linux/arm64" {
		return errors.New("platform must be all, linux/amd64, or linux/arm64")
	}
	if _, err := o.required(); err != nil {
		return err
	}
	if o.MaxCompressed <= 0 || o.MaxCompressed > 16<<30 || o.MaxUncompressed <= 0 || o.MaxUncompressed > 64<<30 || o.MaxEntries <= 0 || o.MaxEntries > 2_000_000 || o.MaxImages <= 0 || o.MaxImages > 256 {
		return errors.New("invalid resource limits")
	}
	if strings.ContainsAny(o.Command, "\x00\r\n") {
		return fmt.Errorf("command contains a prohibited control character")
	}
	return nil
}
func supported(p string) bool { return p == "linux/amd64" || p == "linux/arm64" }
func selected(p string, o Options) bool {
	return supported(p) && (o.Platform == "all" || o.Platform == p)
}

func (o Options) required() ([]string, error) {
	if o.RequirePlatforms == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range strings.Split(o.RequirePlatforms, ",") {
		if !supported(p) || seen[p] || !selected(p, o) {
			return nil, fmt.Errorf("require-platforms must list distinct selected linux/amd64 or linux/arm64 platforms")
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

func (r *Report) applyRequired(required []string) {
	r.RequiredPlatforms = required
	for _, p := range required {
		found, incomplete := false, false
		for _, x := range r.Results {
			if x.Platform == p && x.Status != Skipped {
				found = true
			}
			if x.Status == Unknown {
				incomplete = true
			}
		}
		if found {
			continue
		}
		status, code, msg := Fail, "REQUIRED_PLATFORM_MISSING", "Required native platform was not present in the inspected artifact"
		if incomplete {
			status, code, msg = Unknown, "REQUIRED_PLATFORM_UNVERIFIED", "Incomplete inspection prevents confirmation of required platform presence"
		}
		r.Results = append(r.Results, result(p, "", status, code, msg))
	}
}
