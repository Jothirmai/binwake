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
	Code          string `json:"code"`
	Message       string `json:"message"`
	Path          string `json:"path,omitempty"`
	Expected      string `json:"expected,omitempty"`
	Actual        string `json:"actual,omitempty"`
	Target        string `json:"target,omitempty"`
	EvidenceLayer string `json:"evidence_layer,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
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
	Platform          string           `json:"platform"`
	Digest            string           `json:"digest,omitempty"`
	ConfigDigest      string           `json:"config_digest,omitempty"`
	Status            Status           `json:"status"`
	Startup           string           `json:"startup,omitempty"`
	Findings          []Finding        `json:"findings"`
	Chain             []Step           `json:"chain,omitempty"`
	CompressedBytes   int64            `json:"compressed_bytes,omitempty"`
	UncompressedBytes int64            `json:"uncompressed_bytes,omitempty"`
	LayerAccounting   *LayerAccounting `json:"layer_accounting,omitempty"`
}
type Report struct {
	ToolVersion       string   `json:"tool_version,omitempty"`
	SchemaVersion     int      `json:"schema_version"`
	Image             string   `json:"image"`
	RootDigest        string   `json:"root_digest,omitempty"`
	Status            Status   `json:"status"`
	Results           []Result `json:"results"`
	RequiredPlatforms []string `json:"required_platforms,omitempty"`
	PolicyHash        string   `json:"policy_hash,omitempty"`
	CommandOverride   string   `json:"command_override,omitempty"`
	ContractHash      string   `json:"contract_hash,omitempty"`
	Checks            []string `json:"checks,omitempty"`
	TargetProfileHash string   `json:"target_profile_hash,omitempty"`
	TargetKernel      string   `json:"target_kernel,omitempty"`
}

func (r *Report) finish() {
	for i := range r.Results {
		if r.Results[i].Status == Pass || r.Results[i].Status == Skipped {
			continue
		}
		for j := range r.Results[i].Findings {
			f := &r.Results[i].Findings[j]
			f.Remediation = remediation(f.Code)
		}
	}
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
	gpu                      *gpuContract `json:"-"` // only GPUPreflight can supply this
	GPUContractHash          string       `json:",omitempty"` // separate projected policy binding
	Platform                 string // "all", "linux/amd64", or "linux/arm64"
	Command                  string // optional literal executable override (no shell)
	MaxCompressed            int64
	MaxUncompressed          int64
	MaxEntries               int
	MaxImages                int
	ABI                      bool             // opt-in dynamic symbol inventory and declared CPU requirements
	TargetProfileHash        string           `json:",omitempty"`
	TargetProfilePlatform    string           `json:",omitempty"`
	TargetKernel             string           `json:",omitempty"` // declared minimum kernel for legacy loader cache selection
	ARM64Target              string           // declared ARM64 Go ISA and optional features
	StrictBinding            bool             // fail closed when candidate symbol types/COPY sizes disagree
	DiscoverPlugins          bool             // discover language-specific native plugin objects
	AMD64Level               int              // declared target ISA level (1-4; zero means unspecified)
	Plugins                  string           // comma-separated declared plugin objects
	PluginLoader             string           // explicit loader path for independent plugin model
	ArchiveStrict            bool             // require every JAR member to match target, including fat JARs
	Scope                    string           // comma-separated absolute directories or paths
	Permissions              bool             // check explicit numeric launch identity
	Deployment               *Deployment      // optional normalized workload launch context
	Parallel                 int              // maximum concurrent platform scans (1-4)
	DiskCache                *PersistentCache `json:"-"` // verified compressed blobs; never trusted metadata
	Cache                    *LayerCache      // bounded per-scan verified layer metadata cache
	Dependencies             bool             // opt-in static DT_NEEDED validation
	ShellDelegation          bool             // opt-in literal shell delegation
	ShellAnalysis            bool             `json:",omitempty"` // opt-in bounded AST analysis with declared argv/env
	RequirePlatforms         string           // comma-separated native platforms
	Assertions               []ImageAssertion `json:",omitempty"`
	MaxDiscardedPayloadBytes *int64           `json:",omitempty"`
}

func DefaultOptions() Options {
	return Options{Platform: "all", MaxCompressed: 512 << 20, MaxUncompressed: 2 << 30, MaxEntries: 250000, MaxImages: 32, Parallel: 1}
}
func (o Options) Validate() error {
	if (o.gpu == nil) != (o.GPUContractHash == "") || (o.gpu != nil && (!validDigest(o.GPUContractHash) || o.Platform != o.gpu.Platform || o.RequirePlatforms != o.gpu.Platform || !o.ABI || o.Deployment != nil || o.Parallel != 1)) {
		return errors.New("invalid GPU projection policy")
	}
	if err := validateAssertions(o.Assertions); err != nil {
		return err
	}
	if o.MaxDiscardedPayloadBytes != nil && (*o.MaxDiscardedPayloadBytes < 0 || *o.MaxDiscardedPayloadBytes > 64<<30) {
		return errors.New("invalid discarded payload byte budget")
	}
	if o.Platform != "all" && !supported(o.Platform) {
		return errors.New("platform must be all or an explicitly supported Linux platform")
	}
	if o.ShellAnalysis && !o.ShellDelegation {
		return errors.New("shell-analysis requires shell-delegation")
	}
	if o.ABI && !o.Dependencies {
		return errors.New("ABI validation requires --dependencies")
	}
	if o.AMD64Level < 0 || o.AMD64Level > 4 || o.AMD64Level != 0 && !o.ABI {
		return errors.New("amd64-level requires ABI validation and must be 1-4")
	}
	if o.ARM64Target != "" {
		if !o.ABI {
			return errors.New("arm64-target requires ABI")
		}
		if _, e := parseArmTarget(o.ARM64Target); e != nil {
			return e
		}
	}
	if o.TargetProfileHash != "" || o.TargetProfilePlatform != "" {
		if !validDigest(o.TargetProfileHash) || o.TargetProfilePlatform != o.Platform || o.RequirePlatforms != o.Platform || o.TargetKernel == "" {
			return errors.New("invalid or mismatched target profile binding")
		}
	}
	if o.TargetKernel != "" {
		if !o.Dependencies || parseKernel(o.TargetKernel) == 0 {
			return errors.New("target-kernel requires dependencies and a major.minor.patch Linux version")
		}
	}
	if o.StrictBinding && !o.ABI {
		return errors.New("strict-binding requires ABI")
	}
	if o.DiscoverPlugins && (!o.Dependencies || o.PluginLoader == "") {
		return errors.New("discover-plugins requires dependencies and an explicit plugin-loader")
	}
	if o.Parallel < 1 || o.Parallel > 4 {
		return errors.New("parallel must be 1-4")
	}
	if _, err := scopePaths(o.Plugins); err != nil {
		return err
	}
	if (o.Plugins == "" && !o.DiscoverPlugins) != (o.PluginLoader == "") || (o.Plugins != "" || o.DiscoverPlugins) && (!o.Dependencies || !strings.HasPrefix(o.PluginLoader, "/") || strings.ContainsAny(o.PluginLoader, "\x00\r\n")) {
		return errors.New("plugins require dependencies and an explicit absolute plugin-loader")
	}
	if o.ArchiveStrict && o.Scope == "" {
		return errors.New("strict archive architecture requires --scope")
	}
	if _, err := scopePaths(o.Scope); err != nil {
		return err
	}
	if o.Deployment != nil && o.Command != "" {
		return errors.New("deployment context and command override cannot be combined")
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
func supported(p string) bool {
	switch p {
	case "linux/amd64", "linux/arm64", "linux/riscv64", "linux/ppc64le", "linux/s390x":
		return true
	}
	return false
}
func selected(p string, o Options) bool {
	return supported(p) && (o.Platform == p || o.Platform == "all" && (p == "linux/amd64" || p == "linux/arm64"))
}

func (o Options) required() ([]string, error) {
	if o.RequirePlatforms == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range strings.Split(o.RequirePlatforms, ",") {
		if !supported(p) || seen[p] || !selected(p, o) {
			return nil, fmt.Errorf("require-platforms must list distinct selected native Linux platforms")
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

