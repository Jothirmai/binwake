package binwake

// The GPU preflight is an explicitly separate, operator-provided model of
// selected runtime-injected files. It neither discovers a GPU nor runs CUDA.
import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxGPUContract = 1 << 20
	maxGPULibrary  = 128 << 20
	maxGPUBytes    = 256 << 20
)

var gpuLibraryName = regexp.MustCompile(`^(libcuda|libnvidia-[a-zA-Z0-9_-]+|libnvcuvid|libnvoptix)\.so(\.[0-9]+)+$`)
var gpuEvidenceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var gpuNodeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)

type gpuMount struct {
	Destination string `json:"destination"`
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	ReadOnly    bool   `json:"read_only"`
	content     []byte
}

type gpuContract struct {
	SchemaVersion int        `json:"schema_version"`
	RootDigest    string     `json:"root_digest"`
	ImageDigest   string     `json:"image_digest"`
	Platform      string     `json:"platform"`
	NodeID        string     `json:"node_id"`
	ObservedAt    time.Time  `json:"observed_at"`
	DriverVersion string     `json:"driver_version"`
	Complete      bool       `json:"complete"`
	CDIDigest     string     `json:"cdi_digest,omitempty"`
	CDIDevices    []string   `json:"cdi_devices,omitempty"`
	Mounts        []gpuMount `json:"mounts"`
	hash          string
}

// GPUReport is deliberately NOT a standard Report. Its verdict is scoped to
// projected file mounts and declared driver policy, not actual CUDA execution.
type GPUReport struct {
	SchemaVersion    int       `json:"schema_version"`
	ScannerVersion   string    `json:"scanner_version,omitempty"`
	Scope            string    `json:"scope"`
	Status           Status    `json:"status"`
	NodeID           string    `json:"node_id,omitempty"`
	Platform         string    `json:"platform,omitempty"`
	RootDigest       string    `json:"root_digest,omitempty"`
	ImageDigest      string    `json:"image_digest,omitempty"`
	ContractHash     string    `json:"contract_hash,omitempty"`
	DriverVersion    string    `json:"driver_version,omitempty"`
	MinDriverVersion string    `json:"minimum_driver_version,omitempty"`
	ObservedAt       time.Time `json:"observed_at,omitempty"`
	Findings         []Finding `json:"findings"`
	ImageOnly        *Report   `json:"image_only,omitempty"`
	Projected        *Report   `json:"projected,omitempty"`
	CUDAExecuted     bool      `json:"cuda_executed"`
}

func (r GPUReport) ExitCode() int {
	switch r.Status {
	case Pass:
		return 0
	case Fail:
		return 1
	default:
		return 2
	}
}

func boundedGPUFile(file string, limit int64) ([]byte, error) {
	st, err := os.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit {
		return nil, fmt.Errorf("missing, nonregular or oversized evidence")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("cannot open evidence")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, fmt.Errorf("evidence changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != st.Size() || int64(len(b)) > limit {
		return nil, fmt.Errorf("evidence changed or exceeded limit")
	}
	return b, nil
}

func gpuVersion(v string) ([3]int, error) {
	var out [3]int
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, fmt.Errorf("driver version must contain two or three numeric components")
	}
	for i, part := range parts {
		if len(part) == 0 || len(part) > 6 {
			return out, fmt.Errorf("invalid driver version")
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return out, fmt.Errorf("invalid driver version")
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return out, fmt.Errorf("invalid driver version")
		}
		out[i] = n
	}
	return out, nil
}

func gpuDriverMeets(actual, minimum [3]int) bool {
	for i := range actual {
		if actual[i] != minimum[i] {
			return actual[i] > minimum[i]
		}
	}
	return true
}

func parseGPUContract(b []byte, bundle, nodeID string, now time.Time, maxAge time.Duration) (*gpuContract, error) {
	var g gpuContract
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("invalid GPU contract JSON")
	}
	if g.SchemaVersion != 1 || !validDigest(g.RootDigest) || !validDigest(g.ImageDigest) ||
		(g.Platform != "linux/amd64" && g.Platform != "linux/arm64") || !gpuNodeName.MatchString(nodeID) ||
		g.NodeID != nodeID || !g.Complete || g.ObservedAt.IsZero() || maxAge <= 0 ||
		maxAge > 24*time.Hour || g.ObservedAt.After(now) || now.Sub(g.ObservedAt) > maxAge {
		return nil, fmt.Errorf("GPU contract is incomplete, stale, future-dated, or not bound to the expected node/platform/digests")
	}
	if g.CDIDigest != "" && (!validDigest(g.CDIDigest) || len(g.CDIDevices) == 0 || len(g.CDIDevices) > 32) { return nil, fmt.Errorf("invalid CDI provenance") }
 if _, err := gpuVersion(g.DriverVersion); err != nil {
		return nil, err
	}
	if len(g.Mounts) == 0 || len(g.Mounts) > 32 {
		return nil, fmt.Errorf("GPU contract must contain 1-32 explicit read-only library mounts")
	}
	dir, err := os.Lstat(bundle)
	if err != nil || !dir.IsDir() || dir.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("GPU evidence bundle must be a directory")
	}
	seen := map[string]bool{}
	total, cuda := int64(0), false
	for i := range g.Mounts {
		m := &g.Mounts[i]
		if len(m.Destination) > 4096 || !strings.HasPrefix(m.Destination, "/") ||
			path.Clean(m.Destination) != m.Destination || strings.ContainsAny(m.Destination, "\x00\r\n\t\\") ||
			!gpuLibraryName.MatchString(path.Base(m.Destination)) || seen[m.Destination] ||
			!gpuEvidenceName.MatchString(m.File) || !validDigest(m.SHA256) || !m.ReadOnly {
			return nil, fmt.Errorf("invalid or duplicate read-only GPU library destination/evidence")
		}
		seen[m.Destination] = true
		cuda = cuda || path.Base(m.Destination) == "libcuda.so.1"
		limit := min(int64(maxGPULibrary), int64(maxGPUBytes)-total)
		m.content, err = boundedGPUFile(filepath.Join(bundle, m.File), limit)
		if err != nil || shaBytes(m.content) != m.SHA256 {
			return nil, fmt.Errorf("GPU library bytes missing or digest mismatch")
		}
		total += int64(len(m.content))
	}
	if !cuda {
		return nil, fmt.Errorf("compute preflight requires an explicit libcuda.so.1 mount")
	}
	// Bind observed values and verified byte digests; never include source paths
	// or raw library content in a report.
	g.hash = shaBytes(append([]byte("binwake-gpu-contract-v1\x00"), b...))
	return &g, nil
}

func (g *gpuContract) overlay(f *filesystem, platform, root, digest string) *failure {
	unknown := func(msg, p string) *failure {
		return issue(Unknown, "GPU_MOUNT_UNVERIFIED", msg, p)
	}
	if g.Platform != platform || g.RootDigest != root || g.ImageDigest != digest {
		return unknown("GPU evidence does not identify the selected immutable image", "")
	}
	metadataLeft := int64(16 << 20)
	for _, m := range g.Mounts {
		// Only canonical individual file mounts are modeled. Inferred creation,
		// mount-over-directory and symlink traversal would be speculative.
		for p := path.Dir(m.Destination); p != "/"; p = path.Dir(p) {
			if n := f.nodes[p]; n == nil || n.kind != tar.TypeDir {
				return unknown("GPU mount ancestor missing or not a canonical directory", m.Destination)
			}
		}
		old := f.nodes[m.Destination]
		if old != nil && old.kind != tar.TypeReg {
			return unknown("GPU mount target is not a canonical regular file", m.Destination)
		}
		if old == nil && len(f.nodes) >= f.max {
			return unknown("GPU mount exceeds filesystem budget", m.Destination)
		}
		b := m.content
		if len(b) < 64 || !bytes.Equal(b[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			return unknown("GPU mount is not a verified ELF shared object", m.Destination)
		}
		dyn := inspectDynamic(b, int64(len(b)))
		if dyn.object.arch != strings.TrimPrefix(platform, "linux/") && dyn.object.arch != "" {
			return issue(Fail, "GPU_LIBRARY_ARCH_MISMATCH", "Runtime-injected library has the wrong architecture", m.Destination)
		}
		if dyn.problem != "" || dyn.object.objectType != 3 || dyn.object.interpreter != "" || !dyn.object.dynamic {
			return unknown("GPU mount ELF metadata or shared-object identity is unsupported", m.Destination)
		}
		if dyn.soname != path.Base(m.Destination) {
			return unknown("GPU mount SONAME does not match its declared destination", m.Destination)
		}
		abi := inspectABI(b, int64(len(b)), dyn)
		metadataLeft -= dyn.cost() + abi.cost()
		if abi.problem != "" || metadataLeft < 0 {
			return unknown("GPU mount ABI metadata unavailable or over budget", m.Destination)
		}
		f.nodes[m.Destination] = &node{kind: tar.TypeReg, mode: 0444, size: int64(len(b)),
			layer: "gpu-runtime:" + g.hash, sha: m.SHA256, exe: inspectHeader(b, int64(len(b))), dyn: &dyn, abi: &abi}
		delete(f.removed, m.Destination)
	}
	return nil
}

// GPUPreflight deliberately never upgrades generic static evidence. It runs
// the same ABI resolver in a separately bound, conditional file-mount model.
func GPUPreflight(ctx context.Context, ref, layout, contract, bundle, nodeID, minDriver string, maxAge time.Duration, now time.Time) GPUReport {
 return GPUPreflightPlugins(ctx, ref, layout, contract, bundle, nodeID, minDriver, maxAge, now, "", "")
}

// GPUPreflightPlugins checks explicitly declared plugin roots, not arbitrary dlopen calls.
func GPUPreflightPlugins(ctx context.Context, ref, layout, contract, bundle, nodeID, minDriver string, maxAge time.Duration, now time.Time, plugins, loader string) GPUReport {
	r := GPUReport{SchemaVersion: 1, Scope: "operator-supplied GPU file-mount and minimum driver policy; NOT CUDA runtime verification",
		Status: Unknown, Findings: []Finding{}, MinDriverVersion: minDriver}
	stop := func(status Status, code, msg string) GPUReport {
		r.Status = status
		r.Findings = append(r.Findings, Finding{Code: code, Message: msg})
		return r
	}
	if (ref == "") == (layout == "") || (ref != "" && !strings.Contains(ref, "@sha256:")) {
		return stop(Unknown, "GPU_INPUT_INVALID", "Select an immutable registry digest or an OCI layout")
	}
	b, err := boundedGPUFile(contract, maxGPUContract)
	if err != nil {
		return stop(Unknown, "GPU_CONTRACT_UNVERIFIED", err.Error())
	}
	g, err := parseGPUContract(b, bundle, nodeID, now, maxAge)
	if err != nil {
		return stop(Unknown, "GPU_CONTRACT_UNVERIFIED", err.Error())
	}
	r.NodeID, r.Platform, r.RootDigest, r.ImageDigest = g.NodeID, g.Platform, g.RootDigest, g.ImageDigest
	r.ContractHash, r.DriverVersion, r.ObservedAt = g.hash, g.DriverVersion, g.ObservedAt
	minimum, err := gpuVersion(minDriver)
	if err != nil {
		return stop(Unknown, "GPU_DRIVER_POLICY_UNVERIFIED", err.Error())
	}
	actual, _ := gpuVersion(g.DriverVersion)
	o := DefaultOptions()
	o.Platform, o.RequirePlatforms, o.Dependencies, o.ABI = g.Platform, g.Platform, true, true
 o.Plugins, o.PluginLoader = plugins, loader
 if plugins != "" { r.Scope += "; declared independent plugin roots only, not actual dlopen invocation" }
 if err := o.Validate(); err != nil { return stop(Unknown, "GPU_PLUGIN_POLICY_INVALID", err.Error()) }
	base := Scan(ctx, ref, layout, o)
	r.ImageOnly = &base
	if gpuSelectedResult(base, g) == nil {
		return stop(Unknown, "GPU_IMAGE_UNVERIFIED", "Static inspection did not establish the expected root and single selected child")
	}
	if !gpuDriverMeets(actual, minimum) {
		return stop(Fail, "GPU_DRIVER_TOO_OLD", "Observed driver version is below the operator-declared minimum")
	}
	o.gpu = g
	o.GPUContractHash = shaBytes([]byte(g.hash + "\x00" + minDriver))
	projected := Scan(ctx, ref, layout, o)
	r.Projected = &projected
	selected := gpuSelectedResult(projected, g)
	if selected == nil {
		return stop(Unknown, "GPU_IMAGE_UNVERIFIED", "Projected inspection did not establish the same immutable image")
	}
	if projected.Status != Pass {
		return stop(projected.Status, "GPU_PROJECTED_STARTUP_NOT_PASS", "Projected static startup check did not pass; see nested findings")
	}
	// A static startup pass without a traversed CUDA driver library says
	// nothing about GPU use (e.g. dlopen or a dynamically selected entrypoint).
	for _, step := range selected.Chain {
		if step.Layer == "gpu-runtime:"+g.hash && path.Base(step.Path) == "libcuda.so.1" {
			return stop(Pass, "GPU_PROJECTED_STARTUP_MATCH", "Explicit CUDA driver library was traversed in the projected static ABI graph; native CUDA smoke test still required")
		}
	}
	return stop(Unknown, "GPU_DRIVER_NOT_TRAVERSED", "No projected libcuda.so.1 dependency was observed in the bounded startup graph; dynamic loading requires runtime evidence")
}

// Exactly one inspected child must match; explicit out-of-scope descriptors
// may be skipped, but an ambiguous or incomplete index is never accepted.
func gpuSelectedResult(r Report, g *gpuContract) *Result {
	if r.RootDigest != g.RootDigest {
		return nil
	}
	var selected *Result
	for i := range r.Results {
		x := &r.Results[i]
		if x.Status == Skipped {
			continue
		}
		if selected != nil || x.Platform != g.Platform || x.Digest != g.ImageDigest {
			return nil
		}
		selected = x
	}
	return selected
}
