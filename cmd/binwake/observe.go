package main

// Observe an operator-provided Kubernetes API snapshot. This does not start,
// mutate, or contact a cluster, and never issues a passing static attestation.
import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"binwake/internal/binwake"
)

type observedState struct {
	Waiting    *struct{ Reason string }
	Running    *struct{ StartedAt time.Time }
	Terminated *struct {
		ExitCode              *int
		Reason                string
		StartedAt, FinishedAt time.Time
	}
}
type observedContainer struct {
	Name, ImageID, ContainerID string
	Ready                      bool
	RestartCount               int
	State                      observedState
}
type observedCondition struct{ Type, Status string }
type observedPod struct {
	Kind     string
	Metadata struct {
		Name, Namespace, UID, ResourceVersion string
		DeletionTimestamp                     *time.Time
	}
	Spec   struct{ NodeName string }
	Status struct {
		Phase                                                                string
		ContainerStatuses, InitContainerStatuses, EphemeralContainerStatuses []observedContainer
		Conditions                                                           []observedCondition
	}
}
type observedNode struct {
	Kind     string
	Metadata struct {
		Name, UID, ResourceVersion string
		Labels                     map[string]string
	}
	Status struct {
		NodeInfo   struct{ Architecture, OperatingSystem, KernelVersion, ContainerRuntimeVersion string }
		Conditions []observedCondition
	}
}
type deploymentObservation struct {
	EvidenceKind        string         `json:"evidence_kind"`
	Status              binwake.Status `json:"status"`
	StaticStatus        binwake.Status `json:"static_status"`
	Message             string         `json:"message"`
	Digest              string         `json:"digest,omitempty"`
	ContractHash        string         `json:"contract_hash,omitempty"`
	PolicyHash          string         `json:"policy_hash,omitempty"`
	Platform            string         `json:"platform,omitempty"`
	KernelRelease       string         `json:"kernel_release,omitempty"`
	PodUID              string         `json:"pod_uid,omitempty"`
	PodResourceVersion  string         `json:"pod_resource_version,omitempty"`
	NodeUID             string         `json:"node_uid,omitempty"`
	NodeResourceVersion string         `json:"node_resource_version,omitempty"`
	ContainerID         string         `json:"container_id,omitempty"`
	ContextBinding      string         `json:"context_binding,omitempty"`
	ManifestDigest      string         `json:"manifest_digest,omitempty"`
	ConfigDigest        string         `json:"config_digest,omitempty"`
	RuntimeIdentity     string         `json:"runtime_identity,omitempty"`
	RuntimeMounts       string         `json:"runtime_mounts,omitempty"`
	Mode                string         `json:"mode"`
	ExpectedExit        *int           `json:"expected_exit,omitempty"`
	ExitCode            *int           `json:"exit_code,omitempty"`
}

func digestSuffix(s string) string {
	if _, d, ok := strings.Cut(s, "@"); ok {
		return d
	}
	// Some CRI implementations return a bare config digest. Do not treat it
	// as manifest provenance; require a repository-qualified image ID.
	return ""
}
func conditionTrue(cs []observedCondition, kind string) bool {
	count := 0
	for _, c := range cs {
		if c.Type == kind {
			if c.Status != "True" {
				return false
			}
			count++
		}
	}
	return count == 1
}
func observeDeployment(podBytes, nodeBytes []byte, report binwake.Report, container, mode string, expected int, currentVersion string) deploymentObservation {
	return observeDeploymentWithEvidence(podBytes, nodeBytes, report, container, mode, expected, currentVersion, observationInputs{})
}

type observationInputs struct {
	objects           []json.RawMessage
	contextKey        []byte
	runtime, manifest []byte
	runtimeKind       string
}

func observeDeploymentWithEvidence(podBytes, nodeBytes []byte, report binwake.Report, container, mode string, expected int, currentVersion string, inputs observationInputs) deploymentObservation {
	e := deploymentObservation{EvidenceKind: "operator-kubernetes-api-snapshot", Status: binwake.Unknown, StaticStatus: report.Status, Mode: mode, Digest: report.RootDigest, ContractHash: report.ContractHash, PolicyHash: report.PolicyHash}
	if mode == "exit" {
		e.ExpectedExit = &expected
	}
	unknown := func(msg string) deploymentObservation { e.Message = msg; return e }
	if report.Status == binwake.Fail {
		return unknown("Confirmed static failure cannot be cleared by runtime observation")
	}
	if report.Status != binwake.Pass && report.Status != binwake.Unknown || report.SchemaVersion != 1 || report.ToolVersion != currentVersion || !evidenceDigest(report.ContractHash) || !evidenceDigest(report.PolicyHash) || !evidenceDigest(report.RootDigest) || report.CommandOverride != "" || container == "" {
		return unknown("Matching versioned deployment-bound static report required")
	}
	bound := false
	for _, c := range report.Checks {
		if c == "external-context" {
			bound = true
		}
	}
	if bound && len(inputs.objects) == 0 || !bound && len(inputs.objects) != 0 {
		return unknown("Matching external context snapshot required for the original static binding")
	}
	var p observedPod
	var n observedNode
	if !uniqueJSON(podBytes) || !uniqueJSON(nodeBytes) || json.Unmarshal(podBytes, &p) != nil || json.Unmarshal(nodeBytes, &n) != nil || p.Kind != "Pod" || n.Kind != "Node" || p.Metadata.UID == "" || p.Metadata.ResourceVersion == "" || n.Metadata.UID == "" || n.Metadata.ResourceVersion == "" || p.Spec.NodeName == "" || p.Spec.NodeName != n.Metadata.Name || p.Metadata.DeletionTimestamp != nil {
		return unknown("Incomplete or mismatched live Pod/Node snapshot")
	}
	platform := "linux/" + n.Status.NodeInfo.Architecture
	if n.Status.NodeInfo.OperatingSystem != "linux" || n.Metadata.Labels["kubernetes.io/os"] != "linux" || n.Metadata.Labels["kubernetes.io/arch"] != n.Status.NodeInfo.Architecture {
		return unknown("Node platform label and nodeInfo disagree")
	}
	var selected *binwake.Result
	for i := range report.Results {
		r := &report.Results[i]
		if r.Status == binwake.Skipped {
			continue
		}
		if selected != nil || r.Platform != platform || r.Status != binwake.Pass && r.Status != binwake.Unknown {
			return unknown("Expected one matching platform result without static failure")
		}
		selected = r
	}
	if selected == nil || !evidenceDigest(selected.Digest) {
		return unknown("Static report lacks a verified child manifest digest")
	}
	profile := binwake.TargetProfile{SchemaVersion: 1, Platform: platform, KernelRelease: n.Status.NodeInfo.KernelVersion, ObservedAt: time.Now().UTC(), Source: "local-linux-uname"}
	kernel, err := profile.Validate()
	if err != nil || report.TargetKernel != "" && report.TargetKernel != kernel {
		return unknown("Node kernel cannot establish the static target profile")
	}
	// Remove only scheduler-assigned nodeName. Any other actual PodSpec
	// mutation must produce a distinct static contract.
	var raw map[string]any
	dec := json.NewDecoder(strings.NewReader(string(podBytes)))
	dec.UseNumber()
	if dec.Decode(&raw) != nil {
		return unknown("Invalid Pod snapshot")
	}
	spec, ok := raw["spec"].(map[string]any)
	if !ok {
		return unknown("PodSpec missing")
	}
	delete(spec, "nodeName")
	delete(raw, "status")
	b, err := json.Marshal(raw)
	if err != nil {
		return unknown("Cannot normalize PodSpec")
	}
	d, err := binwake.ParseDeployment(b, container)
	if err != nil || digestSuffix(d.Image()) != report.RootDigest {
		return unknown("Actual PodSpec differs from the exact static deployment contract")
	}
	if bound {
		if err := d.BindContext(inputs.objects, inputs.contextKey); err != nil {
			return unknown("External context could not be independently rebound")
		}
	}
	if d.Hash != report.ContractHash {
		return unknown("Actual PodSpec differs from the exact static deployment contract")
	}
	if bound {
		e.ContextBinding = "immutable-resources-rebound"
	} else {
		e.ContextBinding = "not-bound"
	}
	cs := p.Status.ContainerStatuses
	switch d.Role {
	case "initContainers":
		cs = p.Status.InitContainerStatuses
	case "ephemeralContainers":
		cs = p.Status.EphemeralContainerStatuses
	}
	var actual *observedContainer
	for i := range cs {
		if cs[i].Name == container {
			if actual != nil {
				return unknown("Duplicate container status")
			}
			actual = &cs[i]
		}
	}
	if actual == nil || actual.ContainerID == "" || actual.RestartCount != 0 {
		return unknown("Container runtime digest, ID or restart history is not established")
	}
	if len(inputs.runtime) != 0 || len(inputs.manifest) != 0 {
		if !strings.HasPrefix(n.Status.NodeInfo.ContainerRuntimeVersion, inputs.runtimeKind+"://") || !verifyRuntimeIdentity(inputs, actual, p.Metadata.UID, p.Metadata.Namespace, p.Metadata.Name, container, platform, report.RootDigest, selected) {
			return unknown("Runtime identity does not establish the exact selected manifest")
		}
		mounts, mountErr := d.RuntimeMounts()
		if mountErr != nil || !verifyRuntimeMounts(inputs, mounts) {
			return unknown("Declared mount destinations or access modes are not established by runtime metadata")
		}
		if len(mounts) > 0 {
			e.RuntimeMounts = "declared-destination-and-access-verified"
		}
		e.RuntimeIdentity = inputs.runtimeKind + "-config-and-manifest-proof"
	} else {
		if digestSuffix(actual.ImageID) != selected.Digest {
			return unknown("Container runtime child manifest digest is not established")
		}
		if bound {
			mounts, err := d.RuntimeMounts()
			if err != nil || len(mounts) > 0 {
				return unknown("Bound mounted context requires independent runtime mount metadata")
			}
		}
		e.RuntimeIdentity = "pod-child-manifest"
	}
	e.ManifestDigest = selected.Digest
	e.ConfigDigest = selected.ConfigDigest
	e.Platform = platform
	e.KernelRelease = n.Status.NodeInfo.KernelVersion
	e.PodUID = p.Metadata.UID
	e.PodResourceVersion = p.Metadata.ResourceVersion
	e.NodeUID = n.Metadata.UID
	e.NodeResourceVersion = n.Metadata.ResourceVersion
	e.ContainerID = actual.ContainerID
	if mode == "ready" {
		if d.Role != "containers" || actual.State.Running == nil || actual.State.Running.StartedAt.IsZero() || !actual.Ready || p.Status.Phase != "Running" || !conditionTrue(p.Status.Conditions, "Ready") || !conditionTrue(n.Status.Conditions, "Ready") {
			return unknown("Selected container and Pod are not observed ready")
		}
		e.Status = binwake.Pass
		e.Message = "Selected digest-bound container and Pod observed ready on the declared native node"
		return e
	}
	term := actual.State.Terminated
	if term == nil || term.ExitCode == nil || term.StartedAt.IsZero() || term.FinishedAt.IsZero() || term.FinishedAt.Before(term.StartedAt) || term.Reason == "OOMKilled" || term.Reason == "ContainerCannotRun" {
		return unknown("No verified completed process observation")
	}
	e.ExitCode = term.ExitCode
	if *term.ExitCode == expected {
		e.Status = binwake.Pass
		e.Message = "Selected digest-bound process returned the declared exit code"
	} else {
		e.Status = binwake.Fail
		e.Message = "Observed process exit differs from the declared test expectation"
	}
	return e
}
func observeCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("observe", flag.ContinueOnError)
	f.SetOutput(errOut)
	pod := f.String("pod", "", "operator-captured live Pod JSON")
	node := f.String("node", "", "operator-captured matched Node JSON")
	report := f.String("report", "", "versioned deployment-bound static report")
	container := f.String("container", "", "selected container")
	mode := f.String("mode", "ready", "ready or exit")
	expected := f.Int("expect-exit", 0, "declared expected process exit")
	contextFile := f.String("context-file", "", "fresh immutable Kubernetes resource snapshot")
	keyFile := f.String("context-key", "", "protected context HMAC key file")
	runtimeFile := f.String("runtime-file", "", "operator-captured exact container runtime inspection JSON")
	runtimeKind := f.String("runtime-kind", "", "containerd, cri-o or docker")
	proofFile := f.String("manifest-proof", "", "digest-verified manifest graph from manifest-proof")
	if f.Parse(args) != nil || f.NArg() != 0 || *container == "" || (*mode != "ready" && *mode != "exit") || *expected < 0 || *expected > 255 {
		return 2
	}
	p, e := readLimited(*pod, 4<<20)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	n, e := readLimited(*node, 1<<20)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	var r binwake.Report
	if e = readJSON(*report, &r); e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	objects, key, e := readContextSnapshot(*contextFile, *keyFile)
	if e != nil {
		fmt.Fprintln(errOut, "Invalid external context snapshot or key")
		return 2
	}
	for _, item := range objects {
		if !uniqueJSON(item) {
			fmt.Fprintln(errOut, "Ambiguous external context object")
			return 2
		}
	}
	in := observationInputs{objects: objects, contextKey: key, runtimeKind: *runtimeKind}
	if *runtimeFile != "" || *proofFile != "" || *runtimeKind != "" {
		if *runtimeFile == "" || *proofFile == "" || (*runtimeKind != "containerd" && *runtimeKind != "cri-o" && *runtimeKind != "docker") {
			fmt.Fprintln(errOut, "Runtime file, kind and manifest proof must be supplied together")
			return 2
		}
		in.runtime, e = readLimited(*runtimeFile, 4<<20)
		if e != nil {
			fmt.Fprintln(errOut, "Invalid runtime snapshot")
			return 2
		}
		in.manifest, e = readLimited(*proofFile, 8<<20)
		if e != nil {
			fmt.Fprintln(errOut, "Invalid manifest proof")
			return 2
		}
	}
	v := observeDeploymentWithEvidence(p, n, r, *container, *mode, *expected, version, in)
	if e = json.NewEncoder(out).Encode(v); e != nil {
		return 2
	}
	return (binwake.Report{Status: v.Status}).ExitCode()
}
