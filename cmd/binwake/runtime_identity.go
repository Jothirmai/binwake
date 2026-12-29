// Runtime identity verification is opt-in. It binds operator-captured runtime
// metadata to a digest-verified OCI graph, never to a tag or the node name alone.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"binwake/internal/binwake"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const maxProofBytes = 4 << 20
const maxProofNodes = 64

type manifestProof struct {
	SchemaVersion int               `json:"schema_version"`
	Root          string            `json:"root_digest"`
	Manifests     map[string][]byte `json:"manifests"`
}
type manifestShape struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     types.MediaType `json:"mediaType"`
	Manifests     []v1.Descriptor `json:"manifests"`
	Config        *v1.Descriptor  `json:"config"`
}

func manifestSHA(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func graphLeaves(root string, load func(string) ([]byte, error)) (map[string]string, error) {
	leaves, seen := map[string]string{}, map[string]bool{}
	total := 0
	var walk func(string, int64, types.MediaType, int) error
	walk = func(d string, size int64, media types.MediaType, depth int) error {
		if !evidenceDigest(d) || depth > 4 || size < -1 || size > maxProofBytes {
			return fmt.Errorf("invalid manifest descriptor")
		}
		if seen[d] {
			return fmt.Errorf("repeated or cyclic manifest descriptor")
		}
		if len(seen) >= maxProofNodes {
			return fmt.Errorf("manifest graph exceeds limit")
		}
		raw, err := load(d)
		if err != nil || len(raw) == 0 || len(raw) > maxProofBytes || manifestSHA(raw) != d || (size >= 0 && int64(len(raw)) != size) || !uniqueJSON(raw) {
			return fmt.Errorf("manifest bytes do not match descriptor")
		}
		total += len(raw)
		if total > maxProofBytes {
			return fmt.Errorf("manifest proof exceeds byte limit")
		}
		var m manifestShape
		if json.Unmarshal(raw, &m) != nil || m.SchemaVersion != 2 || (media != "" && m.MediaType != "" && media != m.MediaType) {
			return fmt.Errorf("unsupported manifest schema")
		}
		if m.MediaType != "" {
			media = m.MediaType
		}
		seen[d] = true
		if m.Config != nil && len(m.Manifests) == 0 && (media == "" || media.IsImage()) {
			if !evidenceDigest(m.Config.Digest.String()) || !m.Config.MediaType.IsConfig() || m.Config.Size < 0 || len(m.Config.URLs) != 0 {
				return fmt.Errorf("invalid config descriptor")
			}
			leaves[d] = m.Config.Digest.String()
			return nil
		}
		if m.Config != nil || len(m.Manifests) == 0 || (media != "" && !media.IsIndex()) || len(m.Manifests) > maxProofNodes {
			return fmt.Errorf("unsupported manifest graph node")
		}
		for _, child := range m.Manifests {
			if child.Size <= 0 || len(child.URLs) != 0 || (!child.MediaType.IsImage() && !child.MediaType.IsIndex()) {
				return fmt.Errorf("unverifiable child descriptor")
			}
			if err := walk(child.Digest.String(), child.Size, child.MediaType, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root, -1, "", 0); err != nil {
		return nil, err
	}
	return leaves, nil
}

func verifyManifestGraph(raw []byte, root, child, config string) bool {
	if len(raw) == 0 || len(raw) > 8<<20 || !uniqueJSON(raw) || !evidenceDigest(root) || !evidenceDigest(child) || !evidenceDigest(config) {
		return false
	}
	var p manifestProof
	if json.Unmarshal(raw, &p) != nil || p.SchemaVersion != 1 || p.Root != root || len(p.Manifests) == 0 || len(p.Manifests) > maxProofNodes {
		return false
	}
	used := map[string]bool{}
	leaves, err := graphLeaves(root, func(d string) ([]byte, error) {
		b, ok := p.Manifests[d]
		if !ok {
			return nil, fmt.Errorf("missing manifest")
		}
		used[d] = true
		return b, nil
	})
	if err != nil || len(used) != len(p.Manifests) || leaves[child] != config {
		return false
	}
	// A config digest is not a manifest digest. If multiple children share
	// the config, a config-only runtime identity cannot distinguish them.
	for d, c := range leaves {
		if d != child && c == config {
			return false
		}
	}
	return true
}

func manifestProofCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("manifest-proof", flag.ContinueOnError)
	f.SetOutput(errOut)
	image := f.String("image", "", "immutable registry image reference")
	if f.Parse(args) != nil || f.NArg() != 0 || *image == "" {
		return 2
	}
	ref, err := name.NewDigest(*image)
	if err != nil || !evidenceDigest(ref.DigestStr()) {
		fmt.Fprintln(errOut, "Manifest proof requires a sha256-pinned registry image")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p := manifestProof{SchemaVersion: 1, Root: ref.DigestStr(), Manifests: map[string][]byte{}}
	_, err = graphLeaves(p.Root, func(d string) ([]byte, error) {
		child := ref.Context().Digest(d)
		desc, e := remote.Get(child, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
		if e != nil {
			return nil, e
		}
		p.Manifests[d] = desc.Manifest
		return desc.Manifest, nil
	})
	if err != nil {
		fmt.Fprintln(errOut, "Manifest graph could not be fully verified")
		return 2
	}
	if json.NewEncoder(out).Encode(p) != nil {
		return 2
	}
	return 0
}

func identityDigest(value string) string {
	// Only the last digest of known CRI/Docker identity representations.
	if d := digestSuffix(value); evidenceDigest(d) {
		return d
	}
	for _, prefix := range []string{"docker://", "containerd://", "cri-o://"} {
		value = strings.TrimPrefix(value, prefix)
	}
	if evidenceDigest(value) {
		return value
	}
	return ""
}
func knownIdentity(value, root, child, config string) bool {
	d := identityDigest(value)
	return d != "" && (d == root || d == child || d == config)
}

func verifyRuntimeIdentity(inputs observationInputs, actual *observedContainer, uid, namespace, pod, container, platform, root string, selected *binwake.Result) bool {
	if actual == nil || selected == nil || !uniqueJSON(inputs.runtime) || !verifyManifestGraph(inputs.manifest, root, selected.Digest, selected.ConfigDigest) {
		return false
	}
	config, child := selected.ConfigDigest, selected.Digest
	manifestAnchored := func(s string) bool { d := digestSuffix(s); return d == root || d == child }
	if !knownIdentity(actual.ImageID, root, child, config) {
		return false
	}
	labelsMatch := func(labels map[string]string) bool {
		return labels["io.kubernetes.pod.uid"] == uid && labels["io.kubernetes.pod.name"] == pod && labels["io.kubernetes.pod.namespace"] == namespace && labels["io.kubernetes.container.name"] == container
	}
	if inputs.runtimeKind == "containerd" || inputs.runtimeKind == "cri-o" {
		var snap struct {
			Status struct {
				ID, ImageRef, ImageID, State string
				StartedAt, FinishedAt        json.RawMessage
				ExitCode                     *int
				Image                        struct{ Image string }
				Labels                       map[string]string
			}
		}
		if json.Unmarshal(inputs.runtime, &snap) != nil || snap.Status.ID == "" || actual.ContainerID != inputs.runtimeKind+"://"+snap.Status.ID || !labelsMatch(snap.Status.Labels) {
			return false
		}
		// CRI imageRef/imageId may denote the index, the child, or config.
		// Require the actual container's config identity, not inspecti of an
		// unrelated image on the node. Ref variants must be consistent.
		if snap.Status.ImageRef == "" || !knownIdentity(snap.Status.ImageRef, root, child, config) || (snap.Status.ImageID != "" && !knownIdentity(snap.Status.ImageID, root, child, config)) {
			return false
		}
		if !matchesCRIState(actual, snap.Status.State, snap.Status.StartedAt, snap.Status.FinishedAt, snap.Status.ExitCode) {
			return false
		}
		if snap.Status.Image.Image != "" && !knownIdentity(snap.Status.Image.Image, root, child, config) {
			return false
		}
		// An explicit bare CRI config digest in either identity field proves
		// the selected config; an index-only ref by itself never does.
		return (manifestAnchored(actual.ImageID) || manifestAnchored(snap.Status.ImageRef)) && (snap.Status.ImageID == config || snap.Status.ImageRef == config)
	}
	if inputs.runtimeKind == "docker" {
		type containerInspect struct {
			ID, Image string
			State     struct {
				Running               bool
				Status                string
				StartedAt, FinishedAt time.Time
				ExitCode              *int
				OOMKilled             bool
				Error                 string
			}
			Config struct {
				Image  string
				Labels map[string]string
			}
		}
		var records []containerInspect
		if json.Unmarshal(inputs.runtime, &records) != nil || len(records) != 1 {
			return false
		}
		s := records[0]
		stateOK := false
		if !s.State.OOMKilled && s.State.Error == "" {
			if a := actual.State.Running; a != nil && actual.State.Terminated == nil {
				stateOK = s.State.Running && s.State.Status == "running" && sameSecond(s.State.StartedAt, a.StartedAt)
			}
			if a := actual.State.Terminated; a != nil && actual.State.Running == nil {
				stateOK = !s.State.Running && s.State.Status == "exited" && s.State.ExitCode != nil && a.ExitCode != nil && *s.State.ExitCode == *a.ExitCode && sameSecond(s.State.StartedAt, a.StartedAt) && sameSecond(s.State.FinishedAt, a.FinishedAt)
			}
		}
		return stateOK && manifestAnchored(actual.ImageID) && s.ID != "" && actual.ContainerID == "docker://"+s.ID && labelsMatch(s.Config.Labels) && s.Image == config && knownIdentity(s.Config.Image, root, child, config)
	}
	return false
}

// CRI protobuf JSON timestamps are integer nanoseconds, commonly encoded as
// decimal strings; Kubernetes timestamps may have second precision.
func criTime(raw json.RawMessage) time.Time {
	s := strings.Trim(string(raw), `"`)
	n, err := strconv.ParseInt(s, 10, 64)
	if err == nil && n > 0 {
		return time.Unix(0, n)
	}
	// Current crictl can render CRI timestamps as RFC3339Nano instead
	// of raw protobuf nanoseconds. Both forms describe the same instant.
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Unix() <= 0 {
		return time.Time{}
	}
	return t
}
func sameSecond(a, b time.Time) bool { return !a.IsZero() && !b.IsZero() && a.Unix() == b.Unix() }
func matchesCRIState(a *observedContainer, state string, started, finished json.RawMessage, exit *int) bool {
	if a.State.Waiting != nil {
		return false
	}
	if r := a.State.Running; r != nil && a.State.Terminated == nil {
		return state == "CONTAINER_RUNNING" && sameSecond(criTime(started), r.StartedAt)
	}
	if t := a.State.Terminated; t != nil && a.State.Running == nil {
		return state == "CONTAINER_EXITED" && exit != nil && t.ExitCode != nil && *exit == *t.ExitCode && sameSecond(criTime(started), t.StartedAt) && sameSecond(criTime(finished), t.FinishedAt)
	}
	return false
}

// Verify declared runtime mount destinations and access modes. Kubelet adds
// other system mounts, so do not treat this as an inventory or byte-level
// filesystem attestation. Missing/ambiguous declared mounts fail closed.
func verifyRuntimeMounts(inputs observationInputs, expected []binwake.RuntimeMountExpectation) bool {
	if len(expected) == 0 {
		return true
	}
	if !uniqueJSON(inputs.runtime) {
		return false
	}
	type mount struct {
		Path     string
		ReadOnly *bool
	}
	var mounts []mount
	if inputs.runtimeKind == "containerd" || inputs.runtimeKind == "cri-o" {
		var snapshot struct {
			Status struct {
				Mounts []struct {
					ContainerPath string
					Readonly      *bool
				}
			}
		}
		if json.Unmarshal(inputs.runtime, &snapshot) != nil {
			return false
		}
		for _, m := range snapshot.Status.Mounts {
			mounts = append(mounts, mount{m.ContainerPath, m.Readonly})
		}
	} else if inputs.runtimeKind == "docker" {
		var arr []struct {
			Mounts []struct {
				Destination string
				RW          *bool
			}
		}
		if json.Unmarshal(inputs.runtime, &arr) != nil || len(arr) != 1 {
			return false
		}
		for _, m := range arr[0].Mounts {
			if m.RW == nil {
				mounts = append(mounts, mount{m.Destination, nil})
				continue
			}
			ro := !*m.RW
			mounts = append(mounts, mount{m.Destination, &ro})
		}
	} else {
		return false
	}
	if len(mounts) > 512 {
		return false
	}
	for _, want := range expected {
		count := 0
		for _, got := range mounts {
			if got.Path == want.Path {
				if got.ReadOnly == nil || *got.ReadOnly != want.ReadOnly {
					return false
				}
				count++
			}
		}
		if count != 1 {
			return false
		}
	}
	return true
}
