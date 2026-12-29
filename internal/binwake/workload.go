package binwake

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Bind to the complete normalized PodSpec, not a lossy projection of the
// launch fields. Include the selected role/name; never include metadata
// status or API-assigned resource versions. Defaulting/mutation changes
// the hash, so attest the actual API-dry-run/defaulted PodSpec.
func rawPodSpec(value any) (map[string]any, error) {
	m, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid workload object")
	}
	spec, _ := m["spec"].(map[string]any)
	switch m["kind"] {
	case "Pod":
	case "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet":
		tpl, _ := spec["template"].(map[string]any)
		spec, _ = tpl["spec"].(map[string]any)
	case "CronJob":
		job, _ := spec["jobTemplate"].(map[string]any)
		js, _ := job["spec"].(map[string]any)
		tpl, _ := js["template"].(map[string]any)
		spec, _ = tpl["spec"].(map[string]any)
	default:
		return nil, fmt.Errorf("unsupported workload kind")
	}
	if spec == nil {
		return nil, fmt.Errorf("missing PodSpec")
	}
	return spec, nil
}

func bindDeployment(d *Deployment, value any) error {
	m, _ := value.(map[string]any)
	meta, _ := m["metadata"].(map[string]any)
	d.Namespace, _ = meta["namespace"].(string)
	if d.Namespace == "" {
		d.Namespace = "default"
	}
	spec, err := rawPodSpec(value)
	if err != nil {
		return err
	}
	// Namespace and metadata are not part of this spec contract. External
	// namespace-dependent objects are deliberately not treated as verified.
	count := 0
	for _, role := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list, _ := spec[role].([]any)
		for _, obj := range list {
			c, _ := obj.(map[string]any)
			if c["name"] == d.Name {
				d.Role = role
				count++
			}
		}
	}
	if count != 1 {
		return fmt.Errorf("ambiguous selected container role")
	}
	b, err := json.Marshal(struct {
		Version string         `json:"version"`
		Spec    map[string]any `json:"spec"`
		Name    string         `json:"name"`
		Role    string         `json:"role"`
	}{"pod-spec-v1", spec, d.Name, d.Role})
	if err != nil {
		return err
	}
	d.Hash = shaBytes(b)
	return nil
}

// Parse every named container across rendered documents. Each gets its own
// policy-bound report and attestation; no duplicate name is silently skipped.
func ParseWorkloads(b []byte) ([]*Deployment, error) {
	if len(b) > maxDeploymentBytes {
		return nil, fmt.Errorf("deployment exceeds size limit")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var result []*Deployment
	for i := 0; i < 64; i++ {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			if len(result) == 0 {
				return nil, fmt.Errorf("no workload containers")
			}
			return result, nil
		}
		if err != nil {
			return nil, err
		}
		if len(node.Content) == 0 {
			continue
		}
		count := 0
		value, err := yamlValue(node.Content[0], 0, &count)
		if err != nil {
			return nil, err
		}
		if value == nil {
			continue
		}
		m, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid workload")
		}
		switch m["kind"] {
		case "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "CronJob":
		default:
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		var w workload
		if err = json.Unmarshal(raw, &w); err != nil {
			return nil, err
		}
		spec, err := rawPodSpec(value)
		if err != nil {
			return nil, err
		}
		names := map[string]bool{}
		if len(result) >= 256 {
			return nil, fmt.Errorf("workload container budget exceeded")
		}
		for _, role := range []string{"containers", "initContainers", "ephemeralContainers"} {
			items, _ := spec[role].([]any)
			for _, item := range items {
				c, ok := item.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("invalid container")
				}
				name, ok := c["name"].(string)
				if !ok || name == "" || names[name] {
					return nil, fmt.Errorf("missing or duplicate container name")
				}
				names[name] = true
				d, err := deploymentFromWorkload(w, name)
				if err != nil {
					return nil, err
				}
				if err = bindDeployment(d, value); err != nil {
					return nil, err
				}
				result = append(result, d)
				if len(result) > 256 {
					return nil, fmt.Errorf("workload container budget exceeded")
				}
			}
		}
	}
	return nil, fmt.Errorf("rendered document count exceeds limit")
}
func (d *Deployment) Image() string { return d.image }

// Match Kubernetes $(NAME) and $$ syntax without assuming service/default
// env. Bound output (including repeated expansions) to prevent amplification.
func expandKubeValue(s string, values map[string]string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				out.WriteByte('$')
				i += 2
				continue
			}
			if s[i+1] == '(' {
				end := strings.IndexByte(s[i+2:], ')')
				if end < 0 {
					return "", fmt.Errorf("unterminated expansion")
				}
				name := s[i+2 : i+2+end]
				value, ok := values[name]
				if !ok {
					return "", fmt.Errorf("unknown expansion")
				}
				if len(value) > 65536-out.Len() {
					return "", fmt.Errorf("expanded value exceeds budget")
				}
				out.WriteString(value)
				i += end + 3
				continue
			}
		}
		if out.Len() >= 65536 {
			return "", fmt.Errorf("expanded value exceeds budget")
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), nil
}
