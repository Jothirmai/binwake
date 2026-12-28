package binwake

import (
	"fmt"
	"sort"
	"strings"
)

type Change struct {
	Platform    string `json:"platform"`
	Kind        string `json:"kind"`
	Path        string `json:"path,omitempty"`
	Before      string `json:"before,omitempty"`
	After       string `json:"after,omitempty"`
	BeforeLayer string `json:"before_layer,omitempty"`
	AfterLayer  string `json:"after_layer,omitempty"`
	Guidance    string `json:"guidance,omitempty"`
}
type Comparison struct {
	Baseline  string   `json:"baseline"`
	Candidate string   `json:"candidate"`
	Status    Status   `json:"status"`
	Changes   []Change `json:"changes"`
}

func validDigest(d string) bool {
	if len(d) != 71 || !strings.HasPrefix(d, "sha256:") {
		return false
	}
	for _, c := range d[7:] {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// Compare evidence by platform and dependency edge. Missing evidence is
// distinguished from a proven deletion; an incomplete candidate is not a pass.
func Compare(a, b Report) Comparison {
	out := Comparison{Baseline: a.RootDigest, Candidate: b.RootDigest, Status: b.Status, Changes: []Change{}}
	if !validDigest(a.RootDigest) || !validDigest(b.RootDigest) || a.Status != Pass || a.ToolVersion != b.ToolVersion || a.PolicyHash == "" || a.PolicyHash != b.PolicyHash || a.ContractHash != b.ContractHash {
		out.Status = Unknown
		out.Changes = append(out.Changes, Change{Kind: "BASELINE_NOT_COMPARABLE", Guidance: "Require a passing baseline and matching tool version, scan policy and deployment context; use image-only reports to compare different deployment digests."})
		return out
	}
	byPlatform := func(r Report) (map[string]Result, bool) {
		m := map[string]Result{}
		for _, x := range r.Results {
			if x.Status == Skipped {
				continue
			}
			if _, ok := m[x.Platform]; ok || !supported(x.Platform) {
				return nil, false
			}
			m[x.Platform] = x
		}
		return m, len(m) > 0
	}
	old, ok := byPlatform(a)
	now, ok2 := byPlatform(b)
	if !ok || !ok2 {
		out.Status = Unknown
		out.Changes = append(out.Changes, Change{Kind: "AMBIGUOUS_PLATFORM", Guidance: "Comparison requires one result per platform."})
		return out
	}
	keys := map[string]bool{}
	for p := range old {
		keys[p] = true
	}
	for p := range now {
		keys[p] = true
	}
	platforms := []string{}
	for p := range keys {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)
	for _, p := range platforms {
		x, hasOld := old[p]
		y, hasNew := now[p]
		if !hasNew {
			out.Changes = append(out.Changes, Change{Platform: p, Kind: "PLATFORM_NOT_OBSERVED", Before: string(x.Status), Guidance: "Check platform selection and candidate index descriptors."})
			if out.Status == Pass {
				out.Status = Unknown
			}
			continue
		}
		if !hasOld {
			out.Changes = append(out.Changes, Change{Platform: p, Kind: "PLATFORM_ADDED", After: string(y.Status)})
			continue
		}
		if x.Status != y.Status {
			out.Changes = append(out.Changes, Change{Platform: p, Kind: "STATUS_CHANGED", Before: string(x.Status), After: string(y.Status)})
		}
		if x.Startup != y.Startup {
			out.Changes = append(out.Changes, Change{Platform: p, Kind: "STARTUP_CHANGED", Before: x.Startup, After: y.Startup})
		}
		key := func(s Step) string {
			return strings.Join([]string{s.Role, s.Process, s.RequiredBy, s.Needed, s.Path}, "\x00")
		}
		prev := map[string]Step{}
		for _, s := range x.Chain {
			prev[key(s)] = s
		}
		for _, s := range y.Chain {
			k := key(s)
			if before, ok := prev[k]; ok {
				if before.SHA256 != s.SHA256 || before.Layer != s.Layer {
					out.Changes = append(out.Changes, Change{Platform: p, Kind: "OBJECT_CHANGED", Path: s.Path, Before: before.SHA256, After: s.SHA256, BeforeLayer: before.Layer, AfterLayer: s.Layer, Guidance: "Inspect the candidate layer and verify its build target."})
				}
				delete(prev, k)
			} else {
				out.Changes = append(out.Changes, Change{Platform: p, Kind: "OBJECT_OBSERVED", Path: s.Path, After: s.SHA256, AfterLayer: s.Layer})
			}
		}
		for _, s := range prev {
			out.Changes = append(out.Changes, Change{Platform: p, Kind: "OBJECT_NOT_OBSERVED", Path: s.Path, Before: s.SHA256, BeforeLayer: s.Layer, Guidance: "The candidate chain did not include this object; a partial scan or changed path does not establish deletion."})
		}
		for _, f := range y.Findings {
			if y.Status != Pass {
				out.Changes = append(out.Changes, Change{Platform: p, Kind: "CANDIDATE_FINDING", Path: f.Path, After: fmt.Sprintf("%s: %s", f.Code, f.Message), AfterLayer: f.EvidenceLayer})
			}
		}
	}
	sort.SliceStable(out.Changes, func(i, j int) bool {
		a, b := out.Changes[i], out.Changes[j]
		return strings.Join([]string{a.Platform, a.Kind, a.Path, a.Before, a.After, a.BeforeLayer, a.AfterLayer}, "\x00") < strings.Join([]string{b.Platform, b.Kind, b.Path, b.Before, b.After, b.BeforeLayer, b.AfterLayer}, "\x00")
	})
	return out
}
