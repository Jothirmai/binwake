package binwake

import (
	"encoding/json"
	"io"
	"sort"
	"strings"
)

// WriteCycloneDX exports only verified observed objects, not a package SBOM.
// Incomplete composition is unconditional, including for passing scans.
func WriteCycloneDX(w io.Writer, r Report) error {
	type property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type hash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	type component struct {
		Type       string     `json:"type"`
		Ref        string     `json:"bom-ref"`
		Name       string     `json:"name"`
		Hashes     []hash     `json:"hashes,omitempty"`
		Properties []property `json:"properties,omitempty"`
	}
	props := func(k, v string) property { return property{"binwake:" + k, v} }
	root := component{Type: "container", Name: "OCI image", Ref: "binwake:image:" + shaBytes([]byte(r.RootDigest+"\x00"+r.Image)), Properties: []property{props("scope", "observed startup objects only; not a complete package inventory"), props("status", string(r.Status)), props("policy-hash", r.PolicyHash), props("tool-version", r.ToolVersion)}}
	if validDigest(r.RootDigest) {
		root.Hashes = []hash{{"SHA-256", r.RootDigest[7:]}}
	}
	refs := []string{}
	components := []component{}
	platforms := map[string]bool{}
	for _, x := range r.Results {
		if x.Status == Skipped || !validDigest(x.Digest) {
			continue
		}
		id := x.Digest + "\x00" + x.Platform
		if platforms[id] {
			continue
		}
		platforms[id] = true
		p := component{Type: "container", Name: x.Platform, Ref: "binwake:platform:" + shaBytes([]byte(id)), Hashes: []hash{{"SHA-256", x.Digest[7:]}}, Properties: []property{props("status", string(x.Status)), props("platform", x.Platform)}}
		refs = append(refs, p.Ref)
		seen := map[string]bool{}
		for _, s := range x.Chain {
			if !validDigest(s.SHA256) || !validDigest(s.Layer) || !strings.HasPrefix(s.Path, "/") {
				continue
			}
			key := strings.Join([]string{id, s.Path, s.SHA256, s.Layer, s.Role, s.Process, s.RequiredBy, s.Needed}, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			components = append(components, component{Type: "file", Name: s.Path, Ref: "binwake:file:" + shaBytes([]byte(key)), Hashes: []hash{{"SHA-256", s.SHA256[7:]}}, Properties: []property{props("platform", x.Platform), props("manifest", x.Digest), props("role", s.Role), props("architecture", s.Architecture), props("format", s.Format), props("layer", s.Layer), props("process", s.Process), props("required-by", s.RequiredBy), props("needed", s.Needed)}})
		}
		components = append(components, p)
	}
	sort.Slice(components, func(i, j int) bool { return components[i].Ref < components[j].Ref })
	sort.Strings(refs)
	refs = append([]string{root.Ref}, refs...)
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(map[string]any{"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": map[string]any{"component": root}, "components": components, "compositions": []any{map[string]any{"aggregate": "incomplete", "assemblies": refs}}})
}
