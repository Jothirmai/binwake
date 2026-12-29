package binwake

import (
	"archive/tar"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
)

const maxContextBytes = 4 << 20

type ContextRef struct{ Kind, Namespace, Name string }

func (r ContextRef) id() string { return r.Kind + "/" + r.Namespace + "/" + r.Name }

type contextObject struct {
	Kind       string
	Metadata   struct{ Name, Namespace, UID string }
	Immutable  bool
	Data       map[string]json.RawMessage
	BinaryData map[string][]byte
}
type boundResource struct {
	Ref        ContextRef
	UID        string
	Env, Files map[string][]byte
}
type boundMount struct {
	Path  string
	Files map[string][]byte
	Modes map[string]int64
}
type boundContext struct {
	env, envFrom  map[string]string
	mounts        []boundMount
	mutableMounts bool
	sensitive     bool
	bytes         int
}
type namedRef struct {
	Name, Key string
	Optional  bool
}
type contextSource struct {
	ConfigMapRef, SecretRef       *namedRef
	ConfigMapKeyRef, SecretKeyRef *namedRef
	Prefix                        string
}
type contextVolumeSource struct {
	Name      string
	ConfigMap *struct {
		Name        string
		Optional    bool
		DefaultMode *int64
		Items       []contextItem
	}
	Secret *struct {
		SecretName  string
		Optional    bool
		DefaultMode *int64
		Items       []contextItem
	}
}
type contextItem struct {
	Key, Path string
	Mode      *int64
}

func portableEnvName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i, r := range s {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
func contextName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return s[0] != '.' && s[0] != '-' && s[len(s)-1] != '.' && s[len(s)-1] != '-'
}
func parseContextSource(raw json.RawMessage, from bool) (ContextRef, string, string, error) {
	var x contextSource
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&x) != nil {
		return ContextRef{}, "", "", fmt.Errorf("invalid external environment reference")
	}
	var ref *namedRef
	kind := ""
	if from {
		if x.ConfigMapKeyRef != nil || x.SecretKeyRef != nil {
			return ContextRef{}, "", "", fmt.Errorf("mixed external sources")
		}
		if x.ConfigMapRef != nil && x.SecretRef == nil {
			ref = x.ConfigMapRef
			kind = "ConfigMap"
		} else if x.SecretRef != nil && x.ConfigMapRef == nil {
			ref = x.SecretRef
			kind = "Secret"
		}
	} else {
		if x.ConfigMapRef != nil || x.SecretRef != nil || x.Prefix != "" {
			return ContextRef{}, "", "", fmt.Errorf("mixed external sources")
		}
		if x.ConfigMapKeyRef != nil && x.SecretKeyRef == nil {
			ref = x.ConfigMapKeyRef
			kind = "ConfigMap"
		} else if x.SecretKeyRef != nil && x.ConfigMapKeyRef == nil {
			ref = x.SecretKeyRef
			kind = "Secret"
		}
	}
	if ref == nil || !contextName(ref.Name) || ref.Optional || (!from && ref.Key == "") {
		return ContextRef{}, "", "", fmt.Errorf("unsupported, optional or unresolved environment reference")
	}
	return ContextRef{Kind: kind, Name: ref.Name}, ref.Key, x.Prefix, nil
}

// Scratch mounts can be bound to the exact PodSpec but their contents are
// never assumed empty or immutable: an init container or the process can write.
func (d *Deployment) scratchMount(m workloadMount) bool {
	if m.Name == "" || m.SubPath != "" || m.SubPathExpr != "" || (m.MountPropagation != "" && m.MountPropagation != "None") || m.MountPath == "/" || !strings.HasPrefix(m.MountPath, "/") || path.Clean(m.MountPath) != m.MountPath || len(m.MountPath) > 4096 {
		return false
	}
	matches := 0
	for _, raw := range d.pod.Volumes {
		var nameOnly struct{ Name string }
		if json.Unmarshal(raw, &nameOnly) != nil || nameOnly.Name != m.Name {
			continue
		}
		matches++
		var v struct {
			Name     string
			EmptyDir *struct{ Medium, SizeLimit string }
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&v) != nil || v.EmptyDir == nil || (v.EmptyDir.Medium != "" && v.EmptyDir.Medium != "Memory") {
			return false
		}
	}
	return matches == 1
}

func (d *Deployment) volume(m workloadMount) (ContextRef, *int64, []contextItem, error) {
	if m.Name == "" || m.SubPath != "" || m.SubPathExpr != "" || (m.MountPropagation != "" && m.MountPropagation != "None") || m.MountPath == "/" || !strings.HasPrefix(m.MountPath, "/") || path.Clean(m.MountPath) != m.MountPath || len(m.MountPath) > 4096 || d.pod.SecurityContext.FSGroup != nil {
		return ContextRef{}, nil, nil, fmt.Errorf("unsupported mount options")
	}
	for _, raw := range d.pod.Volumes {
		var v contextVolumeSource
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&v) != nil || v.Name != m.Name {
			continue
		}
		if v.ConfigMap != nil && v.Secret == nil && contextName(v.ConfigMap.Name) && !v.ConfigMap.Optional {
			return ContextRef{"ConfigMap", d.Namespace, v.ConfigMap.Name}, v.ConfigMap.DefaultMode, v.ConfigMap.Items, nil
		}
		if v.Secret != nil && v.ConfigMap == nil && contextName(v.Secret.SecretName) && !v.Secret.Optional {
			return ContextRef{"Secret", d.Namespace, v.Secret.SecretName}, v.Secret.DefaultMode, v.Secret.Items, nil
		}
	}
	return ContextRef{}, nil, nil, fmt.Errorf("mount is not a supported immutable ConfigMap or Secret")
}

// Only referenced objects are fetched or bound. Unknown external inputs do not
// become successful merely because a context file was supplied.
func (d *Deployment) ContextReferences() ([]ContextRef, error) {
	refs := map[string]ContextRef{}
	add := func(r ContextRef) { r.Namespace = d.Namespace; refs[r.id()] = r }
	if !contextName(d.Namespace) {
		return nil, fmt.Errorf("invalid workload namespace")
	}
	for _, raw := range d.container.EnvFrom {
		r, _, _, e := parseContextSource(raw, true)
		if e != nil {
			return nil, e
		}
		add(r)
	}
	for _, v := range d.container.Env {
		if len(v.ValueFrom) > 0 && string(v.ValueFrom) != "null" {
			r, _, _, e := parseContextSource(v.ValueFrom, false)
			if e != nil {
				return nil, e
			}
			add(r)
		}
	}
	for _, m := range d.container.VolumeMounts {
		if d.scratchMount(m) {
			continue
		}
		r, _, _, e := d.volume(m)
		if e != nil {
			return nil, e
		}
		add(r)
	}
	if len(refs) > 16 || len(d.container.VolumeMounts) > 16 || len(d.container.Env) > 1024 || len(d.container.EnvFrom) > 32 {
		return nil, fmt.Errorf("external context exceeds budget")
	}
	out := make([]ContextRef, 0, len(refs))
	for _, r := range refs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id() < out[j].id() })
	return out, nil
}
func decodeContext(raw json.RawMessage, ref ContextRef) (boundResource, error) {
	var o contextObject
	if json.Unmarshal(raw, &o) != nil || o.Kind != ref.Kind || o.Metadata.Name != ref.Name || o.Metadata.Namespace != ref.Namespace || o.Metadata.UID == "" || !o.Immutable {
		return boundResource{}, fmt.Errorf("external resource must be immutable and identity-bound")
	}
	out := boundResource{Ref: ref, UID: o.Metadata.UID, Env: map[string][]byte{}, Files: map[string][]byte{}}
	if len(o.Data)+len(o.BinaryData) > 1024 || ref.Kind == "Secret" && len(o.BinaryData) > 0 {
		return out, fmt.Errorf("invalid external resource shape")
	}
	for k, v := range o.Data {
		if k == "" || len(k) > 253 {
			return out, fmt.Errorf("invalid external data key")
		}
		var content []byte
		if ref.Kind == "Secret" {
			if json.Unmarshal(v, &content) != nil {
				return out, fmt.Errorf("invalid Secret data")
			}
		} else {
			var s string
			if json.Unmarshal(v, &s) != nil {
				return out, fmt.Errorf("invalid ConfigMap data")
			}
			content = []byte(s)
		}
		out.Env[k] = content
		out.Files[k] = content
	}
	for k, v := range o.BinaryData {
		if _, exists := out.Files[k]; exists {
			return out, fmt.Errorf("duplicate external data key")
		}
		out.Files[k] = v
	}
	return out, nil
}

// BindContext uses actual Kubernetes JSON objects (or a list of them), not
// an unsigned claim of their contents. The trust boundary is the operator's
// scanner snapshot and the webhook's independently fetched objects.
// Secret-derived fingerprints are keyed and reports are redacted.
func (d *Deployment) BindContext(objects []json.RawMessage, key []byte) error {
	if d.context != nil {
		return fmt.Errorf("context already bound")
	}
	refs, e := d.ContextReferences()
	if e != nil {
		return e
	}
	if len(refs) == 0 {
		return nil
	}
	if len(objects) > 64 {
		return fmt.Errorf("context object budget exceeded")
	}
	indexed := map[string]json.RawMessage{}
	total := 0
	for _, raw := range objects {
		total += len(raw)
		if total > maxContextBytes {
			return fmt.Errorf("context bytes exceed budget")
		}
		var o contextObject
		if json.Unmarshal(raw, &o) != nil {
			return fmt.Errorf("invalid context object")
		}
		id := (ContextRef{o.Kind, o.Metadata.Namespace, o.Metadata.Name}).id()
		if _, ok := indexed[id]; ok {
			return fmt.Errorf("duplicate external resource")
		}
		indexed[id] = raw
	}
	resources := map[string]boundResource{}
	ordered := []boundResource{}
	binding := &boundContext{env: map[string]string{}, envFrom: map[string]string{}}
	for _, r := range refs {
		raw, ok := indexed[r.id()]
		if !ok {
			return fmt.Errorf("referenced external resource missing")
		}
		v, e := decodeContext(raw, r)
		if e != nil {
			return e
		}
		if r.Kind == "Secret" {
			binding.sensitive = true
		}
		resources[r.id()] = v
		ordered = append(ordered, v)
	}
	if binding.sensitive && len(key) != 32 {
		return fmt.Errorf("Secret context requires a protected 32-byte HMAC key")
	}
	if len(key) != 0 && len(key) != 32 {
		return fmt.Errorf("context HMAC key must be 32 bytes")
	}
	envValue := func(v []byte) (string, error) {
		if len(v) > 65536 || strings.ContainsRune(string(v), 0) {
			return "", fmt.Errorf("unsupported environment value")
		}
		return string(v), nil
	}
	for _, raw := range d.container.EnvFrom {
		r, _, prefix, e := parseContextSource(raw, true)
		if e != nil {
			return e
		}
		r.Namespace = d.Namespace
		for k, v := range resources[r.id()].Env {
			n := prefix + k
			if !portableEnvName(n) {
				return fmt.Errorf("invalid environment name")
			}
			s, e := envValue(v)
			if e != nil {
				return e
			}
			binding.envFrom[n] = s
		}
	}
	for _, v := range d.container.Env {
		if len(v.ValueFrom) > 0 && string(v.ValueFrom) != "null" {
			r, k, _, e := parseContextSource(v.ValueFrom, false)
			if e != nil {
				return e
			}
			r.Namespace = d.Namespace
			data, ok := resources[r.id()].Env[k]
			if !ok {
				return fmt.Errorf("referenced environment key missing")
			}
			s, e := envValue(data)
			if e != nil {
				return e
			}
			binding.env[v.Name] = s
		}
	}
	for mi, m := range d.container.VolumeMounts {
		for pi, prior := range d.container.VolumeMounts {
			if pi == mi {
				continue
			}
			if prior.MountPath == m.MountPath || strings.HasPrefix(prior.MountPath, m.MountPath+"/") || strings.HasPrefix(m.MountPath, prior.MountPath+"/") {
				return fmt.Errorf("overlapping context mounts")
			}
		}
		if d.scratchMount(m) {
			binding.mutableMounts = true
			continue
		}
		r, mode, items, e := d.volume(m)
		if e != nil {
			return e
		}
		for _, prior := range binding.mounts {
			if prior.Path == m.MountPath || strings.HasPrefix(prior.Path, m.MountPath+"/") || strings.HasPrefix(m.MountPath, prior.Path+"/") {
				return fmt.Errorf("overlapping context mounts")
			}
		}
		defaultMode := int64(0644)
		if mode != nil {
			defaultMode = *mode
		}
		files := resources[r.id()].Files
		mounted := boundMount{Path: m.MountPath, Files: map[string][]byte{}, Modes: map[string]int64{}}
		add := func(k, p string, mode int64) error {
			if p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "." || len(p) > 4096 || mode < 0 || mode > 0777 {
				return fmt.Errorf("invalid projected file")
			}
			for _, part := range strings.Split(p, "/") {
				if part == "" || strings.HasPrefix(part, "..") {
					return fmt.Errorf("invalid projected path")
				}
			}
			for prior := range mounted.Files {
				if prior == p || strings.HasPrefix(p, prior+"/") || strings.HasPrefix(prior, p+"/") {
					return fmt.Errorf("overlapping projected file")
				}
			}
			v, ok := files[k]
			if !ok {
				return fmt.Errorf("required projected data key missing")
			}
			mounted.Files[p] = v
			mounted.Modes[p] = mode
			return nil
		}
		if len(items) == 0 {
			for k := range files {
				if e := add(k, k, defaultMode); e != nil {
					return e
				}
			}
		} else {
			for _, i := range items {
				mode := defaultMode
				if i.Mode != nil {
					mode = *i.Mode
				}
				if e := add(i.Key, i.Path, mode); e != nil {
					return e
				}
			}
		}
		binding.mounts = append(binding.mounts, mounted)
	}
	b, e := json.Marshal(ordered)
	if e != nil {
		return fmt.Errorf("context binding unavailable")
	}
	var fingerprint string
	if len(key) > 0 {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("binwake-context-v1\x00"))
		mac.Write(b)
		fingerprint = fmt.Sprintf("hmac-sha256:%x", mac.Sum(nil))
	} else {
		fingerprint = shaBytes(b)
	}
	d.Hash = shaBytes([]byte("binwake-context-v1\x00" + d.Hash + "\x00" + fingerprint))
	binding.bytes = total
	d.context = binding
	return nil
}
func ParseContextObjects(b []byte) ([]json.RawMessage, error) {
	if len(b) > maxContextBytes {
		return nil, fmt.Errorf("context snapshot exceeds limit")
	}
	var list struct {
		Kind  string
		Items []json.RawMessage
	}
	if json.Unmarshal(b, &list) != nil {
		return nil, fmt.Errorf("invalid context snapshot JSON")
	}
	if list.Kind == "List" {
		return list.Items, nil
	}
	return []json.RawMessage{json.RawMessage(b)}, nil
}
func (d *Deployment) overlay(f *filesystem) *failure {
	if d.context == nil {
		return nil
	}
	if d.context.mutableMounts {
		return issue(Unknown, "DEPLOYMENT_MOUNT_UNVERIFIED", "Declared scratch volume contents require actual runtime observation", "")
	}
	bad := func() *failure {
		return issue(Unknown, "DEPLOYMENT_MOUNT_UNVERIFIED", "Immutable external mount could not be modeled safely", "")
	}
	metadataLeft := int64(16 << 20)
	archives := 0
	for _, m := range d.context.mounts {
		// Do not emulate a kubelet mount through an image symlink, a non-directory
		// ancestor, overlapping mount, or root mount.
		for p := m.Path; p != "/"; p = path.Dir(p) {
			if n := f.nodes[p]; n != nil && n.kind != tar.TypeDir {
				return bad()
			}
		}
		x, _, e := f.resolve(m.Path, true)
		if e != nil || x != m.Path {
			return bad()
		}
		if e = f.remove(x, true, "external-context"); e != nil {
			return bad()
		}
		f.nodes[x] = &node{kind: tar.TypeDir, mode: 0755, layer: "external-context"}
		for relative, content := range m.Files {
			p := path.Join(x, relative)
			parent, _, e := f.resolve(path.Dir(p), true)
			if e != nil || parent != path.Dir(p) || len(f.nodes) >= f.max {
				return bad()
			}
			n := &node{kind: tar.TypeReg, mode: m.Modes[relative], layer: "external-context", exe: inspectHeader(content, int64(len(content)))}
			if !d.context.sensitive {
				n.sha = shaBytes(content)
			}
			if f.shellDelegation && shellInterpreter(n.exe) {
				v := inspectShell(n.exe, content, int64(len(content)))
				if !f.options.ShellAnalysis {
					v.body, v.bodyKnown = "", false
				}
				metadataLeft -= int64(128 + len(v.target) + len(v.problem) + len(v.body))
				n.shell = &v
			}
			if f.shellDelegation {
				n.shellArg = scriptArgumentPlan(n.exe, p, content, int64(len(content)))
				if n.shellArg != nil {
					if !f.options.ShellAnalysis {
						n.shellArg.body, n.shellArg.bodyKnown = "", false
					}
					metadataLeft -= int64(128 + len(n.shellArg.target) + len(n.shellArg.problem) + len(n.shellArg.body))
				}
			}
			if f.dependencies && n.exe.format == "ELF" {
				v := inspectDynamic(content, int64(len(content)))
				// Kubelet's atomic writer projects files through timestamped
				// symlinks. A tokenized runtime search can use the physical
				// origin rather than the logical mount path.
				if strings.Contains(v.runpath+v.rpath, "$") {
					v.problem = "projected ELF physical origin is not modeled"
				}
				metadataLeft -= v.cost()
				n.dyn = &v
				if f.options.ABI {
					a := inspectABI(content, int64(len(content)), v)
					n.abi = &a
					metadataLeft -= a.cost()
				}
			}
			if f.dependencies && cacheCandidate(content) {
				v := inspectCache(content, int64(len(content)))
				n.cache = &v
				metadataLeft -= v.cost
			}
			if f.dependencies && strings.HasPrefix(path.Base(p), "ld-musl-") && strings.HasSuffix(p, ".path") && len(content) <= 4096 {
				n.muslPath = string(content)
				n.muslPathKnown = true
			}
			if f.options.Scope != "" && archiveCandidate(p) {
				archives++
				if archives > 16 {
					return bad()
				}
				a := inspectArchive(content, int64(len(content)))
				metadataLeft -= a.cost()
				n.archive = &a
			}
			if metadataLeft < 0 {
				return bad()
			}
			f.nodes[p] = n
		}
	}
	return nil
}
func redactContextResult(r *Report) {
	for i := range r.Results {
		v := &r.Results[i]
		v.Startup = ""
		v.Chain = nil
		for j := range v.Findings {
			code := v.Findings[j].Code
			v.Findings[j] = Finding{Code: code, Message: "Details withheld because the verified context contains Secret data."}
		}
	}
}

// RuntimeMountExpectation reports only the declared logical destinations
// and read-only semantics. It does not claim to know writable volume bytes.
type RuntimeMountExpectation struct {
	Path     string
	ReadOnly bool
}

// RuntimeMounts is used only to corroborate runtime observations, not to
// admit a workload. Immutable volume content still requires BindContext.
func (d *Deployment) RuntimeMounts() ([]RuntimeMountExpectation, error) {
	if len(d.container.VolumeDevices) != 0 || len(d.container.VolumeMounts) > 16 {
		return nil, fmt.Errorf("runtime volume devices or mount count unsupported")
	}
	var out []RuntimeMountExpectation
	seen := map[string]bool{}
	for _, m := range d.container.VolumeMounts {
		if seen[m.MountPath] {
			return nil, fmt.Errorf("duplicate mount destination")
		}
		seen[m.MountPath] = true
		if d.scratchMount(m) {
			out = append(out, RuntimeMountExpectation{m.MountPath, m.ReadOnly})
			continue
		}
		if _, _, _, err := d.volume(m); err != nil || d.context == nil {
			return nil, fmt.Errorf("declared mount is not a bound immutable resource or supported scratch volume")
		}
		out = append(out, RuntimeMountExpectation{m.MountPath, true})
	}
	return out, nil
}
