package binwake

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"go.yaml.in/yaml/v3"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

const maxDeploymentBytes = 4 << 20

type securityContext struct {
	RunAsUser, RunAsGroup    *int64
	RunAsNonRoot             *bool
	AllowPrivilegeEscalation *bool
	Capabilities             struct{ Add, Drop []string }
	SupplementalGroups       []int64
	SupplementalGroupsPolicy string
	FSGroup                  *int64
}
type workloadEnv struct {
	Name, Value string
	ValueFrom   json.RawMessage
}
type execAction struct{ Command []string }
type hookAction struct{ Exec *execAction }
type workloadMount struct {
	Name, MountPath, SubPath, SubPathExpr, MountPropagation string
	ReadOnly                                                bool
}
type workloadContainer struct {
	Name, Image, WorkingDir                     string
	Command, Args                               []string
	Env                                         []workloadEnv
	EnvFrom                                     []json.RawMessage
	VolumeMounts                                []workloadMount
	StartupProbe, LivenessProbe, ReadinessProbe *hookAction
	Lifecycle                                   *struct{ PostStart, PreStop *hookAction }
	VolumeDevices                               []json.RawMessage
	SecurityContext                             securityContext
}
type podSpec struct {
	NodeName, SchedulerName                         string
	OS                                              struct{ Name string }
	Containers, InitContainers, EphemeralContainers []workloadContainer
	NodeSelector                                    map[string]string
	SecurityContext                                 securityContext
	RuntimeClassName                                string
	Affinity                                        json.RawMessage
	Volumes                                         []json.RawMessage
}
type podTemplate struct{ Spec podSpec }
type workload struct {
	Kind string
	Spec struct {
		podSpec
		Template    podTemplate
		JobTemplate struct {
			Spec struct{ Template podTemplate }
		}
	}
}

// Deployment contains only the selected rendered workload context.
// Use the exact image digest and a single named container, never fetch cluster data.
type Deployment struct {
	Hash, Platform string
	Name, Role     string
	Namespace      string
	context        *boundContext
	image          string
	pod            podSpec
	container      workloadContainer
}

func ReadDeployment(file, container string) (*Deployment, error) {
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxDeploymentBytes+1))
	if e != nil || len(b) > maxDeploymentBytes {
		return nil, fmt.Errorf("deployment exceeds size limit or cannot be read")
	}
	return ParseDeployment(b, container)
}
func ParseDeployment(b []byte, container string) (*Deployment, error) {
	if len(b) > maxDeploymentBytes {
		return nil, fmt.Errorf("deployment exceeds size limit")
	}
	// YAML is also a superset of JSON. Reject aliases, custom tags and
	// duplicate keys before conversion; bound both document and node counts.
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var candidates []*Deployment
	for i := 0; i < 64; i++ {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid rendered workload: %w", err)
		}
		if i == 63 {
			return nil, fmt.Errorf("rendered document count exceeds limit")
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
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		var w workload
		if err = json.Unmarshal(raw, &w); err != nil {
			return nil, fmt.Errorf("invalid rendered workload fields: %w", err)
		}
		switch w.Kind {
		case "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "CronJob":
		default:
			continue
		}
		d, err := deploymentFromWorkload(w, container)
		if err != nil {
			if strings.Contains(err.Error(), "no matching workload container") {
				continue
			}
			return nil, err
		}
		if err := bindDeployment(d, value); err != nil {
			return nil, err
		}
		candidates = append(candidates, d)
	}
	if len(candidates) != 1 {
		return nil, fmt.Errorf("select one workload containing a unique container using --container (found %d)", len(candidates))
	}
	return candidates[0], nil
}
func yamlValue(n *yaml.Node, depth int, count *int) (any, error) {
	*count++
	if depth > 64 || *count > 50000 || n.Anchor != "" || n.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("rendered YAML uses aliases or exceeds nesting/node budget")
	}
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" || len(n.Content)%2 != 0 {
			return nil, fmt.Errorf("invalid YAML mapping")
		}
		out := map[string]any{}
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Anchor != "" || seen[strings.ToLower(k.Value)] {
				return nil, fmt.Errorf("non-string or duplicate YAML mapping key")
			}
			seen[strings.ToLower(k.Value)] = true
			v, e := yamlValue(n.Content[i+1], depth+1, count)
			if e != nil {
				return nil, e
			}
			out[k.Value] = v
		}
		return out, nil
	case yaml.SequenceNode:
		if n.Tag != "!!seq" {
			return nil, fmt.Errorf("unsupported YAML sequence tag")
		}
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, e := yamlValue(c, depth+1, count)
			if e != nil {
				return nil, e
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!str":
			return n.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool", "!!int", "!!float":
			var v any
			if e := n.Decode(&v); e != nil {
				return nil, e
			}
			return v, nil
		default:
			return nil, fmt.Errorf("unsupported YAML scalar tag %s", n.Tag)
		}
	}
	return nil, fmt.Errorf("unsupported YAML node")
}

func deploymentFromWorkload(w workload, container string) (*Deployment, error) {
	var spec podSpec
	switch w.Kind {
	case "Pod":
		spec = w.Spec.podSpec
	case "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet":
		spec = w.Spec.Template.Spec
	case "CronJob":
		spec = w.Spec.JobTemplate.Spec.Template.Spec
	default:
		return nil, fmt.Errorf("unsupported Kubernetes workload kind %q", w.Kind)
	}
	all := append(append(append([]workloadContainer{}, spec.Containers...), spec.InitContainers...), spec.EphemeralContainers...)
	if container == "" && len(all) == 1 {
		container = all[0].Name
	}
	var c workloadContainer
	count := 0
	for _, x := range all {
		if x.Name == container && container != "" {
			c = x
			count++
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("no matching workload container")
	}
	if count != 1 {
		return nil, fmt.Errorf("select exactly one workload container using --container")
	}
	if c.Image == "" {
		return nil, fmt.Errorf("selected container has no image")
	}
	p := ""
	if arch := spec.NodeSelector["kubernetes.io/arch"]; arch != "" {
		p = "linux/" + arch
		if !supported(p) {
			return nil, fmt.Errorf("unsupported workload node architecture %q", arch)
		}
	}
	if os := spec.NodeSelector["kubernetes.io/os"]; os != "" && os != "linux" {
		return nil, fmt.Errorf("unsupported workload node operating system")
	}
	return &Deployment{Platform: p, Name: c.Name, image: c.Image, pod: spec, container: c}, nil
}
func (d *Deployment) apply(cfg *v1.ConfigFile, platform, root string) *failure {
	unknown := func(msg string) *failure { return issue(Unknown, "DEPLOYMENT_CONTEXT_UNSUPPORTED", msg, "") }
	_, digest, ok := strings.Cut(d.image, "@")
	if !ok || !validDigest(digest) {
		return unknown("Workload image must be pinned to an immutable sha256 digest")
	}
	if digest != root {
		return issue(Fail, "DEPLOYMENT_IMAGE_MISMATCH", "Workload image digest differs from scanned root digest", "")
	}
	if d.Platform != "" && d.Platform != platform {
		return issue(Fail, "DEPLOYMENT_PLATFORM_MISMATCH", "Workload node architecture differs from scanned image", "")
	}
	c, p := d.container, d.pod
	if p.NodeName != "" || p.SchedulerName != "" && p.SchedulerName != "default-scheduler" || p.OS.Name != "" && p.OS.Name != "linux" {
		return unknown("Direct node assignment, custom scheduling or non-Linux Pod OS is not verified")
	}
	if (len(c.EnvFrom) > 0 && d.context == nil) || p.RuntimeClassName != "" || len(p.Affinity) > 0 && !bytes.Equal(p.Affinity, []byte("null")) {
		return unknown("envFrom, runtime class or affinity require external workload context")
	}
	if len(c.VolumeDevices) > 0 || len(c.VolumeMounts) > 0 && d.context == nil {
		for _, m := range c.VolumeMounts {
			if m.MountPath == "" || !strings.HasPrefix(m.MountPath, "/") {
				return unknown("Invalid or unresolved mount path")
			}
		}
		cmd := c.Command
		if len(cmd) == 0 {
			cmd = cfg.Config.Entrypoint
		}
		if len(cmd) == 0 {
			cmd = cfg.Config.Cmd
		}
		wd := c.WorkingDir
		if wd == "" {
			wd = cfg.Config.WorkingDir
		}
		for _, m := range c.VolumeMounts {
			for _, p := range []string{wd, func() string {
				if len(cmd) > 0 {
					return cmd[0]
				}
				return ""
			}()} {
				mount := path.Clean(m.MountPath)
				if strings.HasPrefix(p, "/") && (p == mount || strings.HasPrefix(p, strings.TrimSuffix(mount, "/")+"/")) {
					return issue(Unknown, "DEPLOYMENT_MOUNT_SHADOWS_STARTUP", "External volume overlaps the declared launch path; mounted contents must be verified", mount)
				}
			}
		}
		return issue(Unknown, "DEPLOYMENT_MOUNT_UNVERIFIED", "Mounted files can hide image startup paths or change loader search; external volume contents are not available", "")
	}
	// Kubelet expands only previously defined explicit env entries here. Values
	// from services, ConfigMaps and Secrets are not guessed; unresolved references
	// are inconclusive. Image ENV is not the kubelet substitution environment.
	values := map[string]string{}
	if d.context != nil {
		for k, v := range d.context.envFrom {
			values[k] = v
			old := cfg.Config.Env[:0]
			for _, entry := range cfg.Config.Env {
				if !strings.HasPrefix(entry, k+"=") {
					old = append(old, entry)
				}
			}
			cfg.Config.Env = append(old, k+"="+v)
		}
	}
	explicit := map[string]bool{}
	for _, v := range c.Env {
		if explicit[v.Name] || v.Name == "" || strings.ContainsAny(v.Name, "=\x00") {
			return unknown("Duplicate, invalid or external workload environment value")
		}
		explicit[v.Name] = true
		var value string
		var err error
		if len(v.ValueFrom) > 0 && !bytes.Equal(v.ValueFrom, []byte("null")) {
			if d.context == nil {
				return unknown("External workload environment value is not verified")
			}
			var ok bool
			value, ok = d.context.env[v.Name]
			if !ok {
				return unknown("External workload environment value is not verified")
			}
		} else {
			value, err = expandKubeValue(v.Value, values)
		}
		if err != nil {
			return unknown("Unresolved workload environment expansion")
		}
		values[v.Name] = value
		old := cfg.Config.Env[:0]
		for _, entry := range cfg.Config.Env {
			if !strings.HasPrefix(entry, v.Name+"=") {
				old = append(old, entry)
			}
		}
		cfg.Config.Env = append(old, v.Name+"="+value)
	}
	for _, field := range []struct {
		source []string
		target *[]string
	}{{c.Command, &cfg.Config.Entrypoint}, {c.Args, &cfg.Config.Cmd}} {
		if len(field.source) == 0 {
			continue
		}
		var expanded []string
		for _, v := range field.source {
			value, err := expandKubeValue(v, values)
			if err != nil {
				return unknown("Unresolved workload command/argument expansion")
			}
			expanded = append(expanded, value)
		}
		*field.target = expanded
	}
	if c.WorkingDir != "" {
		cfg.Config.WorkingDir = c.WorkingDir
	}
	if d.context != nil {
		for _, m := range d.context.mounts {
			if strings.HasPrefix(cfg.Config.WorkingDir, m.Path+"/") {
				return unknown("projected mount physical working directory is not modeled")
			}
		}
	}
	sc, pc := c.SecurityContext, p.SecurityContext
	uid, gid, nonroot := sc.RunAsUser, sc.RunAsGroup, sc.RunAsNonRoot
	if uid == nil {
		uid = pc.RunAsUser
	}
	if gid == nil {
		gid = pc.RunAsGroup
	}
	if nonroot == nil {
		nonroot = pc.RunAsNonRoot
	}
	if uid != nil || gid != nil {
		u, g, err := numericIdentity(cfg.Config.User)
		if uid != nil && gid == nil && (err != nil || u != *uid) {
			return unknown("A changed launch UID requires an explicit GID to verify access")
		}
		if uid != nil {
			u = *uid
		}
		if gid != nil {
			g = *gid
		}
		if err != nil && (uid == nil || gid == nil) {
			return unknown("Overridden launch identity cannot be resolved numerically")
		}
		if u < 0 || g < 0 || u > 1<<32-2 || g > 1<<32-2 {
			return unknown("Invalid launch identity")
		}
		cfg.Config.User = fmt.Sprintf("%d:%d", u, g)
	}
	if nonroot != nil && *nonroot {
		u, _, err := numericIdentity(cfg.Config.User)
		if err != nil {
			return unknown("runAsNonRoot requires a known numeric user")
		}
		if u == 0 {
			return issue(Fail, "DEPLOYMENT_NONROOT_MISMATCH", "runAsNonRoot conflicts with root launch user", "")
		}
	}
	return nil
}

type launchIdentity struct {
	uid, gid int64
	strict   bool
	groups   map[int64]bool
}

func numericIdentity(s string) (int64, int64, error) {
	if s == "" || s == "0" || s == "0:0" {
		return 0, 0, nil
	}
	u, g, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, fmt.Errorf("launch user needs explicit numeric UID:GID")
	}
	uid, e := strconv.ParseInt(u, 10, 64)
	if e != nil || uid < 0 || uid > 1<<32-2 {
		return 0, 0, fmt.Errorf("unknown numeric UID")
	}
	gid, e := strconv.ParseInt(g, 10, 64)
	if e != nil || gid < 0 || gid > 1<<32-2 {
		return 0, 0, fmt.Errorf("unknown numeric GID")
	}
	return uid, gid, nil
}

// Group membership, ACLs, capabilities and runtime security policies are not
// assumed. Return inconclusive when they could change the mode-bit decision.
func (id launchIdentity) access(n *node, bit int64) Status {
	if n.acl || n.uid < 0 || n.gid < 0 {
		return Unknown
	}
	if id.uid == 0 && !id.strict {
		return Pass
	}
	deny := Unknown
	if id.strict {
		deny = Fail
	}
	if id.uid == int64(n.uid) {
		if n.mode&(bit<<6) != 0 {
			return Pass
		}
		return deny
	}
	if id.gid == int64(n.gid) || id.groups[int64(n.gid)] {
		if n.mode&(bit<<3) != 0 {
			return Pass
		}
		return deny
	}
	if id.strict {
		if n.mode&bit != 0 {
			return Pass
		}
		return deny
	}
	if n.mode&bit != 0 && n.mode&(bit<<3) != 0 {
		return Pass
	}
	return Unknown
}
func (d *Deployment) strictIdentity(id launchIdentity) launchIdentity {
	sc, pc := d.container.SecurityContext, d.pod.SecurityContext
	dropAll := false
	for _, c := range sc.Capabilities.Drop {
		if c == "ALL" {
			dropAll = true
		}
	}
	if pc.SupplementalGroupsPolicy != "Strict" || !dropAll || len(sc.Capabilities.Add) != 0 || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		return id
	}
	id.strict = true
	id.groups = map[int64]bool{}
	for _, g := range pc.SupplementalGroups {
		id.groups[g] = true
	}
	if pc.FSGroup != nil {
		id.groups[*pc.FSGroup] = true
	}
	return id
}
func (f *filesystem) checkPermissions(cfg *v1.ConfigFile, wd string, r *Result) *failure {
	uid, gid, err := numericIdentity(cfg.Config.User)
	if err != nil {
		return issue(Unknown, "PERMISSION_IDENTITY_UNRESOLVED", err.Error(), "")
	}
	id := launchIdentity{uid: uid, gid: gid}
	if f.options.Deployment != nil {
		id = f.options.Deployment.strictIdentity(id)
	}
	// Workdir, canonical paths and observed symlink traversal directories must be accessible.
	check := func(p string, bit int64) *failure {
		x, n, e := f.resolve(p, false)
		if e != nil || n == nil {
			return issue(Unknown, "PERMISSION_PATH_UNRESOLVED", "Launch path could not be inspected", p)
		}
		if state := id.access(n, bit); state != Pass {
			if state == Fail {
				return issue(Fail, "PERMISSION_MODE_DENIED", "Declared strict launch identity lacks required mode bits", x)
			}
			return issue(Unknown, "PERMISSION_ACCESS_UNVERIFIED", "Mode bits, ACL or effective group/capability context cannot establish access", x)
		}
		dirs := map[string]bool{}
		for dir := range f.accessPaths[x] {
			dirs[dir] = true
		}
		for dir := path.Dir(x); ; dir = path.Dir(dir) {
			dirs[dir] = true
			if dir == "/" {
				break
			}
		}
		ordered := make([]string, 0, len(dirs))
		for dir := range dirs {
			ordered = append(ordered, dir)
		}
		sort.Strings(ordered)
		for _, dir := range ordered {
			n := f.nodes[dir]
			if n == nil {
				return issue(Unknown, "PERMISSION_TRAVERSAL_UNVERIFIED", "Directory metadata unavailable", dir)
			}
			if state := id.access(n, 1); state != Pass {
				if state == Fail {
					return issue(Fail, "PERMISSION_MODE_DENIED", "Declared strict launch identity lacks directory traversal mode bits", dir)
				}
				return issue(Unknown, "PERMISSION_TRAVERSAL_UNVERIFIED", "Directory traversal cannot be established for declared launch identity", dir)
			}
		}
		return nil
	}
	if _, n, e := f.resolve(wd, false); e != nil || n == nil || n.kind != tar.TypeDir {
		return issue(Unknown, "WORKDIR_UNVERIFIED", "Working directory missing or not a directory (runtime creation is outside scope)", wd)
	}
	if x := check(wd, 1); x != nil {
		return x
	}
	if f.accessExceeded {
		return issue(Unknown, "PERMISSION_PATH_BUDGET", "Launch path traversal evidence exceeds budget", "")
	}
	for _, s := range r.Chain {
		if s.Role == "scope ELF" {
			continue
		}
		bit := int64(1)
		if s.Role == "shared library" || s.Role == "preloaded library" || s.Role == "plugin ELF" || s.Role == "plugin shared library" || s.Format == "script" {
			bit = 4
		}
		if x := check(s.Path, bit); x != nil {
			return x
		}
		if s.Format == "script" && s.Role != "shell script argument" {
			if x := check(s.Path, 1); x != nil {
				return x
			}
		}
	}
	if f.dependencies {
		for _, p := range []string{"/etc/ld.so.cache", "/etc/ld-musl-x86_64.path", "/etc/ld-musl-aarch64.path", "/etc/ld-musl-riscv64.path", "/etc/ld-musl-powerpc64le.path", "/etc/ld-musl-s390x.path"} {
			if f.exists(p) {
				if x := check(p, 4); x != nil {
					return issue(Unknown, "PERMISSION_LOADER_CONFIG_UNVERIFIED", "Mode bits cannot establish access to loader configuration; actual fallback search may differ", p)
				}
			}
		}
	}
	if f.accessExceeded {
		return issue(Unknown, "PERMISSION_PATH_BUDGET", "Launch path traversal evidence exceeds budget", "")
	}
	r.Findings = append(r.Findings, Finding{Code: "LAUNCH_MODE_BITS_MATCH", Message: "Known launch identity and modeled path mode bits permit access; runtime capabilities, security policy and supplementary groups are not proven."})
	return nil
}
