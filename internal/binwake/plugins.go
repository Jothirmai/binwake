package binwake

import (
	"archive/tar"
	"errors"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"path"
	"sort"
	"strings"
)

// Declared plugins are independent dependency roots under an explicitly
// selected loader profile. Arbitrary process dlopen search and interposition
// are not simulated; host-only symbols remain inconclusive.
func (f *filesystem) checkDeclaredPlugins(cfg *v1.ConfigFile, arch string, r *Result) {
	roots, _ := scopePaths(f.options.Plugins)
	fail := func(x *failure) { r.Status = x.status; r.Findings = append(r.Findings, x.finding) }
	if f.options.DiscoverPlugins {
		seen := map[string]bool{}
		for _, p := range roots {
			seen[p] = true
		}
		var discovered []string
		for p, n := range f.nodes {
			if n.kind != tar.TypeReg || n.exe.format != "ELF" || seen[p] {
				continue
			}
			if strings.HasSuffix(p, ".node") || strings.HasSuffix(p, ".so") && (strings.Contains(p, "/site-packages/") || strings.Contains(p, "/dist-packages/") || strings.Contains(p, "/jvm/") || strings.Contains(p, "/jni/")) {
				discovered = append(discovered, p)
			}
		}
		if len(discovered)+len(roots) > 128 {
			fail(issue(Unknown, "PLUGIN_DISCOVERY_LIMIT", "Discovered native plugins exceed the bounded graph budget", ""))
			return
		}
		sort.Strings(discovered)
		roots = append(roots, discovered...)
		if len(roots) == 0 {
			r.Findings = append(r.Findings, Finding{Code: "PLUGIN_DISCOVERY_EMPTY", Message: "No recognized language-specific native plugin paths found; this is not proof of absence of arbitrary dynamic loading."})
			return
		}
	}
	wd := cfg.Config.WorkingDir
	if wd == "" {
		wd = "/"
	}
	env := map[string]string{}
	for _, entry := range cfg.Config.Env {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			if old, exists := env[k]; exists && old != v && strings.HasPrefix(k, "LD_") {
				fail(issue(Unknown, "PLUGIN_CONTEXT_UNSUPPORTED", "Conflicting loader environment values", ""))
				return
			}
			env[k] = v
		}
	}
	loader := ""
	switch path.Base(f.options.PluginLoader) {
	case "ld-linux-x86-64.so.2":
		if arch == "amd64" {
			loader = "glibc"
		}
	case "ld-linux-aarch64.so.1":
		if arch == "arm64" {
			loader = "glibc"
		}
	case "ld-musl-x86_64.so.1":
		if arch == "amd64" {
			loader = "musl"
		}
	case "ld-musl-aarch64.so.1":
		if arch == "arm64" {
			loader = "musl"
		}
	}
	if loader == "" || env["LD_PRELOAD"] != "" || env["LD_AUDIT"] != "" || loader == "glibc" && f.exists("/etc/ld.so.preload") {
		fail(issue(Unknown, "PLUGIN_CONTEXT_UNSUPPORTED", "Unmodeled loader or injected loader environment", f.options.PluginLoader))
		return
	}
	lp, ln, e := f.resolve(f.options.PluginLoader, false)
	if e != nil || ln == nil || ln.kind != tar.TypeReg || ln.dyn == nil || ln.dyn.problem != "" || ln.dyn.object.arch != arch || ln.mode&0111 == 0 {
		fail(issue(Unknown, "PLUGIN_LOADER_UNVERIFIED", "Declared native loader evidence unavailable", f.options.PluginLoader))
		return
	}
	for _, root := range roots {
		p, n, err := f.resolve(root, false)
		if err != nil || n == nil {
			state := Unknown
			if errors.Is(err, errMissing) || errors.Is(err, errLoop) || errors.Is(err, errNotDir) {
				state = Fail
			}
			fail(f.withRemoval(issue(state, "PLUGIN_MISSING", "Declared plugin cannot be resolved", root), root, p))
			return
		}
		if p == lp || n.secureExec || n.mode&06000 != 0 {
			fail(issue(Unknown, "PLUGIN_CONTEXT_UNSUPPORTED", "Secure execution plugin context is not modeled", p))
			return
		}
		d := dependencyResolver{fs: f, r: &Result{}, arch: arch, wd: wd, loader: loader, origin: path.Dir(p), env: env, loaded: map[string]string{}, visited: map[string]bool{}, objects: map[string]dependencyObject{}, root: p, defaultDirs: ln.dyn.defaultDirs}
		if x := d.validate(p, n); x != nil {
			fail(x)
			return
		}
		d.loaded[path.Base(f.options.PluginLoader)] = lp
		d.loaded[f.options.PluginLoader] = lp
		if loader == "musl" && ln.dyn.object.dynamic {
			d.loaded["libc.so"] = lp
		}
		if ln.dyn.soname != "" {
			d.loaded[ln.dyn.soname] = lp
		}
		r.Chain = append(r.Chain, Step{Role: "plugin ELF", Path: p, Format: "ELF", Architecture: arch, Layer: n.layer, SHA256: n.sha, Process: p}, Step{Role: "plugin loader", Path: lp, Format: "ELF", Architecture: arch, Layer: ln.layer, SHA256: ln.sha, Process: p})
		x := d.walk(p, n, lp, ln)
		if len(r.Chain)+len(d.r.Chain) > 8192 {
			fail(issue(Unknown, "PLUGIN_GRAPH_LIMIT", "Declared plugin graph evidence exceeds limit", p))
			return
		}
		for _, step := range d.r.Chain {
			step.Role = "plugin " + step.Role
			r.Chain = append(r.Chain, step)
		}
		if x != nil {
			if x.finding.Code == "ABI_SYMBOL_MISSING" {
				x = issue(Unknown, "PLUGIN_HOST_SYMBOL_UNVERIFIED", "Declared plugin may depend on host-process exports: "+x.finding.Expected, p)
			}
			fail(x)
			return
		}
	}
	r.Findings = append(r.Findings, Finding{Code: "DECLARED_PLUGIN_DEPENDENCIES_MATCH", Message: "Declared plugin dependency roots match the selected loader profile; actual host-process loading and dynamic interposition are outside scope."})
}
