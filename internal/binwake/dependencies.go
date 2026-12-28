package binwake

import (
	"archive/tar"
	"errors"
	"fmt"
	"path"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

const maxDependencyEdges = 4096

type dependencyResolver struct {
	fs                       *filesystem
	r                        *Result
	arch, wd, loader, origin string
	env                      map[string]string
	loaded                   map[string]bool
	visited                  map[string]bool
	edges                    int
}

func (f *filesystem) checkDependencies(config *v1.ConfigFile, arch, wd string, r *Result) *failure {
	env := map[string]string{}
	for _, entry := range config.Config.Env {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			if old, found := env[k]; found && old != v && strings.HasPrefix(k, "LD_") {
				return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Conflicting loader environment variables", "")
			}
			env[k] = v
		}
	}
	// Each executable in the already-validated interpreter chain is a separate
	// process image. Never treat a shared object's zero entry point as invalid.
	for _, step := range r.Chain {
		if step.Format != "ELF" || step.Role == "ELF loader" {
			continue
		}
		_, n, err := f.resolve(step.Path, false)
		if err != nil || n == nil || n.dyn == nil || n.dyn.problem != "" {
			msg := "ELF dependency metadata unavailable"
			if n != nil && n.dyn != nil && n.dyn.problem != "" {
				msg = n.dyn.problem
			}
			return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", msg, step.Path)
		}
		if n.exe.interpreter == "" && len(n.dyn.needed) == 0 {
			continue
		}
		d := dependencyResolver{fs: f, r: r, arch: arch, wd: wd, env: env,
			origin: path.Dir(step.Path), loaded: map[string]bool{}, visited: map[string]bool{}}
		switch path.Base(n.exe.interpreter) {
		case "ld-linux-x86-64.so.2":
			if arch == "amd64" {
				d.loader = "glibc"
			}
		case "ld-linux-aarch64.so.1":
			if arch == "arm64" {
				d.loader = "glibc"
			}
		case "ld-musl-x86_64.so.1":
			if arch == "amd64" {
				d.loader = "musl"
			}
		case "ld-musl-aarch64.so.1":
			if arch == "arm64" {
				d.loader = "musl"
			}
		}
		if d.loader == "" {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Unrecognized dynamic loader; cannot model its library search", step.Path)
		}
		if n.mode&06000 != 0 || env["LD_PRELOAD"] != "" || env["LD_AUDIT"] != "" {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Secure-execution mode, LD_PRELOAD or LD_AUDIT can change dependency resolution", step.Path)
		}
		if d.loader == "glibc" && f.exists("/etc/ld.so.preload") {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "System preload configuration is not modeled", "/etc/ld.so.preload")
		}
		lp, ln, err := f.resolve(n.exe.interpreter, false)
		if err != nil || ln == nil || ln.dyn == nil || ln.dyn.problem != "" {
			return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", "Loader dependency metadata unavailable", n.exe.interpreter)
		}
		d.loaded[path.Base(n.exe.interpreter)] = true
		if ln.dyn.soname != "" {
			d.loaded[ln.dyn.soname] = true
		}
		if failure := d.walk(step.Path, n, lp, ln); failure != nil {
			return failure
		}
	}
	return nil
}

// Treat unresolved or malformed configuration paths conservatively.
func (f *filesystem) exists(p string) bool {
	_, _, err := f.resolve(p, false)
	return !errors.Is(err, errMissing) && !errors.Is(err, errNotDir)
}

type dependencyObject struct {
	p string
	n *node
}

// Breadth-first traversal matches the ordinary ELF dependency discovery order;
// it also terminates cycles and deduplicates already loaded SONAMEs.
func (d *dependencyResolver) walk(root string, n *node, loader string, ln *node) *failure {
	queue := []dependencyObject{{root, n}, {loader, ln}}
	d.visited[root], d.visited[loader] = true, true
	for len(queue) != 0 {
		obj := queue[0]
		queue = queue[1:]
		info := obj.n.dyn
		if info == nil || info.problem != "" {
			return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", "Incomplete shared-object dependency metadata", obj.p)
		}
		if info.hasRpath && (!info.hasRunpath || d.loader == "musl") {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Inherited DT_RPATH is not modeled", obj.p)
		}
		if info.hasRunpath && d.loader == "musl" {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Inherited musl RUNPATH is not modeled", obj.p)
		}
		for _, name := range info.needed {
			d.edges++
			if d.edges > maxDependencyEdges || d.fs.spend(1) != nil {
				return issue(Unknown, "LIBRARY_GRAPH_LIMIT", "Shared-library dependency graph exceeds inspection budget", obj.p)
			}
			if d.loaded[name] {
				continue
			}
			p, dep, fail := d.find(obj.p, info, name)
			if fail != nil {
				return fail
			}
			d.r.Chain = append(d.r.Chain, Step{Role: "shared library", Path: p, Format: "ELF",
				Architecture: dep.dyn.object.arch, Layer: dep.layer, SHA256: dep.sha,
				RequiredBy: obj.p, Needed: name})
			d.loaded[name] = true
			if dep.dyn.soname != "" {
				d.loaded[dep.dyn.soname] = true
			}
			if !d.visited[p] {
				d.visited[p] = true
				queue = append(queue, dependencyObject{p, dep})
			}
		}
	}
	return nil
}

func (d *dependencyResolver) directories(value, origin string) ([]string, bool) {
	if value == "" {
		return nil, true
	}
	if strings.ContainsAny(value, ";\x00\r\n") {
		return nil, false
	}
	var dirs []string
	for _, dir := range strings.Split(value, ":") {
		dir = strings.ReplaceAll(dir, "${ORIGIN}", origin)
		// Restrict token expansion to a complete component, not $ORIGIN_SUFFIX.
		if dir == "$ORIGIN" || strings.HasPrefix(dir, "$ORIGIN/") {
			dir = origin + strings.TrimPrefix(dir, "$ORIGIN")
		}
		if strings.Contains(dir, "$") {
			return nil, false
		}
		if !strings.HasPrefix(dir, "/") {
			dir = d.wd + "/" + dir
		}
		dirs = append(dirs, dir)
	}
	return dirs, true
}

func (d *dependencyResolver) find(parent string, info *dynamicInfo, name string) (string, *node, *failure) {
	unknown := func(msg string) (string, *node, *failure) {
		return "", nil, issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", msg+": "+name, parent)
	}
	if strings.Contains(name, "$") {
		return unknown("Dynamic tokens in DT_NEEDED are not modeled")
	}
	if strings.Contains(name, "/") {
		p := name
		if !strings.HasPrefix(p, "/") {
			p = d.wd + "/" + p
		}
		x, n, err := d.fs.resolve(p, false)
		if err != nil {
			if errors.Is(err, errMissing) || errors.Is(err, errNotDir) || errors.Is(err, errLoop) {
				return "", nil, issue(Fail, "LIBRARY_MISSING", "Explicit DT_NEEDED path cannot be opened: "+name, parent)
			}
			return unknown("Explicit dependency path could not be resolved")
		}
		if fail := d.validate(x, n); fail != nil {
			return "", nil, fail
		}
		return x, n, nil
	}
	dirs, ok := d.directories(d.env["LD_LIBRARY_PATH"], d.origin)
	if !ok {
		return unknown("Unsupported LD_LIBRARY_PATH expansion")
	}
	if info.hasRunpath {
		run, ok := d.directories(info.runpath, path.Dir(parent))
		if !ok {
			return unknown("Unsupported DT_RUNPATH expansion")
		}
		dirs = append(dirs, run...)
	}
	try := func(search []string) (string, *node, *failure) {
		for _, dir := range search {
			if d.fs.spend(1) != nil {
				return "", nil, issue(Unknown, "LIBRARY_GRAPH_LIMIT", "Dependency lookup budget exhausted", parent)
			}
			if d.loader == "glibc" && d.fs.exists(dir+"/glibc-hwcaps") {
				return unknown("glibc hardware-capability search is not modeled")
			}
			x, dep, err := d.fs.resolve(dir+"/"+name, false)
			if errors.Is(err, errMissing) || errors.Is(err, errNotDir) {
				continue
			}
			if err != nil {
				return unknown("Library search path could not be resolved")
			}
			if fail := d.validate(x, dep); fail != nil {
				// A loader may skip an incompatible candidate and continue to
				// another directory. Do not assert a definite failure here.
				return "", nil, issue(Unknown, "LIBRARY_CANDIDATE_INCOMPATIBLE", fail.finding.Message, x)
			}
			// A symlinked object's origin may differ from its lookup directory.
			if dep.dyn.hasRunpath && strings.Contains(dep.dyn.runpath, "$") {
				dirResolved, _, err := d.fs.resolve(dir, false)
				if err != nil || dirResolved != path.Dir(x) {
					return unknown("RUNPATH origin of a symlinked dependency is ambiguous")
				}
			}
			return x, dep, nil
		}
		return "", nil, nil
	}
	if p, n, fail := try(dirs); n != nil || fail != nil {
		return p, n, fail
	}
	if d.loader == "glibc" && d.fs.exists("/etc/ld.so.cache") {
		return unknown("ld.so.cache lookup is not modeled")
	}
	if d.loader == "musl" {
		machine := "x86_64"
		if d.arch == "arm64" {
			machine = "aarch64"
		}
		if d.fs.exists("/etc/ld-musl-" + machine + ".path") {
			return unknown("Custom musl library search configuration is not modeled")
		}
		if p, n, fail := try([]string{"/lib", "/usr/local/lib", "/usr/lib"}); n != nil || fail != nil {
			return p, n, fail
		}
		return "", nil, issue(Fail, "LIBRARY_MISSING", "DT_NEEDED library was not found in modeled musl search paths: "+name, parent)
	}
	// Without the cache, glibc's compiled-in defaults are distro-specific.
	// A bare NAME cannot open a file with a different basename. If the name
	// exists elsewhere, report uncertainty instead of guessing the defaults.
	if d.fs.spend(len(d.fs.nodes)) != nil {
		return "", nil, issue(Unknown, "LIBRARY_GRAPH_LIMIT", "Dependency lookup budget exhausted", parent)
	}
	for p := range d.fs.nodes {
		if path.Base(p) == name {
			return unknown("Library may be available through unmodeled glibc default directories")
		}
	}
	return "", nil, issue(Fail, "LIBRARY_MISSING", "DT_NEEDED library name is absent from the image: "+name, parent)
}

func (d *dependencyResolver) validate(p string, n *node) *failure {
	if n == nil || n.kind != tar.TypeReg || n.dyn == nil {
		return issue(Fail, "LIBRARY_FORMAT", "Dependency is not an ELF regular file", p)
	}
	obj := n.dyn.object
	if obj.arch != "" && obj.arch != d.arch {
		fail := issue(Fail, "LIBRARY_ARCH_MISMATCH", fmt.Sprintf("Expected %s shared object, found %s", d.arch, obj.arch), p)
		fail.finding.Expected, fail.finding.Actual = d.arch, obj.arch
		return fail
	}
	if n.dyn.problem != "" {
		return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", n.dyn.problem, p)
	}
	if obj.objectType != 3 || !obj.dynamic {
		return issue(Fail, "LIBRARY_FORMAT", "Dependency is not an ELF dynamic shared object", p)
	}
	return nil
}
