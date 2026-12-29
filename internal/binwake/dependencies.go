package binwake

import (
	"archive/tar"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

const maxDependencyEdges = 4096

type dependencyResolver struct {
	fs                       *filesystem
	r                        *Result
	arch, wd, loader, origin string
	env                      map[string]string
	loaded                   map[string]string
	visited                  map[string]bool
	objects                  map[string]dependencyObject
	root                     string
	defaultDirs              []string
	edges                    int
	abiFlags                 uint32
	modernHWCaps             bool
	cacheIgnoresOSVersion    bool
}

// glibc.pthread.rseq enables/disables restartable-sequence registration;
// it does not change search paths or selected ELF dependencies. Keep the
// allowlist exact; arbitrary CPU, loader, unknown or combined settings
// remain inconclusive. Runtime RSEQ behavior is not a static guarantee.
func glibcVersionAtLeast(v string, minor int) bool {
	suffix, ok := strings.CutPrefix(v, "GLIBC_2.")
	if !ok {
		return false
	}
	// Only canonical version definitions, not GLIBC_PRIVATE or malformed text.
	n, err := strconv.Atoi(suffix)
	return err == nil && strconv.Itoa(n) == suffix && n >= minor
}

func knownLoaderNeutralTunables(v string) bool {
	return v == "" || v == "glibc.pthread.rseq=0" || v == "glibc.pthread.rseq=1"
}

func (f *filesystem) checkDependencies(config *v1.ConfigFile, arch, wd string, r *Result) *failure {
	if !supportedELFABI(arch) {
		return issue(Unknown, "LIBRARY_ARCH_UNSUPPORTED", "Deep loader/ABI validation is not implemented for this architecture", "")
	}
	env := map[string]string{}
	for _, entry := range config.Config.Env {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			if old, found := env[k]; found && old != v && (strings.HasPrefix(k, "LD_") || k == "GLIBC_TUNABLES") {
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
		if f.options.ABI {
			if fail := checkCPU(n.abi, f.options, step.Path); fail != nil {
				return fail
			}
		}
		if n.exe.interpreter == "" && len(n.dyn.needed) == 0 {
			if f.options.ABI && n.dyn.object.dynamic && len(n.abi.imports) > 0 {
				return issue(Unknown, "ABI_LOADER_UNSUPPORTED", "Dynamic object without modeled loader has required symbols", step.Path)
			}
			continue
		}
		d := dependencyResolver{fs: f, r: r, arch: arch, wd: wd, env: env,
			origin: path.Dir(step.Path), loaded: map[string]string{}, visited: map[string]bool{}, objects: map[string]dependencyObject{}, root: step.Path, abiFlags: n.dyn.object.flags}
		switch path.Base(n.exe.interpreter) {
		case "ld-linux-x86-64.so.2":
			if arch == "amd64" {
				d.loader = "glibc"
			}
		case "ld-linux-aarch64.so.1":
			if arch == "arm64" {
				d.loader = "glibc"
			}
		case "ld-linux-riscv64-lp64d.so.1":
			if arch == "riscv64" && d.abiFlags&6 == 4 {
				d.loader = "glibc"
			}
		case "ld-linux-riscv64-lp64.so.1":
			if arch == "riscv64" && d.abiFlags&6 == 0 {
				d.loader = "glibc"
			}
		case "ld64.so.2":
			if arch == "ppc64le" && d.abiFlags == 2 {
				d.loader = "glibc"
			}
		case "ld64.so.1":
			if arch == "s390x" {
				d.loader = "glibc"
			}
		case "ld-musl-riscv64.so.1":
			if arch == "riscv64" && d.abiFlags&6 == 4 {
				d.loader = "musl"
			}
		case "ld-musl-powerpc64le.so.1":
			if arch == "ppc64le" {
				d.loader = "musl"
			}
		case "ld-musl-s390x.so.1":
			if arch == "s390x" {
				d.loader = "musl"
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
		if n.layer == "external-context" && strings.Contains(env["LD_LIBRARY_PATH"], "$") {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Projected ELF physical origin is not modeled", step.Path)
		}
		if n.mode&06000 != 0 || n.secureExec || env["LD_AUDIT"] != "" || !knownLoaderNeutralTunables(env["GLIBC_TUNABLES"]) || env["LD_HWCAP_MASK"] != "" || env["LD_ASSUME_KERNEL"] != "" {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Secure-execution mode, loader audit or tunables can change dependency resolution", step.Path)
		}
		if env["LD_PRELOAD"] != "" && (d.loader != "glibc" || f.options.ABI) {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "Preload interposition is outside this loader or ABI validation profile", step.Path)
		}
		if d.loader == "glibc" && f.exists("/etc/ld.so.preload") {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", "System preload configuration is not modeled", "/etc/ld.so.preload")
		}
		lp, ln, err := f.resolve(n.exe.interpreter, false)
		if err != nil || ln == nil || ln.dyn == nil || ln.dyn.problem != "" {
			return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", "Loader dependency metadata unavailable", n.exe.interpreter)
		}
		if arch == "riscv64" && ln.dyn.object.flags&6 != d.abiFlags&6 {
			return issue(Unknown, "LIBRARY_ABI_MISMATCH", "RISC-V floating-point ABI differs from loader", lp)
		}
		d.defaultDirs = ln.dyn.defaultDirs
		if d.loader == "glibc" {
			for version := range ln.dyn.versions {
				if glibcVersionAtLeast(version, 33) {
					d.modernHWCaps = true
				}
				// glibc 2.36 removed kernel-version filtering in dl-cache.
				// Versioned loader metadata is the same conservative profile
				// recognition used for hardware caps; never use the host kernel.
				if glibcVersionAtLeast(version, 36) {
					d.cacheIgnoresOSVersion = true
				}
			}
		}
		d.loaded[path.Base(n.exe.interpreter)] = lp
		d.loaded[n.exe.interpreter] = lp
		if d.loader == "musl" && ln.dyn.object.dynamic {
			d.loaded["libc.so"] = lp
		}
		if ln.dyn.soname != "" {
			d.loaded[ln.dyn.soname] = lp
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
	p      string
	n      *node
	parent string
}

// Breadth-first traversal matches the ordinary ELF dependency discovery order;
// it also terminates cycles and deduplicates already loaded SONAMEs.
func (d *dependencyResolver) walk(root string, n *node, loader string, ln *node) *failure {
	queue := []dependencyObject{{root, n, ""}, {loader, ln, root}}
	order := []string{root, loader}
	for _, obj := range queue {
		d.objects[obj.p] = obj
	}
	d.visited[root], d.visited[loader] = true, true
	// The normal glibc loader maps explicit preloads before discovering
	// DT_NEEDED objects. Record them as roots, and register their SONAMEs
	// before dependency lookup. Invalid optional preloads can be ignored by
	// glibc; report uncertainty rather than a false confirmed startup failure.
	if raw := d.env["LD_PRELOAD"]; raw != "" {
		preloads, problem := explicitPreloads(raw)
		if problem != "" {
			return issue(Unknown, "LIBRARY_SEARCH_UNSUPPORTED", problem, root)
		}
		for _, name := range preloads {
			p, dep, fail := d.find(root, n.dyn, name)
			if fail != nil {
				return issue(Unknown, "LIBRARY_PRELOAD_UNVERIFIED", "Explicit preload could not be validated: "+fail.finding.Message, name)
			}
			if dep.dyn.object.interpreter != "" {
				return issue(Unknown, "LIBRARY_PRELOAD_UNVERIFIED", "Preload declares a program interpreter rather than a standalone shared object", name)
			}
			if p == root || p == loader {
				return issue(Unknown, "LIBRARY_PRELOAD_UNVERIFIED", "Preload aliases the main executable or loader", name)
			}
			for _, alias := range []string{name, dep.dyn.soname} {
				if alias == "" {
					continue
				}
				if old := d.loaded[alias]; old != "" && old != p {
					return issue(Unknown, "LIBRARY_PRELOAD_UNVERIFIED", "Conflicting preload library identity", name)
				}
				d.loaded[alias] = p
			}
			d.addEdge(root, name, p, dep)
			d.r.Chain[len(d.r.Chain)-1].Role = "preloaded library"
			if !d.visited[p] {
				d.visited[p] = true
				obj := dependencyObject{p, dep, root}
				d.objects[p] = obj
				queue = append(queue, obj)
				order = append(order, p)
			}
		}
	}
	for len(queue) != 0 {
		obj := queue[0]
		queue = queue[1:]
		info := obj.n.dyn
		if info == nil || info.problem != "" {
			return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", "Incomplete shared-object dependency metadata", obj.p)
		}
		for _, name := range info.needed {
			d.edges++
			if d.edges > maxDependencyEdges || d.fs.spend(1) != nil {
				return issue(Unknown, "LIBRARY_GRAPH_LIMIT", "Shared-library dependency graph exceeds inspection budget", obj.p)
			}
			if existing := d.loaded[name]; existing != "" {
				dep := d.objects[existing].n
				if dep == nil {
					return issue(Unknown, "LIBRARY_METADATA_INCOMPLETE", "Loaded dependency evidence unavailable", existing)
				}
				d.addEdge(obj.p, name, existing, dep)
				continue
			}
			p, dep, fail := d.find(obj.p, info, name)
			if fail != nil {
				return fail
			}
			d.addEdge(obj.p, name, p, dep)
			d.loaded[name] = p
			if d.loader == "glibc" && dep.dyn.soname != "" && d.loaded[dep.dyn.soname] == "" {
				d.loaded[dep.dyn.soname] = p
			}
			if !d.visited[p] {
				d.visited[p] = true
				child := dependencyObject{p, dep, obj.p}
				d.objects[p] = child
				order = append(order, p)
				queue = append(queue, child)
			}
		}
	}
	versionCount := 0
	for _, p := range order {
		obj := d.objects[p]
		for _, req := range obj.n.dyn.requirements {
			versionCount++
			if versionCount > 8192 || d.fs.spend(1) != nil {
				return issue(Unknown, "LIBRARY_GRAPH_LIMIT", "GNU version requirement budget exhausted", p)
			}
			if req.weak {
				continue
			}
			if d.loader != "glibc" && (d.loader != "musl" || !d.fs.options.ABI) {
				return issue(Unknown, "LIBRARY_VERSION_UNSUPPORTED", "Versioned musl lookups require ABI validation", p)
			}
			provider := d.loaded[req.provider]
			if provider == "" {
				return issue(Unknown, "LIBRARY_VERSION_UNSUPPORTED", "Version provider was not identified: "+req.provider, p)
			}
			meta := d.objects[provider].n.dyn
			if len(meta.versions) == 0 {
				return issue(Unknown, "LIBRARY_VERSION_UNSUPPORTED", "Version provider has no version-definition table: "+req.provider, provider)
			}
			if !meta.versions[req.name] {
				fail := issue(Fail, "LIBRARY_VERSION_MISMATCH", "Required ELF version "+req.name+" is missing from "+req.provider, p)
				fail.finding.Expected = req.name
				fail.finding.Actual = provider
				return fail
			}
		}
	}
	if d.fs.options.ABI {
		return d.checkABI(order)
	}
	return nil
}

// Only glibc's absolute literal preload paths are modeled. Dynamic tokens,
// relative names, and oversized lists remain inconclusive.
func explicitPreloads(raw string) ([]string, string) {
	if len(raw) > 4096 || strings.ContainsAny(raw, "$\\\x00\r\n\t") {
		return nil, "LD_PRELOAD has dynamic tokens, control bytes or exceeds the inspection limit"
	}
	names := strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ':' })
	if len(names) == 0 || len(names) > 16 {
		return nil, "LD_PRELOAD list is empty or exceeds the inspection limit"
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\x00\"'") {
			return nil, "Only literal absolute LD_PRELOAD paths are modeled"
		}
	}
	return names, ""
}

func (d *dependencyResolver) addEdge(parent, name, p string, dep *node) {
	d.r.Chain = append(d.r.Chain, Step{Role: "shared library", Path: p, Format: "ELF", Architecture: dep.dyn.object.arch, Layer: dep.layer, SHA256: dep.sha, RequiredBy: parent, Needed: name, Process: d.root})
}

func (d *dependencyResolver) directories(value, origin string) ([]string, bool) {
	if value == "" {
		return nil, true
	}
	if d.loader == "musl" {
		value = strings.ReplaceAll(value, "\n", ":")
	}
	if strings.ContainsAny(value, ";\x00\r\n") {
		return nil, false
	}
	var dirs []string
	for _, dir := range strings.Split(value, ":") {
		if d.loader == "musl" && dir == "" {
			continue
		}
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
				return "", nil, d.fs.withRemoval(issue(Fail, "LIBRARY_MISSING", "Explicit DT_NEEDED path cannot be opened: "+name, parent), p, x)
			}
			return unknown("Explicit dependency path could not be resolved")
		}
		if fail := d.validate(x, n); fail != nil {
			return "", nil, fail
		}
		if (strings.Contains(n.dyn.runpath, "$") || strings.Contains(n.dyn.rpath, "$")) && path.Dir(p) != path.Dir(x) {
			return unknown("Explicit dependency origin is ambiguous")
		}
		return x, n, nil
	}
	var dirs []string
	appendDirs := func(value, origin string) bool {
		more, ok := d.directories(value, origin)
		dirs = append(dirs, more...)
		return ok
	}
	// glibc's RPATH is inherited through the loading chain only when
	// the requesting object has no RUNPATH. Musl searches environment first,
	// then inherited paths, preferring RUNPATH to RPATH on each object.
	if d.loader == "glibc" && !info.hasRunpath {
		seen := map[string]bool{}
		for p := parent; p != ""; p = d.objects[p].parent {
			if seen[p] {
				return unknown("Cyclic loader ancestry")
			}
			seen[p] = true
			obj := d.objects[p]
			if obj.n == nil || obj.n.dyn == nil {
				return unknown("Missing loader ancestry")
			}
			meta := obj.n.dyn
			if meta.hasRpath && !meta.hasRunpath && !appendDirs(meta.rpath, path.Dir(p)) {
				return unknown("Unsupported DT_RPATH expansion")
			}
		}
		if !seen[d.root] {
			meta := d.objects[d.root].n.dyn
			if meta.hasRpath && !meta.hasRunpath && !appendDirs(meta.rpath, d.origin) {
				return unknown("Unsupported root DT_RPATH expansion")
			}
		}
	}
	envPath := d.env["LD_LIBRARY_PATH"]
	if d.loader == "glibc" {
		envPath = strings.ReplaceAll(envPath, ";", ":")
	} else if strings.Contains(envPath, "$") {
		return unknown("Musl environment token expansion is not modeled")
	}
	if !appendDirs(envPath, d.origin) {
		return unknown("Unsupported LD_LIBRARY_PATH expansion")
	}
	if d.loader == "glibc" && info.hasRunpath && !appendDirs(info.runpath, path.Dir(parent)) {
		return unknown("Unsupported DT_RUNPATH expansion")
	}
	if d.loader == "musl" {
		seen := map[string]bool{}
		for p := parent; p != ""; p = d.objects[p].parent {
			if seen[p] {
				return unknown("Cyclic loader ancestry")
			}
			seen[p] = true
			obj := d.objects[p]
			if obj.n == nil || obj.n.dyn == nil {
				return unknown("Missing loader ancestry")
			}
			meta := obj.n.dyn
			value := meta.rpath
			if meta.hasRunpath {
				value = meta.runpath
			}
			if !appendDirs(value, path.Dir(p)) {
				return unknown("Unsupported musl path expansion")
			}
		}
	}
	try := func(search []string) (string, *node, *failure) {
		for _, dir := range search {
			candidates := []string{}
			if d.loader == "glibc" {
				for _, hw := range []string{"tls", "haswell", "x86_64", "avx512_1", "aarch64"} {
					if d.fs.exists(dir + "/" + hw) {
						return unknown("legacy glibc hardware-capability search is not modeled")
					}
				}
				if d.fs.exists(dir + "/glibc-hwcaps") {
					if d.arch != "amd64" || !d.modernHWCaps || d.fs.options.AMD64Level == 0 {
						return unknown("glibc hardware-capability search requires a recognized loader and declared CPU target")
					}
					for level := d.fs.options.AMD64Level; level >= 2; level-- {
						candidates = append(candidates, fmt.Sprintf("%s/glibc-hwcaps/x86-64-v%d", dir, level))
					}
				}
			}
			candidates = append(candidates, dir)
			for _, candidate := range candidates {
				if d.fs.spend(1) != nil {
					return "", nil, issue(Unknown, "LIBRARY_GRAPH_LIMIT", "Dependency lookup budget exhausted", parent)
				}
				x, dep, err := d.fs.resolve(candidate+"/"+name, false)
				if errors.Is(err, errMissing) || errors.Is(err, errNotDir) {
					continue
				}
				if err != nil {
					return unknown("Library search path could not be resolved")
				}
				if fail := d.validate(x, dep); fail != nil {
					return "", nil, issue(Unknown, "LIBRARY_CANDIDATE_INCOMPATIBLE", fail.finding.Message, x)
				}
				if strings.Contains(dep.dyn.runpath, "$") || strings.Contains(dep.dyn.rpath, "$") {
					dirResolved, _, err := d.fs.resolve(candidate, false)
					if err != nil || dirResolved != path.Dir(x) {
						return unknown("RUNPATH origin of a symlinked dependency is ambiguous")
					}
				}
				return x, dep, nil
			}
		}
		return "", nil, nil
	}
	if p, n, fail := try(dirs); n != nil || fail != nil {
		return p, n, fail
	}
	if d.loader == "glibc" && d.fs.exists("/etc/ld.so.cache") {
		_, cacheNode, err := d.fs.resolve("/etc/ld.so.cache", false)
		if err != nil || cacheNode == nil {
			return unknown("Cannot resolve glibc cache")
		}
		cached, problem := cacheNode.cache.lookupTargetProfile(d.arch, name, d.fs.options, d.abiFlags, d.modernHWCaps, d.cacheIgnoresOSVersion)
		if problem != "" {
			return unknown(problem)
		}
		if cached != "" {
			x, dep, err := d.fs.resolve(cached, false)
			if err == nil {
				if fail := d.validate(x, dep); fail != nil {
					return unknown("Incompatible cached library: " + fail.finding.Message)
				}
				if (strings.Contains(dep.dyn.runpath, "$") || strings.Contains(dep.dyn.rpath, "$")) && path.Dir(cached) != path.Dir(x) {
					return unknown("Cached library origin is ambiguous")
				}
				return x, dep, nil
			}
			if !errors.Is(err, errMissing) && !errors.Is(err, errNotDir) {
				return unknown("Cannot resolve cached library")
			}
			// Stale cache entry: glibc falls back to compiled-in paths.
		}
	}
	if d.loader == "musl" {
		machine := "x86_64"
		switch d.arch {
		case "arm64":
			machine = "aarch64"
		case "riscv64":
			machine = "riscv64"
		case "ppc64le":
			machine = "powerpc64le"
		case "s390x":
			machine = "s390x"
		}
		system := []string{"/lib", "/usr/local/lib", "/usr/lib"}
		conf := "/etc/ld-musl-" + machine + ".path"
		if d.fs.exists(conf) {
			_, node, err := d.fs.resolve(conf, false)
			if err != nil || node == nil || !node.muslPathKnown {
				return unknown("Cannot read bounded musl path configuration")
			}
			value := strings.TrimRight(node.muslPath, "\n")
			value = strings.ReplaceAll(value, "\n", ":")
			var ok bool
			system, ok = d.directories(value, d.origin)
			if !ok {
				return unknown("Unsupported musl path configuration")
			}
		}
		if p, n, fail := try(system); n != nil || fail != nil {
			return p, n, fail
		}
		return "", nil, issue(Fail, "LIBRARY_MISSING", "DT_NEEDED library was not found in modeled musl search paths: "+name, parent)
	}
	if len(d.defaultDirs) > 0 {
		if p, n, fail := try(d.defaultDirs); n != nil || fail != nil {
			return p, n, fail
		}
		// A known profile may still be stale or modified. Treat a name outside
		// the recognized dirs as inconclusive, not a proven missing dependency.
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
	if d.arch == "riscv64" && obj.flags&6 != d.abiFlags&6 {
		return issue(Unknown, "LIBRARY_ABI_MISMATCH", "RISC-V floating-point ABI differs from executable", p)
	}
	if obj.objectType != 3 || !obj.dynamic {
		return issue(Fail, "LIBRARY_FORMAT", "Dependency is not an ELF dynamic shared object", p)
	}
	return nil
}
