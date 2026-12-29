package binwake

import (
	"archive/tar"
	"errors"
	"fmt"
	"path"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

const defaultPATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

type failure struct {
	status  Status
	finding Finding
}

func issue(s Status, code, msg, p string) *failure {
	return &failure{s, Finding{Code: code, Message: msg, Path: p}}
}
func resolveError(p string, err error) *failure {
	switch {
	case errors.Is(err, errMissing):
		return issue(Fail, "STARTUP_MISSING", "Startup chain path is missing from the image", p)
	case errors.Is(err, errLoop):
		return issue(Fail, "SYMLINK_LOOP", "Startup chain encounters a symbolic-link loop", p)
	case errors.Is(err, errNotDir):
		return issue(Fail, "NOT_DIRECTORY", "Startup chain has a non-directory path component", p)
	default:
		return issue(Unknown, "PATH_UNRESOLVED", err.Error(), p)
	}
}
func lookup(f *filesystem, cmd, wd, envPath string, explicitPATH bool) (string, *node, *failure) {
	if strings.Contains(cmd, "/") {
		p := cmd
		if !strings.HasPrefix(p, "/") {
			p = wd + "/" + p
		}
		x, n, err := f.resolve(p, false)
		if err != nil {
			return x, nil, f.withRemoval(resolveError(p, err), p, x)
		}
		return x, n, nil
	}
	if cmd == "" {
		return "", nil, issue(Unknown, "NO_STARTUP", "No startup executable was specified", "")
	}
	if !explicitPATH {
		return cmd, nil, issue(Unknown, "PATH_UNSPECIFIED", "Bare startup command requires an image-configured PATH; use an absolute --command if known", cmd)
	}
	var denied string
	for _, dir := range strings.Split(envPath, ":") {
		if !strings.HasPrefix(dir, "/") {
			dir = wd + "/" + dir
		}
		p := dir + "/" + cmd
		x, n, err := f.resolve(p, false)
		if err != nil {
			if errors.Is(err, errMissing) || errors.Is(err, errNotDir) {
				continue
			}
			return p, nil, resolveError(p, err)
		}
		if n.kind != tar.TypeReg || n.mode&0111 == 0 {
			denied = x
			continue
		}
		return x, n, nil
	}
	if denied != "" {
		return denied, nil, issue(Fail, "NOT_EXECUTABLE", "Command exists in PATH but is not an executable regular file", denied)
	}
	return cmd, nil, issue(Fail, "COMMAND_NOT_FOUND", "Command not found in image-configured PATH", cmd)
}
func (f *filesystem) check(config *v1.ConfigFile, arch, override string, r *Result) {
	cmd := ""
	var args []string
	if override != "" {
		cmd = override
	} else if len(config.Config.Entrypoint) > 0 {
		cmd = config.Config.Entrypoint[0]
		args = append(append([]string{}, config.Config.Entrypoint[1:]...), config.Config.Cmd...)
	} else if len(config.Config.Cmd) > 0 {
		cmd = config.Config.Cmd[0]
		args = config.Config.Cmd[1:]
	}
	r.Startup = cmd
	if f.options.ShellAnalysis {
		f.shellArgs = append([]string{}, args...)
		f.shellArgsKnown = override == ""
		f.shellVars = map[string]string{}
		for _, entry := range config.Config.Env {
			k, v, ok := strings.Cut(entry, "=")
			if !ok || !shellVarName(k) {
				continue
			}
			if old, found := f.shellVars[k]; found && old != v {
				f.shellEnvUnsafe = true
			}
			if len(v) > maxShellValue || len(f.shellVars) >= 256 {
				f.shellEnvUnsafe = true
				break
			}
			f.shellVars[k] = v
		}
	}
	if cmd == "" {
		r.Status = Unknown
		r.Findings = append(r.Findings, Finding{Code: "NO_STARTUP", Message: "Image has no default startup command; use --command to provide a literal executable."})
		return
	}
	wd := config.Config.WorkingDir
	if wd == "" {
		wd = "/"
	}
	if !strings.HasPrefix(wd, "/") {
		r.Status = Unknown
		r.Findings = append(r.Findings, Finding{Code: "WORKDIR_UNSUPPORTED", Message: "Relative working directory is not supported."})
		return
	}
	envPath := defaultPATH
	explicitPATH := false
	for _, item := range config.Config.Env {
		if strings.HasPrefix(item, "PATH=") {
			value := strings.TrimPrefix(item, "PATH=")
			if explicitPATH && envPath != value {
				r.Status = Unknown
				r.Findings = append(r.Findings, Finding{Code: "PATH_AMBIGUOUS", Message: "Image declares conflicting PATH values"})
				return
			}
			envPath = value
			explicitPATH = true
		}
	}
	if f.shellDelegation {
		for _, entry := range config.Config.Env {
			key, value, _ := strings.Cut(entry, "=")
			if value != "" && (key == "BASH_ENV" || key == "ENV" || key == "SHELLOPTS" || strings.HasPrefix(key, "BASH_FUNC_")) {
				f.shellEnvUnsafe = true
				break
			}
		}
	}
	p, n, err := lookup(f, cmd, wd, envPath, explicitPATH)
	if err == nil {
		err = f.follow(p, n, arch, wd, envPath, explicitPATH, "startup", r, map[string]bool{}, 0)
	}
	if err == nil && f.shellDelegation && shellName(cmd) && override == "" {
		switch {
		case f.shellEnvUnsafe:
			err = issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell startup environment may inject behavior", p)
		case len(args) == 0:
			// No additional fixed image command to inspect.
		case len(args) >= 2 && args[0] == "-c":
			plan := literalShell(args[1])
			if f.options.ShellAnalysis && plan.problem != "" {
				plan.body, plan.bodyKnown = args[1], true
				positional := []string{}
				if len(args) > 3 {
					positional = args[3:]
				}
				err = f.analyzeShell(plan, p, arch, wd, envPath, explicitPATH, positional, path.Base(cmd) == "bash", r, map[string]bool{p: true}, 0)
			} else {
				err = f.followShell(plan, p, arch, wd, envPath, explicitPATH, r, map[string]bool{p: true}, 0)
			}
		case !strings.HasPrefix(args[0], "-"):
			err = f.followShellArgument(args[0], p, arch, wd, envPath, explicitPATH, r, args[1:], path.Base(cmd) == "bash")
		default:
			err = issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Unsupported shell invocation options", p)
		}
	}
	// Even when a wrapper is dynamic, validate dependencies of the already
	// established interpreter chain. Never turn an unsupported body into PASS.
	shellIncomplete := err != nil && err.status == Unknown && err.finding.Code == "SHELL_DELEGATION_UNSUPPORTED"
	if shellIncomplete && f.dependencies {
		r.Findings = append(r.Findings, err.finding)
		if dep := f.checkDependencies(config, arch, wd, r); dep != nil {
			r.Status = dep.status
			r.Findings = append(r.Findings, dep.finding)
		} else {
			r.Status = Unknown
			r.Findings = append(r.Findings, Finding{Code: "KNOWN_CHAIN_DEPENDENCIES_MATCH", Message: "Dependencies of the statically established startup chain passed; dynamic shell behavior remains unverified. Supply a literal --command for a separate workload check."})
		}
		return
	}
	if err != nil {
		r.Status = err.status
		r.Findings = append(r.Findings, err.finding)
		return
	}
	if f.dependencies {
		if err := f.checkDependencies(config, arch, wd, r); err != nil {
			r.Status = err.status
			r.Findings = append(r.Findings, err.finding)
			return
		}
		r.Status = Pass
		if f.options.ABI {
			r.Findings = append(r.Findings, Finding{Code: "ABI_SYMBOL_INVENTORY_MATCH", Message: "Validated strong relocation-referenced symbol availability and declared x86 ISA requirements; exact binding, execution and undeclared CPU instructions are not verified."})
		}
		r.Findings = append(r.Findings, Finding{Code: "STARTUP_DEPENDENCIES_MATCH", Message: "Startup chain and supported ELF DT_NEEDED dependencies passed static inspection; GNU version definitions are checked where supported; symbol binding and runtime behavior are not verified."})
		return
	}
	r.Status = Pass
	if f.shellDelegation {
		r.Findings = append(r.Findings, Finding{Code: "STARTUP_SHELL_MATCH", Message: "Native startup chain and supported literal shell delegation passed static inspection."})
		return
	}
	r.Findings = append(r.Findings, Finding{Code: "STARTUP_CHAIN_MATCH", Message: "Checked startup executable and recognized interpreter/loader chain for native " + arch + ". This is not a runtime smoke test."})
}
func (f *filesystem) follow(p string, n *node, arch, wd, envPath string, explicitPATH bool, role string, r *Result, seen map[string]bool, depth int) *failure {
	if depth > 12 {
		return issue(Unknown, "CHAIN_LIMIT", "Interpreter chain exceeds inspection depth", p)
	}
	if seen[p] {
		return issue(Fail, "INTERPRETER_LOOP", "Startup interpreter chain contains a cycle", p)
	}
	seen[p] = true
	defer delete(seen, p)
	if n == nil || n.kind != tar.TypeReg {
		return issue(Fail, "NOT_REGULAR", "Startup target is not a regular file", p)
	}
	if n.mode&0111 == 0 {
		return issue(Fail, "NOT_EXECUTABLE", "Startup target has no execute bits", p)
	}
	e := n.exe
	r.Chain = append(r.Chain, Step{Role: role, Path: p, Format: e.format, Architecture: e.arch, Layer: n.layer, SHA256: n.sha})
	if e.problem != "" {
		s := Fail
		if e.uncertain {
			s = Unknown
		}
		return issue(s, "HEADER_UNSUPPORTED", e.problem, p)
	}
	if e.format == "ELF" {
		if e.arch != arch {
			s := Fail
			// 32-bit compatibility depends on host kernel and is outside scope.
			if (arch == "amd64" && e.arch == "386") || (arch == "arm64" && e.arch == "arm") {
				s = Unknown
			}
			x := issue(s, "ARCH_MISMATCH", fmt.Sprintf("Native startup chain expects %s but ELF reports %s", arch, e.arch), p)
			x.finding.Expected = arch
			x.finding.Actual = e.arch
			return x
		}
		if e.interpreter == "" {
			return nil
		}
		x, m, err := f.resolve(e.interpreter, false)
		if err != nil {
			ff := resolveError(e.interpreter, err)
			ff.finding.Code = "ELF_LOADER_UNRESOLVED"
			return f.withRemoval(ff, e.interpreter, x)
		}
		if m.exe.format != "ELF" {
			return issue(Fail, "ELF_LOADER_FORMAT", "ELF program interpreter is not an ELF file", x)
		}
		return f.follow(x, m, arch, wd, envPath, explicitPATH, "ELF loader", r, seen, depth+1)
	}
	if e.format != "script" {
		return issue(Fail, "EXEC_FORMAT", "Startup target has no recognized native executable format", p)
	}
	interpreter := e.interpreter
	if !strings.HasPrefix(interpreter, "/") {
		return issue(Unknown, "RELATIVE_INTERPRETER", "Relative script interpreter is outside supported scope", p)
	}
	x, m, err := f.resolve(interpreter, false)
	if err != nil {
		return f.withRemoval(resolveError(interpreter, err), interpreter, x)
	}
	if fail := f.follow(x, m, arch, wd, envPath, explicitPATH, "script interpreter", r, seen, depth+1); fail != nil {
		return fail
	}
	// Standard /usr/bin/env <program> is supported, but options and complex
	// shell-like parsing are deliberately inconclusive.
	if path.Clean(interpreter) == "/usr/bin/env" || path.Clean(interpreter) == "/bin/env" {
		arg := e.argument
		if arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, " \t") {
			return issue(Unknown, "ENV_COMPLEX", "Complex env shebang is outside supported scope", p)
		}
		x, m, fail := lookup(f, arg, wd, envPath, explicitPATH)
		if fail != nil {
			return fail
		}
		if failure := f.follow(x, m, arch, wd, envPath, explicitPATH, "env command", r, seen, depth+1); failure != nil {
			return failure
		}
	}
	if f.shellDelegation && shellInterpreter(e) {
		if n.shell == nil {
			return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell body metadata unavailable", p)
		}
		if f.options.ShellAnalysis && role == "startup" && f.shellArgsKnown && n.shell.problem != "" {
			bash := path.Base(e.interpreter) == "bash" || e.argument == "bash"
			return f.analyzeShell(*n.shell, p, arch, wd, envPath, explicitPATH, f.shellArgs, bash, r, seen, depth)
		}
		return f.followShell(*n.shell, p, arch, wd, envPath, explicitPATH, r, seen, depth)
	}
	return nil
}
