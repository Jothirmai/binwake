package binwake

import (
	"archive/tar"
	"path"
	"strings"
)

type shellPlan struct {
	target, problem string
	body            string
	bodyKnown       bool
}

func shellName(s string) bool {
	switch s {
	case "sh", "bash", "dash", "ash", "/bin/sh", "/bin/bash", "/bin/dash", "/bin/ash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/ash":
		return true
	}
	return false
}

func shellInterpreter(e executable) bool {
	if e.format != "script" {
		return false
	}
	return shellName(e.interpreter) || (path.Clean(e.interpreter) == "/usr/bin/env" || path.Clean(e.interpreter) == "/bin/env") && shellName(e.argument)
}

// Accept only a single unconditional literal external command (besides blank
// lines and whole-line comments). This is not a shell interpreter: expansion,
// assignments, quotes, redirection, compound commands and substitutions are
// never evaluated. Arguments are bounded literals and do not select a shell.
func literalShell(body string) shellPlan {
	bad := func(msg string) shellPlan { return shellPlan{problem: msg} }
	if len(body) > headerLimit || strings.ContainsAny(body, "\x00\r") {
		return bad("Shell body exceeds limit or contains unsupported control bytes")
	}
	var tokens []string
	setSeen := false
	for _, line := range strings.Split(body, "\n") {
		line = strings.Trim(line, " \t")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if tokens != nil {
			return bad("More than one shell statement is outside literal delegation scope")
		}
		for _, c := range line {
			if c != ' ' && c != '\t' && (c < 33 || c > 126) {
				return bad("Non-ASCII or non-shell whitespace is outside scope")
			}
		}
		fields := strings.Fields(line)
		if !setSeen && len(fields) == 2 && fields[0] == "set" && (fields[1] == "-e" || fields[1] == "-eu") {
			setSeen = true
			continue
		}
		tokens = fields
	}
	if len(tokens) == 0 || len(tokens) > 128 {
		return bad("Expected one literal external command")
	}
	if tokens[0] == "exec" {
		tokens = tokens[1:]
	} else if !strings.Contains(tokens[0], "/") && !shellName(tokens[0]) {
		// Unqualified shell builtins, functions and reserved words cannot
		// safely be interpreted as executable filenames.
		return bad("Expected literal exec, path-qualified command or argument-free shell")
	}
	if len(tokens) == 0 || strings.HasPrefix(tokens[0], "-") ||
		strings.Contains(strings.SplitN(tokens[0], "/", 2)[0], "=") {
		return bad("Expected one literal external command")
	}
	for i, token := range tokens {
		if i == len(tokens)-1 && i > 0 && token == `"$@"` {
			continue
		}
		if len(token) > 4096 {
			return bad("Shell token exceeds limit")
		}
		for _, c := range token {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_./:+,@%=-", c)) {
				return bad("Shell expansion, quoting or operators are outside scope")
			}
		}
	}
	if shellName(tokens[0]) && len(tokens) != 1 {
		return bad("Nested shell arguments are outside literal delegation scope")
	}
	return shellPlan{target: tokens[0]}
}

func inspectShell(e executable, b []byte, size int64) shellPlan {
	if size > int64(len(b)) {
		return shellPlan{problem: "Shell script exceeds retained prefix"}
	}
	if shellName(e.interpreter) && e.argument != "" && e.argument != "-e" && e.argument != "-eu" {
		return shellPlan{problem: "Unsupported shell shebang option"}
	}
	_, body, ok := strings.Cut(string(b), "\n")
	if !ok {
		return shellPlan{problem: "Shell script contains no body"}
	}
	v := literalShell(body)
	v.body, v.bodyKnown = body, true
	return v
}

// Explicit shell script arguments are read as text, not executed by the
// kernel. A .sh file without a shebang is supported too; the bounded grammar
// remains identical and no script is ever run.
func scriptArgumentPlan(e executable, name string, b []byte, size int64) *shellPlan {
	if !shellInterpreter(e) && (e.format != "unknown" || !strings.HasSuffix(name, ".sh")) {
		return nil
	}
	if size > int64(len(b)) {
		v := shellPlan{problem: "Shell script exceeds retained prefix"}
		return &v
	}
	v := literalShell(string(b))
	v.body, v.bodyKnown = string(b), true
	return &v
}

func (f *filesystem) followShellArgument(arg, parent, arch, wd, envPath string, explicitPATH bool, r *Result, args []string, bash bool) *failure {
	if f.shellEnvUnsafe {
		return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell startup environment may inject behavior", parent)
	}
	// A script operand with no slash may be searched differently by
	// different shells. Only a literal absolute or explicit relative path.
	if !strings.Contains(arg, "/") || strings.HasPrefix(arg, "-") {
		return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell script operand is not an explicit path", parent)
	}
	if !strings.HasPrefix(arg, "/") {
		arg = wd + "/" + arg
	}
	p, n, err := f.resolve(arg, false)
	if err != nil {
		return f.withRemoval(resolveError(arg, err), arg, p)
	}
	if n == nil || n.kind != tar.TypeReg {
		return issue(Fail, "NOT_REGULAR", "Shell script operand is not a regular file", p)
	}
	if n.mode&0444 == 0 {
		return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell script operand has no read mode bits; runtime identity may affect access", p)
	}
	r.Chain = append(r.Chain, Step{Role: "shell script argument", Path: p, Format: "script", Layer: n.layer, SHA256: n.sha, RequiredBy: parent, Needed: arg})
	if n.shellArg == nil {
		return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell script operand metadata unavailable", p)
	}
	if f.options.ShellAnalysis && n.shellArg.problem != "" {
		return f.analyzeShell(*n.shellArg, p, arch, wd, envPath, explicitPATH, args, bash, r, map[string]bool{parent: true, p: true}, 1)
	}
	return f.followShell(*n.shellArg, p, arch, wd, envPath, explicitPATH, r, map[string]bool{parent: true, p: true}, 1)
}

func (f *filesystem) followShell(plan shellPlan, parent, arch, wd, envPath string, explicitPATH bool, r *Result, seen map[string]bool, depth int) *failure {
	if f.shellEnvUnsafe {
		return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", "Shell startup environment may inject behavior", parent)
	}
	if plan.problem != "" || plan.target == "" {
		return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", plan.problem, parent)
	}
	p, n, fail := lookup(f, plan.target, wd, envPath, explicitPATH)
	if fail != nil {
		return fail
	}
	// A literal argument-free nested shell may resolve to the same ELF
	// as its parent (e.g. /bin/sh is a symlink to bash). This is a new
	// process with no fixed child command, not a recursive interpreter loop.
	if shellName(plan.target) && n.exe.format == "ELF" && seen[p] {
		copySeen := make(map[string]bool, len(seen))
		for k, v := range seen {
			if k != p {
				copySeen[k] = v
			}
		}
		seen = copySeen
	}
	start := len(r.Chain)
	failure := f.follow(p, n, arch, wd, envPath, explicitPATH, "shell delegation", r, seen, depth+1)
	if len(r.Chain) > start {
		r.Chain[start].RequiredBy = parent
		r.Chain[start].Needed = plan.target
	}
	return failure
}
