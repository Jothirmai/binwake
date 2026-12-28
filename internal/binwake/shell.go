package binwake

import (
	"path"
	"strings"
)

type shellPlan struct {
	target, problem string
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

// Accept only a single unconditional literal exec statement (besides blank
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
	if len(tokens) < 2 || tokens[0] != "exec" || len(tokens) > 128 || strings.HasPrefix(tokens[1], "-") {
		return bad("Expected one literal exec command")
	}
	for i, token := range tokens {
		if i == len(tokens)-1 && i > 1 && token == `"$@"` {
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
	if shellName(tokens[1]) {
		return bad("Nested shell invocation is outside scope")
	}
	return shellPlan{target: tokens[1]}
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
	return literalShell(body)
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
	start := len(r.Chain)
	failure := f.follow(p, n, arch, wd, envPath, explicitPATH, "shell delegation", r, seen, depth+1)
	if len(r.Chain) > start {
		r.Chain[start].RequiredBy = parent
		r.Chain[start].Needed = plan.target
	}
	return failure
}
