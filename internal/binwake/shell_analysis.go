package binwake

// This deliberately is not a shell interpreter. It evaluates a restricted AST
// over known image/deployment values and stops before any external execution.
import (
	"archive/tar"
	"fmt"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxShellSteps = 1024
const maxShellWords = 128
const maxShellValue = 4096

type shellAnalysis struct {
	fs           *filesystem
	vars         map[string]string
	args         []string
	budget       int
	bash         bool
	sources      map[string]bool
	sourced      []Step
	target       string
	terminalArgs []string
}

func shellVarName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func shellMutable(s string) bool {
	if !shellVarName(s) || strings.HasPrefix(s, "LD_") || strings.HasPrefix(s, "GLIBC_") || strings.HasPrefix(s, "BASH") {
		return false
	}
	switch s {
	case "ENV", "IFS", "SHELLOPTS", "BASHOPTS", "UID", "EUID", "PPID", "RANDOM", "SRANDOM", "SECONDS", "LINENO", "OPTIND", "OPTARG", "PWD", "OLDPWD", "SHLVL", "GROUPS", "DIRSTACK", "CDPATH", "GLOBIGNORE", "PS4", "SHELL", "HOSTNAME", "HOSTTYPE", "MACHTYPE", "OSTYPE", "_", "POSIXLY_CORRECT":
		return false
	}
	return true
}
func shellBad(msg string) error { return fmt.Errorf("%s", msg) }
func (s *shellAnalysis) spend() error {
	s.budget--
	if s.budget < 0 {
		return shellBad("Shell analysis work budget exceeded")
	}
	return nil
}
func (s *shellAnalysis) value(p *syntax.ParamExp) (string, error) {
	if p.Param == nil || p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Exp != nil || p.Names != 0 || p.Flags != nil || p.NestedParam != nil || len(p.Modifiers) != 0 || p.IsSet {
		return "", shellBad("Unsupported parameter expansion")
	}
	key := p.Param.Value
	if n, e := strconv.Atoi(key); e == nil {
		if n < 1 || n > len(s.args) {
			return "", shellBad("Positional parameter is absent or not modeled")
		}
		return s.args[n-1], nil
	}
	if !shellVarName(key) || (key != "PATH" && !shellMutable(key)) {
		return "", shellBad("Special shell variable is not modeled")
	}
	v, ok := s.vars[key]
	if !ok {
		return "", shellBad("Referenced environment/variable value is not established")
	}
	return v, nil
}
func (s *shellAnalysis) parts(parts []syntax.WordPart, quoted bool) (string, error) {
	var b strings.Builder
	for _, p := range parts {
		if err := s.spend(); err != nil {
			return "", err
		}
		var v string
		switch a := p.(type) {
		case *syntax.Lit:
			v = a.Value
			if strings.ContainsAny(v, "\\\x00\r\n") || !quoted && (strings.ContainsAny(v, "*?[]{}~") && v != "[" && v != "]") {
				return "", shellBad("Escapes, globbing or shell word expansion is unsupported")
			}
		case *syntax.SglQuoted:
			if a.Dollar {
				return "", shellBad("ANSI-C quoting is unsupported")
			}
			v = a.Value
		case *syntax.DblQuoted:
			if a.Dollar {
				return "", shellBad("Localized quoting is unsupported")
			}
			x, e := s.parts(a.Parts, true)
			if e != nil {
				return "", e
			}
			v = x
		case *syntax.ParamExp:
			if !quoted {
				return "", shellBad("Unquoted expansion may split or glob")
			}
			x, e := s.value(a)
			if e != nil {
				return "", e
			}
			v = x
		default:
			return "", shellBad("Command substitution or unsupported shell word")
		}
		if len(v) > maxShellValue || b.Len()+len(v) > maxShellValue || strings.ContainsAny(v, "\x00\r\n") {
			return "", shellBad("Shell value exceeds supported bounds")
		}
		b.WriteString(v)
	}
	return b.String(), nil
}
func (s *shellAnalysis) words(ws []*syntax.Word) ([]string, error) {
	var out []string
	for _, w := range ws {
		if len(w.Parts) == 1 {
			if q, ok := w.Parts[0].(*syntax.DblQuoted); ok && !q.Dollar && len(q.Parts) == 1 {
				if p, ok := q.Parts[0].(*syntax.ParamExp); ok && p.Param != nil && p.Param.Value == "@" && (p.Short || p.Rbrace.IsValid()) && p.Exp == nil && p.Index == nil && p.Slice == nil && p.Repl == nil && !p.Excl && !p.Length && !p.Width && !p.IsSet && p.Names == 0 && p.Flags == nil && len(p.Modifiers) == 0 && p.NestedParam == nil {
					out = append(out, s.args...)
					if len(out) > maxShellWords {
						return nil, shellBad("Shell argument limit exceeded")
					}
					continue
				}
			}
		}
		v, e := s.parts(w.Parts, false)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
		if len(out) > maxShellWords {
			return nil, shellBad("Shell argument limit exceeded")
		}
	}
	return out, nil
}
func shellCleanStmt(st *syntax.Stmt) bool {
	return st != nil && !st.Negated && !st.Background && !st.Coprocess && !st.Disown && len(st.Redirs) == 0
}
func (s *shellAnalysis) condition(ss []*syntax.Stmt) (bool, error) {
	if len(ss) != 1 || !shellCleanStmt(ss[0]) {
		return false, shellBad("Compound or redirected shell condition is unsupported")
	}
	c, ok := ss[0].Cmd.(*syntax.CallExpr)
	if !ok || len(c.Assigns) > 0 {
		return false, shellBad("Unsupported shell condition")
	}
	a, e := s.words(c.Args)
	if e != nil {
		return false, e
	}
	if len(a) < 1 {
		return false, shellBad("Empty shell condition")
	}
	if a[0] == "[" {
		if len(a) < 2 || a[len(a)-1] != "]" {
			return false, shellBad("Invalid test expression")
		}
		a = a[1 : len(a)-1]
	} else if a[0] == "test" {
		a = a[1:]
	} else {
		return false, shellBad("External command or unsupported condition requires runtime evidence")
	}
	if len(a) == 2 {
		switch a[0] {
		case "-n":
			return a[1] != "", nil
		case "-z":
			return a[1] == "", nil
		}
	}
	if len(a) == 3 {
		switch a[1] {
		case "=":
			return a[0] == a[2], nil
		case "!=":
			return a[0] != a[2], nil
		}
	}
	return false, shellBad("Only literal string predicates are modeled")
}
func (s *shellAnalysis) assign(k, v string) error {
	if !shellMutable(k) || len(v) > maxShellValue || len(s.vars) > 256 {
		return shellBad("Unsupported shell variable mutation or variable budget")
	}
	s.vars[k] = v
	return nil
}
func (s *shellAnalysis) parse(body string, depth int) error {
	if depth > 8 || len(body) > headerLimit || strings.ContainsAny(body, "\x00\r") {
		return shellBad("Shell source exceeds analysis bounds")
	}
	// Limit parser work even before AST traversal; the parser itself is never
	// invoked on retained bodies above the prefix limit.
	if strings.Count(body, "\n") > 1024 || strings.Count(body, "(")+strings.Count(body, "{")+strings.Count(body, ";") > 4096 {
		return shellBad("Shell source syntax budget exceeded")
	}
	variant := syntax.LangPOSIX
	if s.bash {
		variant = syntax.LangBash
	}
	f, e := syntax.NewParser(syntax.Variant(variant)).Parse(strings.NewReader(body), "")
	if e != nil {
		return shellBad("Shell syntax is invalid or outside supported dialect")
	}
	return s.stmts(f.Stmts, depth)
}
func (s *shellAnalysis) stmts(ss []*syntax.Stmt, depth int) error {
	if depth > 16 {
		return shellBad("Shell nesting limit exceeded")
	}
	for _, st := range ss {
		if s.target != "" {
			return nil
		}
		if e := s.spend(); e != nil {
			return e
		}
		if !shellCleanStmt(st) {
			return shellBad("Redirection, asynchronous or negated statements require runtime evidence")
		}
		switch c := st.Cmd.(type) {
		case *syntax.IfClause:
			for branch := c; branch != nil; branch = branch.Else {
				if len(branch.Cond) == 0 {
					if e := s.stmts(branch.Then, depth+1); e != nil {
						return e
					}
					break
				}
				yes, e := s.condition(branch.Cond)
				if e != nil {
					return e
				}
				if yes {
					if e = s.stmts(branch.Then, depth+1); e != nil {
						return e
					}
					break
				}
			}
		case *syntax.ForClause:
			loop, ok := c.Loop.(*syntax.WordIter)
			if !ok || c.Select || c.Braces || loop.Name == nil || !shellMutable(loop.Name.Value) {
				return shellBad("Only bounded literal for loops are supported")
			}
			vals := s.args
			if loop.InPos.IsValid() {
				var e error
				vals, e = s.words(loop.Items)
				if e != nil {
					return e
				}
			}
			if len(vals) > 32 {
				return shellBad("Shell loop iteration limit exceeded")
			}
			for _, v := range vals {
				if e := s.assign(loop.Name.Value, v); e != nil {
					return e
				}
				if e := s.stmts(c.Do, depth+1); e != nil {
					return e
				}
				if s.target != "" {
					break
				}
			}
		case *syntax.DeclClause:
			if c.Variant == nil || c.Variant.Value != "export" || len(c.Args) == 0 {
				return shellBad("Unsupported shell declaration")
			}
			for _, a := range c.Args {
				if a.Name == nil || a.Append || a.Index != nil || a.Array != nil {
					return shellBad("Unsupported export assignment")
				}
				k := a.Name.Value
				if a.Naked {
					if _, ok := s.vars[k]; !ok || !shellMutable(k) {
						return shellBad("Unknown export value")
					}
					continue
				}
				v := ""
				if a.Value != nil {
					var e error
					v, e = s.parts(a.Value.Parts, false)
					if e != nil {
						return e
					}
				}
				if e := s.assign(k, v); e != nil {
					return e
				}
			}
		case *syntax.CallExpr:
			if len(c.Assigns) > 0 {
				if len(c.Args) > 0 {
					return shellBad("Temporary command environment is unsupported")
				}
				for _, a := range c.Assigns {
					if a.Name == nil || a.Append || a.Naked || a.Index != nil || a.Array != nil {
						return shellBad("Unsupported shell assignment")
					}
					v := ""
					if a.Value != nil {
						var e error
						v, e = s.parts(a.Value.Parts, false)
						if e != nil {
							return e
						}
					}
					if e := s.assign(a.Name.Value, v); e != nil {
						return e
					}
				}
				continue
			}
			a, e := s.words(c.Args)
			if e != nil {
				return e
			}
			if len(a) == 0 {
				return shellBad("Empty shell command")
			}
			switch a[0] {
			case "set":
				if len(a) >= 2 && a[1] == "--" {
					s.args = append([]string{}, a[2:]...)
				} else if !(len(a) == 2 && (a[1] == "-e" || a[1] == "-u" || a[1] == "-eu" || a[1] == "-ue") || s.bash && len(a) == 3 && a[1] == "-euo" && a[2] == "pipefail") {
					return shellBad("Unsupported shell option")
				}
			case "export":
				if len(a) < 2 {
					return shellBad("Unsupported export")
				}
				for _, v := range a[1:] {
					k, x, ok := strings.Cut(v, "=")
					if !ok {
						if _, known := s.vars[k]; !known || !shellMutable(k) {
							return shellBad("Unknown export value")
						}
						continue
					}
					if e = s.assign(k, x); e != nil {
						return e
					}
				}
			case ".", "source":
				if a[0] == "source" && !s.bash {
					return shellBad("Non-POSIX source command")
				}
				if len(a) != 2 || !strings.HasPrefix(a[1], "/") || s.fs == nil {
					return shellBad("Only explicit absolute source paths are modeled")
				}
				p, n, err := s.fs.resolve(a[1], false)
				if err != nil || n == nil || n.kind != tar.TypeReg || n.mode&0444 == 0 || n.shellArg == nil || !n.shellArg.bodyKnown {
					return shellBad("Source file unavailable or outside inspection scope")
				}
				if s.sources[p] || len(s.sources) >= 8 {
					return shellBad("Shell source cycle or source limit")
				}
				s.sources[p] = true
				s.sourced = append(s.sourced, Step{Role: "shell script argument", Path: p, Format: "script", Layer: n.layer, SHA256: n.sha})
				if e = s.parse(n.shellArg.body, depth+1); e != nil {
					return e
				}
				delete(s.sources, p)
			case "exec":
				if len(a) < 2 || a[1] == "" || strings.HasPrefix(a[1], "-") {
					return shellBad("No fixed external exec target")
				}
				s.target = a[1]
				s.terminalArgs = a[2:]
				if shellName(s.target) && len(s.terminalArgs) > 0 {
					return shellBad("Nested shell arguments are unsupported")
				}
			default:
				return shellBad("External command or unsupported shell builtin before exec requires runtime evidence")
			}
		default:
			return shellBad("Unsupported shell control flow or pipeline requires runtime evidence")
		}
	}
	return nil
}
func (f *filesystem) analyzeShell(plan shellPlan, parent, arch, wd, envPath string, explicitPATH bool, args []string, bash bool, r *Result, seen map[string]bool, depth int) *failure {
	bad := func(msg string) *failure { return issue(Unknown, "SHELL_DELEGATION_UNSUPPORTED", msg, parent) }
	if f.shellEnvUnsafe {
		return bad("Shell startup environment may inject behavior")
	}
	if !plan.bodyKnown {
		return bad(plan.problem)
	}
	if len(args) > maxShellWords {
		return bad("Too many shell arguments")
	}
	for _, a := range args {
		if len(a) > maxShellValue || strings.ContainsAny(a, "\x00\r\n") {
			return bad("Unsupported shell argument")
		}
	}
	vars := make(map[string]string, len(f.shellVars))
	for k, v := range f.shellVars {
		vars[k] = v
	}
	if explicitPATH {
		vars["PATH"] = envPath
	}
	s := shellAnalysis{fs: f, vars: vars, args: append([]string{}, args...), bash: bash, budget: maxShellSteps, sources: map[string]bool{parent: true}}
	if e := s.parse(plan.body, 0); e != nil {
		return bad(e.Error())
	}
	if s.target == "" {
		return bad("No deterministically reached exec command")
	}
	if v, ok := s.vars["PATH"]; ok {
		envPath = v
		explicitPATH = true
	}
	for _, step := range s.sourced {
		step.RequiredBy = parent
		r.Chain = append(r.Chain, step)
	}
	return f.followShell(shellPlan{target: s.target}, parent, arch, wd, envPath, explicitPATH, r, seen, depth)
}
