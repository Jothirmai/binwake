package binwake

import (
	"archive/tar"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// ImageAssertion evaluates immutable image metadata or the final image rootfs,
// before any deployment overlays. Values are never copied into findings.
type ImageAssertion struct {
	Kind   string  `json:"kind"`
	Target string  `json:"target,omitempty"`
	Value  *string `json:"value,omitempty"`
}

func validateAssertions(rules []ImageAssertion) error {
	if len(rules) > 128 {
		return errors.New("at most 128 image assertions are supported")
	}
	for i, a := range rules {
		bad := func() error {
			return fmt.Errorf("invalid image assertion %d (%s)", i+1, "check kind, target and value requirements")
		}
		if len(a.Target) > 4096 || strings.ContainsAny(a.Target, "\x00\r\n") || a.Value != nil && len(*a.Value) > 8192 {
			return bad()
		}
		file := strings.HasPrefix(a.Kind, "path-") || a.Kind == "file-sha256"
		if file && (!strings.HasPrefix(a.Target, "/") || path.Clean(a.Target) != a.Target) {
			return bad()
		}
		switch a.Kind {
		case "path-exists", "path-absent", "env-present", "env-absent", "label-present", "label-absent", "port-present", "port-absent":
			if a.Value != nil || a.Target == "" {
				return bad()
			}
		case "path-type", "path-mode", "path-uid", "path-gid", "path-link", "file-sha256", "env-equals", "label-equals":
			if a.Value == nil || a.Target == "" {
				return bad()
			}
		case "working-dir", "user", "entrypoint", "cmd":
			if a.Value == nil || a.Target != "" {
				return bad()
			}
		default:
			return bad()
		}
		if strings.HasPrefix(a.Kind, "env-") && strings.Contains(a.Target, "=") {
			return bad()
		}
		if a.Value == nil {
			continue
		}
		v := *a.Value
		switch a.Kind {
		case "path-type":
			if !slices.Contains([]string{"file", "directory", "symlink", "char", "block", "fifo"}, v) {
				return bad()
			}
		case "path-mode":
			n, e := strconv.ParseUint(v, 8, 12)
			if e != nil || fmt.Sprintf("%04o", n) != v {
				return bad()
			}
		case "path-uid", "path-gid":
			n, e := strconv.ParseUint(v, 10, 32)
			if e != nil || strconv.FormatUint(n, 10) != v {
				return bad()
			}
		case "file-sha256":
			raw, e := hex.DecodeString(strings.TrimPrefix(v, "sha256:"))
			if !strings.HasPrefix(v, "sha256:") || e != nil || len(raw) != 32 || strings.ToLower(v) != v {
				return bad()
			}
		case "entrypoint", "cmd":
			var list []json.RawMessage
			if !strings.HasPrefix(strings.TrimSpace(v), "[") || json.Unmarshal([]byte(v), &list) != nil {
				return bad()
			}
			for _, entry := range list {
				if len(entry) == 0 || entry[0] != '"' {
					return bad()
				}
			}
		}
	}
	return nil
}

func (o Options) hashAllFiles() bool {
	for _, a := range o.Assertions {
		if a.Kind == "file-sha256" {
			return true
		}
	}
	return false
}

func (f *filesystem) assertImage(cfg *v1.ConfigFile, rules []ImageAssertion) (Status, []Finding) {
	status := Pass
	var findings []Finding
	for i, a := range rules {
		s := f.assertOne(cfg, a)
		code := "IMAGE_ASSERTION_MATCH"
		if s == Fail {
			status = Fail
			code = "IMAGE_ASSERTION_MISMATCH"
		} else if s == Unknown {
			if status != Fail {
				status = Unknown
			}
			code = "IMAGE_ASSERTION_UNVERIFIED"
		}
		findings = append(findings, Finding{Code: code, Message: fmt.Sprintf("Image assertion %d (%s): %s", i+1, a.Kind, s)})
	}
	return status, findings
}

func (f *filesystem) assertOne(cfg *v1.ConfigFile, a ImageAssertion) Status {
	match := func(ok bool) Status {
		if ok {
			return Pass
		}
		return Fail
	}
	want := ""
	if a.Value != nil {
		want = *a.Value
	}
	if strings.HasPrefix(a.Kind, "path-") || a.Kind == "file-sha256" {
		// lstat semantics for path assertions; only content digest follows the final link.
		var n *node
		var err error
		if a.Kind == "file-sha256" {
			_, n, err = f.resolve(a.Target, false)
		} else if a.Target == "/" {
			n = f.nodes["/"]
		} else {
			var parent string
			var pn *node
			parent, pn, err = f.resolve(path.Dir(a.Target), false)
			if err == nil && pn.kind != tar.TypeDir {
				err = errNotDir
			}
			if err == nil {
				n = f.nodes[path.Join(parent, path.Base(a.Target))]
			}
		}
		if err != nil && !errors.Is(err, errMissing) && !errors.Is(err, errNotDir) {
			return Unknown
		}
		if a.Kind == "path-absent" {
			return match(n == nil)
		}
		if n == nil {
			return Fail
		}
		switch a.Kind {
		case "path-exists":
			return Pass
		case "path-type":
			return match(map[byte]string{tar.TypeReg: "file", tar.TypeDir: "directory", tar.TypeSymlink: "symlink", tar.TypeChar: "char", tar.TypeBlock: "block", tar.TypeFifo: "fifo"}[n.kind] == want)
		case "path-mode":
			if n.layer == "" {
				return Unknown
			}
			return match(fmt.Sprintf("%04o", n.mode&07777) == want)
		case "path-uid":
			if n.layer == "" {
				return Unknown
			}
			return match(strconv.Itoa(n.uid) == want)
		case "path-gid":
			if n.layer == "" {
				return Unknown
			}
			return match(strconv.Itoa(n.gid) == want)
		case "path-link":
			return match(n.kind == tar.TypeSymlink && n.link == want)
		case "file-sha256":
			if n.kind != tar.TypeReg {
				return Fail
			}
			if n.sha == "" {
				return Unknown
			}
			return match(n.sha == want)
		}
	}
	c := cfg.Config
	switch a.Kind {
	case "env-present", "env-absent", "env-equals":
		found := false
		value := ""
		for _, x := range c.Env {
			k, v, ok := strings.Cut(x, "=")
			if k != a.Target {
				continue
			}
			if !ok || found && v != value {
				return Unknown
			}
			found = true
			value = v
		}
		switch a.Kind {
		case "env-present":
			return match(found)
		case "env-absent":
			return match(!found)
		default:
			return match(found && value == want)
		}
	case "label-present", "label-absent", "label-equals":
		v, ok := c.Labels[a.Target]
		switch a.Kind {
		case "label-present":
			return match(ok)
		case "label-absent":
			return match(!ok)
		default:
			return match(ok && v == want)
		}
	case "port-present", "port-absent":
		_, ok := c.ExposedPorts[a.Target]
		return match(ok == (a.Kind == "port-present"))
	case "working-dir":
		return match(c.WorkingDir == want)
	case "user":
		return match(c.User == want)
	case "entrypoint", "cmd":
		var list []string
		if json.Unmarshal([]byte(want), &list) != nil {
			return Unknown
		}
		actual := c.Entrypoint
		if a.Kind == "cmd" {
			actual = c.Cmd
		}
		return match(slices.Equal(actual, list))
	}
	return Unknown
}

func mergeChecks(r *Result, s Status, findings []Finding) {
	r.Findings = append(r.Findings, findings...)
	if s == Fail || s == Unknown && r.Status != Fail {
		r.Status = s
	}
}
