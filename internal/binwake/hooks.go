package binwake

import (
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"strings"
)

type namedExecHook struct {
	name   string
	action *execAction
}

func (d *Deployment) hooks() []namedExecHook {
	c := d.container
	var out []namedExecHook
	for _, x := range []struct {
		name string
		h    *hookAction
	}{{"startupProbe", c.StartupProbe}, {"readinessProbe", c.ReadinessProbe}, {"livenessProbe", c.LivenessProbe}} {
		if x.h != nil && x.h.Exec != nil {
			out = append(out, namedExecHook{x.name, x.h.Exec})
		}
	}
	if c.Lifecycle != nil {
		for _, x := range []struct {
			name string
			h    *hookAction
		}{{"postStart", c.Lifecycle.PostStart}, {"preStop", c.Lifecycle.PreStop}} {
			if x.h != nil && x.h.Exec != nil {
				out = append(out, namedExecHook{x.name, x.h.Exec})
			}
		}
	}
	return out
}
func (d *Deployment) HasExecHooks() bool { return len(d.hooks()) > 0 }
func (d *Deployment) checkHooks(f *filesystem, cfg *v1.ConfigFile, arch string, r *Result) {
	for _, h := range d.hooks() {
		cmd := h.action.Command
		if len(cmd) == 0 || len(cmd) > 256 {
			r.Status = Unknown
			r.Findings = append(r.Findings, Finding{Code: "DEPLOYMENT_HOOK_UNSUPPORTED", Message: "Invalid or oversized executable hook", Target: h.name})
			return
		}
		for _, arg := range cmd {
			if strings.Contains(arg, "$(") || strings.ContainsRune(arg, 0) {
				r.Status = Unknown
				r.Findings = append(r.Findings, Finding{Code: "DEPLOYMENT_HOOK_UNSUPPORTED", Message: "Hook command requires unresolved runtime expansion", Target: h.name})
				return
			}
		}
		// A probe/lifecycle action is a separate process with the same effective
		// image environment, working directory and launch identity.
		hookCfg := *cfg
		hookCfg.Config.Entrypoint = append([]string{}, cmd...)
		hookCfg.Config.Cmd = nil
		local := Result{Platform: r.Platform, Digest: r.Digest, Status: Unknown, Findings: []Finding{}}
		f.check(&hookCfg, arch, "", &local)
		// Preserve original library/script roles during permission validation.
		for _, step := range local.Chain {
			step.Role = h.name + ": " + step.Role
			r.Chain = append(r.Chain, step)
		}
		if local.Status != Pass {
			r.Status = local.Status
			for _, finding := range local.Findings {
				finding.Target = h.name
				r.Findings = append(r.Findings, finding)
			}
			return
		}
		wd := hookCfg.Config.WorkingDir
		if wd == "" {
			wd = "/"
		}
		if fail := f.checkPermissions(&hookCfg, wd, &local); fail != nil {
			r.Status = fail.status
			fail.finding.Target = h.name
			r.Findings = append(r.Findings, fail.finding)
			return
		}
	}
	if d.HasExecHooks() {
		r.Findings = append(r.Findings, Finding{Code: "DEPLOYMENT_EXEC_HOOKS_MATCH", Message: "Executable probe and lifecycle command startup chains passed static inspection; exit behavior and network probes are not verified."})
	}
}
