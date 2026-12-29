package binwake

import (
	"strings"
	"testing"
	"time"
)

func TestBoundedShellAnalysis(t *testing.T) {
	o := DefaultOptions()
	o.ShellDelegation = true
	o.ShellAnalysis = true
	bash := file("bin/bash", elf(62, ""))
	sh := file("bin/sh", elf(62, ""))
	good := file("bin/app", elf(62, ""))
	wrong := file("bin/wrong", elf(183, ""))
	c := cfg("/entry")
	c.Cmd = []string{"/entry", "/bin/app"}
	run := func(body string, want Status, code string, extra ...item) {
		t.Helper()
		items := append([]item{file("entry", []byte("#!/bin/bash\n"+body)), bash, sh, good, wrong}, extra...)
		expect(t, scanFixture(t, c, "amd64", o, items...), want, code)
	}
	run("exec \"$@\"\n", Pass, "STARTUP_SHELL_MATCH")
	run("set -- /bin/wrong\nexec \"$@\"\n", Fail, "ARCH_MISMATCH")
	run("if [ \"$1\" = /bin/app ]; then\nset -- /bin/app\nelse\nset -- /bin/wrong\nfi\nexec \"$@\"\n", Pass, "STARTUP_SHELL_MATCH")
	run("if [ \"$1\" != /bin/app ]; then\nset -- /bin/app\nelse\nset -- /bin/wrong\nfi\nexec \"$@\"\n", Fail, "ARCH_MISMATCH")
	run("for picked in /bin/wrong /bin/app; do\n chosen=\"$picked\"\ndone\nexec \"$chosen\"\n", Pass, "STARTUP_SHELL_MATCH")
	run("export PATH=\"/bin:$PATH\"\nset -- app\nexec \"$@\"\n", Pass, "STARTUP_SHELL_MATCH")
	run("source /vars.sh\nexec \"$target\"\n", Pass, "STARTUP_SHELL_MATCH", regular("vars.sh", []byte("target=/bin/app\n"), 0644))
	run("source /vars.sh\nexec \"$target\"\n", Unknown, "SHELL_DELEGATION_UNSUPPORTED", regular("vars.sh", []byte("source /vars.sh\n"), 0644))
	for _, body := range []string{
		"if external-check; then\nexec /bin/app\nelse\nexec /bin/wrong\nfi\n",
		"exec \"$MISSING\"\n",
		"target=$(echo /bin/app)\nexec \"$target\"\n",
		"exec /bin/app > /tmp/log\n",
		"export LD_PRELOAD=/tmp/lib.so\nexec /bin/app\n",
		"while true; do set -- /bin/app; done\nexec \"$@\"\n",
		"source /missing.sh\nexec /bin/app\n",
		"exec $1\n",
		"set -- /bin/bash -c /bin/wrong\nexec \"$@\"\n",
	} {
		run(body, Unknown, "SHELL_DELEGATION_UNSUPPORTED")
	}
	c.Cmd = []string{"/bin/bash", "/run.sh", "/bin/wrong"}
	expect(t, scanFixture(t, c, "amd64", o, bash, wrong, regular("run.sh", []byte("exec \"$@\"\n"), 0644)), Fail, "ARCH_MISMATCH")
	c.Cmd = []string{"/bin/bash", "-c", "exec \"$@\"", "wrapper", "/bin/app"}
	expect(t, scanFixture(t, c, "amd64", o, bash, good), Pass, "STARTUP_SHELL_MATCH")
}
func TestTargetProfileBinding(t *testing.T) {
	p := TargetProfile{SchemaVersion: 1, Platform: "linux/arm64", KernelRelease: "6.12.300-aws", Source: "local-linux-uname", ObservedAt: time.Now().UTC()}
	o := DefaultOptions()
	o.Dependencies = true
	if e := o.BindTargetProfile(p); e != nil {
		t.Fatal(e)
	}
	if o.TargetKernel != "6.12.255" || o.Platform != "linux/arm64" || !strings.HasPrefix(o.TargetProfileHash, "sha256:") {
		t.Fatalf("%+v", o)
	}
	if e := o.Validate(); e != nil {
		t.Fatal(e)
	}
	o2 := DefaultOptions()
	o2.Platform = "linux/amd64"
	if e := o2.BindTargetProfile(p); e == nil {
		t.Fatal("accepted foreign profile")
	}
	p.KernelRelease = "not-a-kernel"
	if _, e := p.Validate(); e == nil {
		t.Fatal("accepted invalid kernel")
	}
}
