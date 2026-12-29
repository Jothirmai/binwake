package binwake

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestRuntimeDescriptorArtifactType(t *testing.T) {
	for _, artifactType := range []string{string(types.OCIConfigJSON), string(types.DockerConfigJSON), "application/vnd.example.custom"} {
		for _, arch := range []uint16{62, 183} {
			f := newFixture(t)
			f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(arch, ""))))
			f.manifests[0].ArtifactType = artifactType
			o := DefaultOptions()
			o.RequirePlatforms = "linux/amd64"
			r := Scan(context.Background(), "", f.finish(), o)
			if len(r.Results) != 1 {
				t.Fatalf("unexpected results: %+v", r)
			}
			if arch == 62 {
				expect(t, r.Results[0], Pass, "STARTUP_CHAIN_MATCH")
			} else {
				expect(t, r.Results[0], Fail, "ARCH_MISMATCH")
			}
		}
	}
}

func TestLargeDynamicPrefixCompatibility(t *testing.T) {
	b := dynamicELF(62, glibcLoader, false, []string{"/lib/liba.so"}, "", "")
	// Move PT_DYNAMIC beyond the original 16 MiB cap while preserving
	// the original file-backed string table and segment bounds.
	off := int(dynamicPrefixLimit) + 4096
	large := make([]byte, off+4096)
	copy(large, b)
	bo := binary.LittleEndian
	count := int(bo.Uint16(b[56:]))
	ph := 64 + (count-1)*56
	size := int(bo.Uint64(b[ph+32:]))
	copy(large[off:], b[512:512+size])
	bo.PutUint64(large[ph+8:], uint64(off))
	bo.PutUint64(large[ph+16:], uint64(off)+0x1000)
	bo.PutUint64(large[96:], uint64(len(large)))
	bo.PutUint64(large[104:], uint64(len(large)))
	if got := inspectDynamic(large[:dynamicPrefixLimit], int64(len(large))); !retryELFPrefix(got.problem) {
		t.Fatalf("fixture did not reproduce original issue: %+v", got)
	}
	o := DefaultOptions()
	o.Dependencies = true
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	lib := regular("lib/liba.so", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, file("app", large), loader, lib), Pass, "STARTUP_DEPENDENCIES_MATCH")
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, file("app", large), loader), Fail, "LIBRARY_MISSING")
	if retryELFPrefix("invalid or oversized PT_DYNAMIC table") {
		t.Fatal("malformed table must not expand prefix")
	}
}

func TestCacheLoaderVersionCompatibility(t *testing.T) {
	entry := cacheEntry{name: "liba.so", file: "/lib/liba.so", flags: 0x303, osversion: parseKernel("5.4.0")}
	c := &loaderCache{entries: map[string][]cacheEntry{entry.name: {entry}}}
	o := DefaultOptions()
	if _, problem := c.lookupTargetProfile("amd64", entry.name, o, 0, false, false); !strings.Contains(problem, "--target-kernel") {
		t.Fatalf("expected actionable kernel requirement, got %q", problem)
	}
	if got, problem := c.lookupTargetProfile("amd64", entry.name, o, 0, true, true); got != entry.file || problem != "" {
		t.Fatalf("modern cache: %q %q", got, problem)
	}
	o.TargetKernel = "6.8.0"
	if got, problem := c.lookupTargetProfile("amd64", entry.name, o, 0, false, false); got != entry.file || problem != "" {
		t.Fatalf("declared target: %q %q", got, problem)
	}
	for _, v := range []string{"GLIBC_2.35", "GLIBC_PRIVATE", "GLIBC_2.36.1", "GLIBC_2.+36"} {
		if glibcVersionAtLeast(v, 36) {
			t.Fatalf("unrecognized modern profile %s", v)
		}
	}
	if !glibcVersionAtLeast("GLIBC_2.36", 36) || !glibcVersionAtLeast("GLIBC_2.42", 36) {
		t.Fatal("modern glibc profile missing")
	}
}

func TestExplicitShellScriptAndLiteralShellCompatibility(t *testing.T) {
	o := DefaultOptions()
	o.ShellDelegation = true
	sh := file("bin/sh", elf(62, ""))
	bash := file("bin/bash", elf(62, ""))
	app := file("app", elf(62, ""))
	wrong := file("app", elf(183, ""))
	c := cfg("/bin/sh")
	c.Cmd = []string{"/bin/sh", "-c", "bash"}
	expect(t, scanFixture(t, c, "amd64", o, sh, bash), Pass, "STARTUP_SHELL_MATCH")
	expect(t, scanFixture(t, c, "amd64", o, link("bin/sh", "bash"), bash), Pass, "STARTUP_SHELL_MATCH")
	expect(t, scanFixture(t, c, "amd64", o, sh, file("bin/bash", elf(183, ""))), Fail, "ARCH_MISMATCH")
	c.Cmd = []string{"/bin/sh", "-c", "/app"}
	expect(t, scanFixture(t, c, "amd64", o, sh, app), Pass, "STARTUP_SHELL_MATCH")
	expect(t, scanFixture(t, c, "amd64", o, sh, wrong), Fail, "ARCH_MISMATCH")
	c.Cmd = []string{"/bin/sh", "/run.sh"}
	script := regular("run.sh", []byte("exec /app\n"), 0644)
	expect(t, scanFixture(t, c, "amd64", o, sh, script, app), Pass, "STARTUP_SHELL_MATCH")
	expect(t, scanFixture(t, c, "amd64", o, sh, script, wrong), Fail, "ARCH_MISMATCH")
	expect(t, scanFixture(t, c, "amd64", o, sh, app), Fail, "STARTUP_MISSING")
	complex := regular("run.sh", []byte("if [ -n \"$X\" ]; then\nexec /app\nfi\n"), 0644)
	expect(t, scanFixture(t, c, "amd64", o, sh, complex, app), Unknown, "SHELL_DELEGATION_UNSUPPORTED")
	c.Cmd = []string{"/bin/sh", "-c", "bash -c /app"}
	expect(t, scanFixture(t, c, "amd64", o, sh, bash, app), Unknown, "SHELL_DELEGATION_UNSUPPORTED")
	for _, b := range []string{"echo /app", "VAR=/app", "exec \"$@\"", "/app > /tmp/out"} {
		if plan := literalShell(b); plan.problem == "" {
			t.Fatalf("unsafe shell plan accepted: %q", b)
		}
	}
	c.Cmd = []string{"/bin/sh", "/run.sh"}
	o.Dependencies = true
	r := scanFixture(t, c, "amd64", o, sh, complex, app)
	expect(t, r, Unknown, "SHELL_DELEGATION_UNSUPPORTED")
	if len(r.Findings) != 2 || r.Findings[1].Code != "KNOWN_CHAIN_DEPENDENCIES_MATCH" {
		t.Fatalf("missing partial dependency evidence: %+v", r)
	}
}

func TestExplicitLoaderPreload(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	c := cfg("/app")
	c.Env = append(c.Env, "LD_PRELOAD=/lib/pre.so")
	app := file("app", dynamicELF(62, glibcLoader, false, []string{"pre.so"}, "", ""))
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	pre := regular("lib/pre.so", dynamicELF(62, "", true, []string{"/lib/liba.so"}, "", "pre.so"), 0644)
	lib := regular("lib/liba.so", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)
	r := scanFixture(t, c, "amd64", o, app, loader, pre, lib)
	expect(t, r, Pass, "STARTUP_DEPENDENCIES_MATCH")
	found := false
	for _, s := range r.Chain {
		if s.Role == "preloaded library" && s.Path == "/lib/pre.so" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing preload evidence")
	}
	expect(t, scanFixture(t, c, "amd64", o, app, loader, pre), Fail, "LIBRARY_MISSING")
	expect(t, scanFixture(t, c, "amd64", o, app, loader), Unknown, "LIBRARY_PRELOAD_UNVERIFIED")
	bad := regular("lib/pre.so", dynamicELF(183, "", true, nil, "", "pre.so"), 0644)
	expect(t, scanFixture(t, c, "amd64", o, app, loader, bad), Unknown, "LIBRARY_PRELOAD_UNVERIFIED")
	c.Env[1] = "LD_PRELOAD=pre.so"
	expect(t, scanFixture(t, c, "amd64", o, app, loader, pre, lib), Unknown, "LIBRARY_SEARCH_UNSUPPORTED")
}
