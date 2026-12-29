package binwake

import (
	"archive/tar"
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func cacheFixture(entries ...cacheEntry) []byte {
	b := make([]byte, 48+24*len(entries))
	copy(b, cacheMagic)
	bo := binary.LittleEndian
	bo.PutUint32(b[20:], uint32(len(entries)))
	b[28] = 2
	for i, e := range entries {
		k := uint32(len(b))
		b = append(b, []byte(e.name)...)
		b = append(b, 0)
		v := uint32(len(b))
		b = append(b, []byte(e.file)...)
		b = append(b, 0)
		p := b[48+i*24:]
		bo.PutUint32(p, e.flags)
		bo.PutUint32(p[4:], k)
		bo.PutUint32(p[8:], v)
		bo.PutUint32(p[12:], e.osversion)
		bo.PutUint64(p[16:], e.hwcap)
	}
	bo.PutUint32(b[24:], uint32(len(b)-48-24*len(entries)))
	return b
}

func TestLoaderCache(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	app := file("app", dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "", ""))
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	lib := regular("custom/liba.so.1", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)
	entry := cacheEntry{name: "liba.so", file: "/custom/liba.so.1", flags: 0x303}
	cached := regular("etc/ld.so.cache", cacheFixture(entry), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, lib, cached), Pass, "STARTUP_DEPENDENCIES_MATCH")
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, cached), Fail, "LIBRARY_MISSING")
	entry.hwcap = 1 << 62
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, lib, regular("etc/ld.so.cache", cacheFixture(entry), 0644)), Unknown, "LIBRARY_SEARCH_UNSUPPORTED")
	b := cacheFixture(cacheEntry{name: "liba.so", file: "/lib/liba.so", flags: 0xa03})
	c := inspectCache(b, int64(len(b)))
	if p, problem := c.lookup("arm64", "liba.so"); p != "/lib/liba.so" || problem != "" {
		t.Fatalf("unexpected cache: %q %q", p, problem)
	}
	for i := range b {
		_ = inspectCache(b[:i], int64(len(b)))
	}
	compat := make([]byte, 16)
	copy(compat, oldCacheMagic)
	compat = append(compat, b...)
	c = inspectCache(compat, int64(len(compat)))
	if p, problem := c.lookup("arm64", "liba.so"); p != "/lib/liba.so" || problem != "" {
		t.Fatalf("unexpected compat cache: %q %q", p, problem)
	}
	binary.LittleEndian.PutUint32(b[52:], 0xffffffff)
	c = inspectCache(b, int64(len(b)))
	if c.problem == "" {
		t.Fatal("invalid string offset accepted")
	}
}

func TestInheritedSearch(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	b := dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "/custom", "")
	bo := binary.LittleEndian
	for i := 512; bo.Uint64(b[i:]) != 0; i += 16 {
		if bo.Uint64(b[i:]) == 29 {
			bo.PutUint64(b[i:], 15)
		}
	}
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	a := regular("custom/liba.so", dynamicELF(62, "", true, []string{"libb.so"}, "", "liba.so"), 0644)
	lib := regular("custom/libb.so", dynamicELF(62, "", true, nil, "", "libb.so"), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, file("app", b), loader, a, lib), Pass, "STARTUP_DEPENDENCIES_MATCH")
	// RUNPATH is not inherited by glibc.
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, file("app", dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "/custom", "")), loader, a, lib), Unknown, "LIBRARY_SEARCH_UNSUPPORTED")
	musl := file(strings.TrimPrefix(muslLoader, "/"), elf(62, ""))
	app := file("app", dynamicELF(62, muslLoader, false, []string{"libb.so"}, "", ""))
	conf := regular("etc/ld-musl-x86_64.path", []byte("/other\n/custom\n"), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, musl, lib, conf), Pass, "STARTUP_DEPENDENCIES_MATCH")
}

// Append a single GNU version requirement or definition to an existing ELF
// fixture, preserving program-header-driven metadata.
func withVersion(b []byte, provider, version string, definition bool) []byte {
	bo := binary.LittleEndian
	end, strSizeAt := 512, 0
	for bo.Uint64(b[end:]) != 0 {
		if bo.Uint64(b[end:]) == 10 {
			strSizeAt = end + 8
		}
		end += 16
	}
	nextString := func(s string) uint32 {
		off := bo.Uint64(b[strSizeAt:])
		copy(b[2048+off:], s)
		bo.PutUint64(b[strSizeAt:], off+uint64(len(s))+1)
		return uint32(off)
	}
	name := nextString(version)
	tag := func(t, v uint64) { bo.PutUint64(b[end:], t); bo.PutUint64(b[end+8:], v); end += 16 }
	const loc = 3000
	p := b[loc:]
	if definition {
		tag(0x6ffffffc, 0x1000+loc)
		tag(0x6ffffffd, 1)
		bo.PutUint16(p, 1)
		bo.PutUint16(p[4:], 2)
		bo.PutUint16(p[6:], 1)
		bo.PutUint32(p[8:], elfHash(version))
		bo.PutUint32(p[12:], 20)
		bo.PutUint32(p[20:], name)
	} else {
		tag(0x6ffffffe, 0x1000+loc)
		tag(0x6fffffff, 1)
		bo.PutUint16(p, 1)
		bo.PutUint16(p[2:], 1)
		bo.PutUint32(p[4:], nextString(provider))
		bo.PutUint32(p[8:], 16)
		bo.PutUint32(p[16:], elfHash(version))
		bo.PutUint16(p[22:], 2)
		bo.PutUint32(p[24:], name)
	}
	tag(0, 0)
	last := 64 + (int(bo.Uint16(b[56:]))-1)*56
	bo.PutUint64(b[last+32:], uint64(end-512))
	bo.PutUint64(b[last+40:], uint64(end-512))
	return b
}

func TestGNUSymbolVersions(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	app := file("app", withVersion(dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "/lib", ""), "liba.so", "LIB_2", false))
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	lib := func(version string) item {
		return regular("lib/liba.so", withVersion(dynamicELF(62, "", true, nil, "", "liba.so"), "", version, true), 0644)
	}
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, lib("LIB_2")), Pass, "STARTUP_DEPENDENCIES_MATCH")
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, lib("LIB_1")), Fail, "LIBRARY_VERSION_MISMATCH")
	unversioned := regular("lib/liba.so", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, unversioned), Unknown, "LIBRARY_VERSION_UNSUPPORTED")
	for i := range app.body {
		_ = inspectDynamic(app.body[:i], int64(len(app.body)))
	}
}

func TestLiteralShellDelegation(t *testing.T) {
	o := DefaultOptions()
	o.ShellDelegation = true
	shell := file("bin/sh", elf(62, ""))
	good := file("app", elf(62, ""))
	bad := file("app", elf(183, ""))
	script := file("entry", []byte("#!/bin/sh\n# start\nexec /app --serve\n"))
	expect(t, scanFixture(t, cfg("/entry"), "amd64", o, script, shell, good), Pass, "STARTUP_SHELL_MATCH")
	expect(t, scanFixture(t, cfg("/entry"), "amd64", o, script, shell, bad), Fail, "ARCH_MISMATCH")
	expect(t, scanFixture(t, cfg("/entry"), "amd64", o, script, shell), Fail, "STARTUP_MISSING")
	wrapper := file("entry", []byte("#!/bin/sh\nset -eu\nexec /app \"$@\"\n"))
	expect(t, scanFixture(t, cfg("/entry"), "amd64", o, wrapper, shell, good), Pass, "STARTUP_SHELL_MATCH")
	for _, s := range []string{"exec \"$APP\"", "echo hello; exec /app", "exec /app\nexec /bin/sh", "exec\u00a0/app", "exec /app > log"} {
		expect(t, scanFixture(t, cfg("/entry"), "amd64", o, file("entry", []byte("#!/bin/sh\n"+s)), shell, good), Unknown, "SHELL_DELEGATION_UNSUPPORTED")
	}
	envCfg := cfg("/app")
	envCfg.Env = append(envCfg.Env, "ENV=production")
	expect(t, scanFixture(t, envCfg, "amd64", o, good), Pass, "STARTUP_SHELL_MATCH")
	envCfg.Cmd = []string{"/entry"}
	expect(t, scanFixture(t, envCfg, "amd64", o, script, shell, good), Unknown, "SHELL_DELEGATION_UNSUPPORTED")
	c := cfg("/bin/sh")
	c.Cmd = []string{"/bin/sh", "-c", "exec /app"}
	expect(t, scanFixture(t, c, "amd64", o, shell, bad), Fail, "ARCH_MISMATCH")
}

func TestRequiredPlatformsPolicy(t *testing.T) {
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(t, file("app", elf(62, ""))))
	o := DefaultOptions()
	o.RequirePlatforms = "linux/amd64,linux/arm64"
	r := Scan(context.Background(), "", f.finish(), o)
	if r.Status != Fail || len(r.RequiredPlatforms) != 2 || len(r.Results) != 2 {
		t.Fatalf("unexpected policy report %+v", r)
	}
	expect(t, r.Results[1], Fail, "REQUIRED_PLATFORM_MISSING")
	o.RequirePlatforms = "linux/amd64"
	r = Scan(context.Background(), "", f.dir, o)
	if r.Status != Pass {
		t.Fatalf("unexpected status %+v", r)
	}
	o.RequirePlatforms = "linux/amd64,linux/amd64"
	if o.Validate() == nil {
		t.Fatal("duplicate required platform accepted")
	}
}

func FuzzLoaderCache(f *testing.F) {
	f.Add(cacheFixture(cacheEntry{name: "liba.so", file: "/lib/liba.so", flags: 0x303}))
	f.Add([]byte("glibc-ld.so.cache1.1"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = inspectCache(b, int64(len(b)))
	})
}

func BenchmarkDependencyScan(b *testing.B) {
	f := newFixture(b)
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	items := []item{loader, file("app", dynamicELF(62, glibcLoader, false, []string{"/lib/lib0.so"}, "", ""))}
	for i := 0; i < 32; i++ {
		var needed []string
		if i < 31 {
			needed = []string{fmt.Sprintf("/lib/lib%d.so", i+1)}
		}
		items = append(items, regular(fmt.Sprintf("lib/lib%d.so", i), dynamicELF(62, "", true, needed, "", ""), 0644))
	}
	f.addImage("amd64", "amd64", cfg("/app"), nil, tarBytes(b, items...))
	layout := f.finish()
	for _, mode := range []struct {
		name string
		deps bool
	}{{"legacy", false}, {"dependencies", true}} {
		b.Run(mode.name, func(b *testing.B) {
			o := DefaultOptions()
			o.Dependencies = mode.deps
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				r := Scan(context.Background(), "", layout, o)
				if r.Status != Pass {
					b.Fatal(r)
				}
			}
		})
	}
}

func TestKnownDefaultLoaderProfile(t *testing.T) {
	b := dynamicELF(62, "", false, nil, "", "ld-linux-x86-64.so.2")
	copy(b[3500:], []byte("/lib/x86_64-linux-gnu/\x00/usr/lib/x86_64-linux-gnu/\x00/lib/\x00/usr/lib/\x00"))
	d := inspectDynamic(b, int64(len(b)))
	if d.problem != "" || len(d.defaultDirs) != 4 {
		t.Fatalf("expected recognized loader profile: %+v", d)
	}
	o := DefaultOptions()
	o.Dependencies = true
	loader := file(strings.TrimPrefix(glibcLoader, "/"), b)
	app := file("app", dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "", ""))
	lib := regular("lib/x86_64-linux-gnu/liba.so", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, loader, app, lib), Pass, "STARTUP_DEPENDENCIES_MATCH")
	copy(b[3600:], []byte("/lib64/\x00/usr/lib64/\x00"))
	d = inspectDynamic(b, int64(len(b)))
	if len(d.defaultDirs) != 0 {
		t.Fatal("conflicting loader profiles should not be inferred")
	}
}

func TestKernelAndModernCache(t *testing.T) {
	ent := cacheEntry{name: "liba.so", file: "/lib/liba.so", flags: 0x303, osversion: parseKernel("5.4.0")}
	b := cacheFixture(ent)
	c := inspectCache(b, int64(len(b)))
	o := DefaultOptions()
	if _, p := c.lookupTarget("amd64", ent.name, o, 0, false); p == "" {
		t.Fatal("undeclared kernel passed")
	}
	o.TargetKernel = "5.3.9"
	if _, p := c.lookupTarget("amd64", ent.name, o, 0, false); p == "" {
		t.Fatal("older kernel passed")
	}
	o.TargetKernel = "6.8.0"
	if got, p := c.lookupTarget("amd64", ent.name, o, 0, false); p != "" || got != ent.file {
		t.Fatalf("%s %s", got, p)
	}
	hw := cacheEntry{name: "liba.so", file: "/lib/glibc-hwcaps/x86-64-v3/liba.so", flags: 0x303, hwcap: 1 << 62}
	b = cacheFixture(hw, ent)
	le := binary.LittleEndian
	nameOffset := len(b)
	b = append(b, []byte("x86-64-v3\x00")...)
	le.PutUint32(b[24:], uint32(len(b)-48-48))
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	ext := len(b)
	b = append(b, make([]byte, 28)...)
	le.PutUint32(b[32:], uint32(ext))
	le.PutUint32(b[ext:], 3936625012)
	le.PutUint32(b[ext+4:], 1)
	le.PutUint32(b[ext+8:], 1)
	le.PutUint32(b[ext+16:], uint32(ext+24))
	le.PutUint32(b[ext+20:], 4)
	le.PutUint32(b[ext+24:], uint32(nameOffset))
	c = inspectCache(b, int64(len(b)))
	if c.problem != "" {
		t.Fatal(c.problem)
	}
	o.AMD64Level = 2
	if got, p := c.lookupTarget("amd64", ent.name, o, 0, true); p != "" || got != ent.file {
		t.Fatalf("%s %s", got, p)
	}
	o.AMD64Level = 3
	if got, p := c.lookupTarget("amd64", ent.name, o, 0, true); p != "" || got != hw.file {
		t.Fatalf("%s %s", got, p)
	}
	if _, p := c.lookupTarget("amd64", ent.name, o, 0, false); p == "" {
		t.Fatal("unrecognized loader passed")
	}
	b = cacheFixture(cacheEntry{name: "liba.so", file: "/lib/liba.so", flags: 0x403})
	b[28] = 3
	be := binary.BigEndian
	for _, i := range []int{20, 24, 32, 48, 52, 56, 60} {
		be.PutUint32(b[i:], le.Uint32(b[i:]))
	}
	be.PutUint64(b[64:], le.Uint64(b[64:]))
	c = inspectCache(b, int64(len(b)))
	if got, p := c.lookup("s390x", "liba.so"); p != "" || got != "/lib/liba.so" {
		t.Fatalf("%s %s", got, p)
	}
}

func TestDirectModernHardwareSearchAndTunables(t *testing.T) {
	f := newFS(100)
	info := inspectDynamic(dynamicELF(62, "", true, nil, "", "liba.so"), 4096)
	for _, p := range []string{"/lib", "/lib/glibc-hwcaps", "/lib/glibc-hwcaps/x86-64-v3"} {
		if _, _, e := f.resolve(p, true); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{"/lib/glibc-hwcaps/x86-64-v3/liba.so", "/lib/liba.so"} {
		f.nodes[p] = &node{kind: tar.TypeReg, dyn: &info}
	}
	d := dependencyResolver{fs: f, arch: "amd64", loader: "glibc", wd: "/", origin: "/", modernHWCaps: true, env: map[string]string{}}
	request := &dynamicInfo{hasRunpath: true, runpath: "/lib"}
	f.options.AMD64Level = 2
	if p, _, fail := d.find("/app", request, "liba.so"); fail != nil || p != "/lib/liba.so" {
		t.Fatalf("%s %+v", p, fail)
	}
	f.options.AMD64Level = 3
	if p, _, fail := d.find("/app", request, "liba.so"); fail != nil || p != "/lib/glibc-hwcaps/x86-64-v3/liba.so" {
		t.Fatalf("%s %+v", p, fail)
	}
	d.modernHWCaps = false
	if _, _, fail := d.find("/app", request, "liba.so"); fail == nil || fail.status != Unknown {
		t.Fatal("unknown loader used hardware directories")
	}
	c := cfg("/app")
	c.Env = append(c.Env, "GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX2")
	o := DefaultOptions()
	o.Dependencies = true
	expect(t, scanFixture(t, c, "amd64", o, file("app", dynamicELF(62, glibcLoader, false, nil, "", "")), file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))), Unknown, "LIBRARY_SEARCH_UNSUPPORTED")
	// The official MongoDB images disable glibc's rseq registration; this
	// changes thread runtime behavior, not the modeled ELF search.
	for _, v := range []string{"glibc.pthread.rseq=0", "glibc.pthread.rseq=1"} {
		c := cfg("/app")
		c.Env = append(c.Env, "GLIBC_TUNABLES="+v)
		expect(t, scanFixture(t, c, "amd64", o, file("app", dynamicELF(62, glibcLoader, false, []string{"/lib/liba.so"}, "", "")), file(strings.TrimPrefix(glibcLoader, "/"), elf(62, "")), regular("lib/liba.so", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)), Pass, "STARTUP_DEPENDENCIES_MATCH")
	}
	for _, v := range []string{"glibc.pthread.rseq=2", "glibc.pthread.rseq=0:glibc.cpu.hwcaps=-AVX2", "glibc.unknown=0"} {
		if knownLoaderNeutralTunables(v) {
			t.Fatalf("unmodeled tunable accepted %q", v)
		}
	}
}
