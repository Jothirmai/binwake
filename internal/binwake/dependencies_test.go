package binwake

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
)

const glibcLoader = "/lib64/ld-linux-x86-64.so.2"
const muslLoader = "/lib/ld-musl-x86_64.so.1"

// Synthetic ELF64 with a file-backed dynamic string table and no section
// headers. Shared objects intentionally have a zero executable entry point.
func dynamicELF(machine uint16, interpreter string, shared bool, needed []string, runpath, soname string) []byte {
	b := make([]byte, 4096)
	copy(b, elf(machine, interpreter))
	bo := binary.LittleEndian
	if shared {
		bo.PutUint16(b[16:], 3)
		bo.PutUint64(b[24:], 0)
	}
	bo.PutUint64(b[96:], uint64(len(b)))
	bo.PutUint64(b[104:], uint64(len(b)))
	count := bo.Uint16(b[56:])
	ph := 64 + int(count)*56
	bo.PutUint16(b[56:], count+1)
	bo.PutUint32(b[ph:], 2)
	bo.PutUint64(b[ph+8:], 512)
	bo.PutUint64(b[ph+16:], 0x1200)
	stringsAt := 2048
	stringsEnd := stringsAt + 1
	entry := 512
	tag := func(t, val uint64) {
		bo.PutUint64(b[entry:], t)
		bo.PutUint64(b[entry+8:], val)
		entry += 16
	}
	addString := func(s string) uint64 {
		off := uint64(stringsEnd - stringsAt)
		copy(b[stringsEnd:], s)
		stringsEnd += len(s) + 1
		return off
	}
	for _, name := range needed {
		tag(1, addString(name))
	}
	if runpath != "" {
		tag(29, addString(runpath))
	}
	if soname != "" {
		tag(14, addString(soname))
	}
	tag(5, 0x1000+uint64(stringsAt))
	tag(10, uint64(stringsEnd-stringsAt))
	tag(0, 0)
	bo.PutUint64(b[ph+32:], uint64(entry-512))
	bo.PutUint64(b[ph+40:], uint64(entry-512))
	return b
}

func TestDependencyChains(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	app := func(needed []string, runpath string) item {
		return file("app", dynamicELF(62, glibcLoader, false, needed, runpath, ""))
	}
	lib := func(name string, machine uint16, needed []string, runpath, soname string) item {
		return regular(name, dynamicELF(machine, "", true, needed, runpath, soname), 0644)
	}
	tests := []struct {
		name   string
		items  []item
		status Status
		code   string
	}{
		{"direct absolute dependency", []item{app([]string{"/lib/liba.so"}, ""), lib("lib/liba.so", 62, nil, "", "liba.so")}, Pass, "STARTUP_DEPENDENCIES_MATCH"},
		{"missing absolute dependency", []item{app([]string{"/lib/liba.so"}, "")}, Fail, "LIBRARY_MISSING"},
		{"wrong architecture absolute dependency", []item{app([]string{"/lib/liba.so"}, ""), lib("lib/liba.so", 183, nil, "", "")}, Fail, "LIBRARY_ARCH_MISMATCH"},
		{"missing bare dependency", []item{app([]string{"liba.so"}, "")}, Fail, "LIBRARY_MISSING"},
		{"origin runpath", []item{app([]string{"liba.so"}, "$ORIGIN/lib"), lib("lib/liba.so", 62, nil, "", "liba.so")}, Pass, "STARTUP_DEPENDENCIES_MATCH"},
		{"transitive missing", []item{app([]string{"liba.so"}, "/lib"), lib("lib/liba.so", 62, []string{"/lib/libb.so"}, "", "liba.so")}, Fail, "LIBRARY_MISSING"},
		{"transitive cycle", []item{app([]string{"liba.so"}, "/lib"), lib("lib/liba.so", 62, []string{"libb.so"}, "/lib", "liba.so"), lib("lib/libb.so", 62, []string{"liba.so"}, "/lib", "libb.so")}, Pass, "STARTUP_DEPENDENCIES_MATCH"},
		{"symlink to library", []item{app([]string{"liba.so"}, "/lib"), link("lib/liba.so", "liba.so.1"), lib("lib/liba.so.1", 62, nil, "", "liba.so")}, Pass, "STARTUP_DEPENDENCIES_MATCH"},
		{"cache lookup", []item{app([]string{"liba.so"}, ""), regular("etc/ld.so.cache", []byte("cache"), 0644)}, Unknown, "LIBRARY_SEARCH_UNSUPPORTED"},
		{"unsupported token", []item{app([]string{"liba.so"}, "$LIB")}, Unknown, "LIBRARY_SEARCH_UNSUPPORTED"},
		{"search wrong arch may be skipped", []item{app([]string{"liba.so"}, "/lib"), lib("lib/liba.so", 183, nil, "", "liba.so")}, Unknown, "LIBRARY_CANDIDATE_INCOMPATIBLE"},
		{"not ELF", []item{app([]string{"/lib/liba.so"}, ""), regular("lib/liba.so", []byte("not elf"), 0644)}, Fail, "LIBRARY_FORMAT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			items := append([]item{loader}, tt.items...)
			r := scanFixture(t, cfg("/app"), "amd64", o, items...)
			expect(t, r, tt.status, tt.code)
		})
	}
}

func TestDependencyModeOptInAndWhiteout(t *testing.T) {
	o := DefaultOptions()
	app := file("app", dynamicELF(62, glibcLoader, false, []string{"/lib/liba.so"}, "", ""))
	loader := file(strings.TrimPrefix(glibcLoader, "/"), elf(62, ""))
	// Legacy mode continues to check the startup executable and loader only.
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader), Pass, "STARTUP_CHAIN_MATCH")
	o.Dependencies = true
	f := newFixture(t)
	f.addImage("amd64", "amd64", cfg("/app"), nil,
		tarBytes(t, app, loader, regular("lib/liba.so", dynamicELF(62, "", true, nil, "", ""), 0644)),
		tarBytes(t, regular("lib/.wh.liba.so", nil, 0644)))
	// Use the actual layered filesystem, not files removed by a whiteout.
	r := Scan(context.Background(), "", f.finish(), o).Results[0]
	expect(t, r, Fail, "LIBRARY_MISSING")
}

func TestMuslDependencies(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	app := file("app", dynamicELF(62, muslLoader, false, []string{"liba.so"}, "", ""))
	loader := file(strings.TrimPrefix(muslLoader, "/"), elf(62, ""))
	lib := regular("usr/lib/liba.so", dynamicELF(62, "", true, nil, "", "liba.so"), 0644)
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader, lib), Pass, "STARTUP_DEPENDENCIES_MATCH")
	expect(t, scanFixture(t, cfg("/app"), "amd64", o, app, loader), Fail, "LIBRARY_MISSING")
}

func TestARM64DependencyEvidence(t *testing.T) {
	o := DefaultOptions()
	o.Dependencies = true
	loader := "/lib/ld-linux-aarch64.so.1"
	app := file("app", dynamicELF(183, loader, false, []string{"/lib/liba.so"}, "", ""))
	ld := file(strings.TrimPrefix(loader, "/"), elf(183, ""))
	lib := regular("lib/liba.so", dynamicELF(183, "", true, nil, "", "liba.so"), 0644)
	r := scanFixture(t, cfg("/app"), "arm64", o, app, ld, lib)
	expect(t, r, Pass, "STARTUP_DEPENDENCIES_MATCH")
	if len(r.Chain) != 3 {
		t.Fatalf("expected startup, loader, library: %+v", r.Chain)
	}
	dep := r.Chain[2]
	if dep.RequiredBy != "/app" || dep.Needed != "/lib/liba.so" || dep.Architecture != "arm64" || dep.Layer == "" || dep.SHA256 == "" {
		t.Fatalf("missing dependency evidence: %+v", dep)
	}
}

func TestDynamicHeaderBounds(t *testing.T) {
	b := dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "", "")
	d := inspectDynamic(b, int64(len(b)))
	if d.problem != "" || len(d.needed) != 1 || d.needed[0] != "liba.so" {
		t.Fatalf("unexpected dynamic metadata: %+v", d)
	}
	for i := range b {
		_ = inspectDynamic(b[:i], int64(len(b)))
	}
	for _, off := range []int{512, 520, 536, 552} {
		c := append([]byte(nil), b...)
		binary.LittleEndian.PutUint64(c[off:], ^uint64(0))
		_ = inspectDynamic(c, int64(len(c)))
	}
}

func FuzzInspectDynamic(f *testing.F) {
	f.Add(dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "$ORIGIN", ""))
	f.Add([]byte{0x7f, 'E', 'L', 'F'})
	f.Add(withVersion(dynamicELF(62, glibcLoader, false, []string{"liba.so"}, "/lib", ""), "liba.so", "LIB_2", false))
	f.Add(withVersion(dynamicELF(62, "", true, nil, "", "liba.so"), "", "LIB_2", true))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = inspectDynamic(b, int64(len(b)))
	})
}
