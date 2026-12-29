package binwake

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	dynamicPrefixLimit int64 = 16 << 20
	maxDynamicPrefix   int64 = 128 << 20
	maxDynamicEntries        = 4096
	maxNeeded                = 256
	maxDynamicText           = 64 << 10
)

type dynamicInfo struct {
	object                 executable
	needed                 []string
	runpath, rpath, soname string
	hasRunpath, hasRpath   bool
	problem                string
	requirements           []versionRequirement
	versions               map[string]bool
	versionIndices         map[uint16]string
	requirementIndices     map[uint16]string
	defaultDirs            []string
}

func (d dynamicInfo) cost() int64 {
	n := 256 + len(d.problem) + len(d.runpath) + len(d.rpath) + len(d.soname)
	for _, name := range d.needed {
		n += 32 + len(name)
	}
	for _, v := range d.requirements {
		n += 64 + len(v.provider) + len(v.name)
	}
	for _, dir := range d.defaultDirs {
		n += 32 + len(dir)
	}
	for v := range d.versions {
		n += 64 + len(v)
	}
	return int64(n + 64*(len(d.versionIndices)+len(d.requirementIndices)))
}

// Decode dynamic metadata from program headers, not section headers (which
// may be stripped). The caller retains at most one bounded prefix per file.
func inspectDynamic(b []byte, size int64) dynamicInfo {
	d := dynamicInfo{object: elfObjectHeader(b, size, false)}
	bad := func(msg string) dynamicInfo {
		d.problem = msg
		return d
	}
	if d.object.problem != "" {
		return bad(d.object.problem)
	}
	if !supportedELFABI(d.object.arch) {
		return bad("unsupported architecture for dynamic metadata")
	}
	if len(b) < 64 || b[4] != 2 || (b[5] != 1 && b[5] != 2) {
		return bad("dependency metadata requires ELF64")
	}
	bo := elfOrder(b)
	if b[7] != 0 && b[7] != 3 || b[8] != 0 {
		return bad("non-baseline Linux ELF OS/ABI identification")
	}
	flags := d.object.flags
	switch d.object.arch {
	case "amd64", "arm64", "s390x":
		if flags != 0 {
			return bad("unsupported ELF machine flags")
		}
	case "riscv64":
		// Standard RVC and double/soft-float LP64 ABIs only. Dynamic
		// objects must use one consistent floating-point ABI.
		if flags&^7 != 0 || flags&6 != 0 && flags&6 != 4 {
			return bad("unsupported RISC-V machine flags")
		}
	case "ppc64le":
		if flags != 2 && (flags != 0 || d.object.dynamic) {
			return bad("PPC64LE dynamic objects require ELFv2")
		}
	}
	if !d.object.dynamic {
		return d
	}
	phoff := bo.Uint64(b[32:40])
	ents := uint64(bo.Uint16(b[54:56]))
	num := uint64(bo.Uint16(b[56:58]))
	var dynOff, dynSize uint64
	found := false
	for i := uint64(0); i < num; i++ {
		p := b[phoff+i*ents : phoff+(i+1)*ents]
		if bo.Uint32(p) != 2 {
			continue
		}
		if found {
			return bad("multiple PT_DYNAMIC segments")
		}
		found = true
		dynOff, dynSize = bo.Uint64(p[8:16]), bo.Uint64(p[32:40])
	}
	if !found || dynSize == 0 || dynSize%16 != 0 || dynSize/16 > maxDynamicEntries {
		return bad("invalid or oversized PT_DYNAMIC table")
	}
	if dynOff > uint64(len(b)) || dynSize > uint64(len(b))-dynOff {
		return bad("PT_DYNAMIC exceeds bounded ELF prefix")
	}
	var strAddr, strSize uint64
	var haveAddr, haveSize, terminated bool
	var needed []uint64
	var runpath, rpath, soname *uint64
	versions := versionTags{seen: map[uint64]bool{}}
	for off := dynOff; off < dynOff+dynSize; off += 16 {
		tag, val := bo.Uint64(b[off:]), bo.Uint64(b[off+8:])
		if tag == 0 {
			terminated = true
			break
		}
		switch tag {
		case 1: // DT_NEEDED
			if len(needed) >= maxNeeded {
				return bad("DT_NEEDED count exceeds limit")
			}
			needed = append(needed, val)
		case 5: // DT_STRTAB
			if haveAddr {
				return bad("duplicate DT_STRTAB")
			}
			strAddr, haveAddr = val, true
		case 10: // DT_STRSZ
			if haveSize {
				return bad("duplicate DT_STRSZ")
			}
			strSize, haveSize = val, true
		case 14: // DT_SONAME
			if soname != nil {
				return bad("duplicate DT_SONAME")
			}
			v := val
			soname = &v
		case 15: // DT_RPATH
			if rpath != nil {
				return bad("duplicate DT_RPATH")
			}
			v := val
			rpath = &v
		case 29: // DT_RUNPATH
			if runpath != nil {
				return bad("duplicate DT_RUNPATH")
			}
			v := val
			runpath = &v
		case 0x6ffffffe, 0x6fffffff, 0x6ffffffc, 0x6ffffffd:
			if versions.seen[tag] {
				return bad("duplicate ELF version table tag")
			}
			versions.seen[tag] = true
			switch tag {
			case 0x6ffffffe:
				versions.need = val
			case 0x6fffffff:
				versions.needNum = val
			case 0x6ffffffc:
				versions.def = val
			case 0x6ffffffd:
				versions.defNum = val
			}
		case 0x6ffffffb: // DT_FLAGS_1
			if val&0x800 != 0 { // DF_1_NODEFLIB
				return bad("DF_1_NODEFLIB is outside supported dependency search")
			}
		case 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff: // audit/depaudit/auxiliary/filter
			return bad("ELF audit or filter dependencies are outside supported scope")
		}
	}
	if !terminated {
		return bad("PT_DYNAMIC has no DT_NULL terminator")
	}
	if len(needed) == 0 && runpath == nil && rpath == nil && soname == nil && len(versions.seen) == 0 {
		return d
	}
	if !haveAddr || !haveSize || strSize == 0 {
		return bad("missing dynamic string table")
	}
	var table []byte
	for i := uint64(0); i < num; i++ {
		p := b[phoff+i*ents : phoff+(i+1)*ents]
		if bo.Uint32(p) != 1 {
			continue
		}
		start, addr, filesz := bo.Uint64(p[8:16]), bo.Uint64(p[16:24]), bo.Uint64(p[32:40])
		if strAddr < addr || strAddr-addr > filesz || strSize > filesz-(strAddr-addr) {
			continue
		}
		off := start + (strAddr - addr) // bounds established by elfObjectHeader
		if off > uint64(len(b)) || strSize > uint64(len(b))-off {
			return bad("dynamic string table exceeds bounded ELF prefix")
		}
		if table != nil {
			return bad("ambiguous dynamic string table mapping")
		}
		table = b[off : off+strSize]
	}
	if table == nil {
		return bad("dynamic string table is not file-backed")
	}
	total := 0
	get := func(off uint64) (string, error) {
		if off >= uint64(len(table)) {
			return "", fmt.Errorf("dynamic string offset out of range")
		}
		end := min(uint64(len(table)), off+4097)
		i := bytes.IndexByte(table[off:end], 0)
		if i < 0 {
			return "", fmt.Errorf("unterminated or oversized dynamic string")
		}
		total += i
		if total > maxDynamicText {
			return "", fmt.Errorf("dynamic string budget exceeded")
		}
		return string(table[off : off+uint64(i)]), nil
	}
	for _, off := range needed {
		name, err := get(off)
		if err != nil || name == "" || strings.ContainsAny(name, "\r\n") {
			return bad("invalid DT_NEEDED string")
		}
		d.needed = append(d.needed, name)
	}
	for _, tag := range []struct {
		off *uint64
		dst *string
	}{{runpath, &d.runpath}, {rpath, &d.rpath}, {soname, &d.soname}} {
		if tag.off != nil {
			value, err := get(*tag.off)
			if err != nil {
				return bad(err.Error())
			}
			*tag.dst = value
		}
	}
	if err := readVersions(b, versions, get, &d); err != nil {
		return bad(err.Error())
	}
	d.hasRunpath, d.hasRpath = runpath != nil, rpath != nil
	d.defaultDirs = glibcDefaultDirs(b, d.object.arch, d.soname)
	return d
}
