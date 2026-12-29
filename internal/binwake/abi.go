package binwake

import (
	"bytes"
	"fmt"
	"strings"
)

const maxABISymbols = 32768
const maxABIRelocations = 262144 // relocation count is independent of symbol count

type abiSymbol struct {
	name, version string
	hidden        bool
	typ           byte
	size          uint64
	copy          bool
	zeroVersion   bool // strong external reference with ELF version index zero
}
type abiInfo struct {
	exports, imports []abiSymbol
	problem          string
	cpuLevel         int
	armLevel         string
}

func (a abiInfo) cost() int64 {
	n := int64(128 + len(a.problem))
	for _, list := range [][]abiSymbol{a.exports, a.imports} {
		for _, s := range list {
			n += int64(64 + len(s.name) + len(s.version))
		}
	}
	return n
}

// Inspect file-backed program-header metadata, including stripped binaries.
// This is an availability check, not a simulation of relocation execution.
func inspectABI(b []byte, size int64, d dynamicInfo) (a abiInfo) {
	bad := func(msg string) abiInfo { return abiInfo{problem: msg} }
	if d.problem != "" {
		return bad(d.problem)
	}
	if !supportedELFABI(d.object.arch) {
		return bad("unsupported ELF ABI")
	}
	if d.object.arch == "amd64" || d.object.arch == "arm64" {
		lev, arm, err := goISA(b, d.object.arch)
		if err != nil {
			return bad(err.Error())
		}
		a.cpuLevel = lev
		a.armLevel = arm
	}
	bo := elfOrder(b)
	phoff := bo.Uint64(b[32:40])
	ents, num := uint64(bo.Uint16(b[54:56])), uint64(bo.Uint16(b[56:58]))
	tags := map[uint64]uint64{}
	for i := uint64(0); i < num; i++ {
		p := b[phoff+i*ents : phoff+(i+1)*ents]
		typ := bo.Uint32(p)
		off, sz := bo.Uint64(p[8:16]), bo.Uint64(p[32:40])
		if typ != 2 && typ != 0x6474e553 && typ != 4 {
			continue
		}
		if off > uint64(len(b)) || sz > uint64(len(b))-off {
			return bad("ABI metadata outside inspection prefix")
		}
		data := b[off : off+sz]
		if typ == 0x6474e553 || typ == 4 {
			if d.object.arch != "amd64" {
				continue
			}
			// GNU property notes: recognize the declared x86 ISA_1_NEEDED mask.
			for len(data) > 0 {
				if len(data) < 12 {
					return bad("truncated GNU property note")
				}
				ns, ds, nt := uint64(bo.Uint32(data)), uint64(bo.Uint32(data[4:])), bo.Uint32(data[8:])
				start := 12 + ((ns + 3) &^ 3)
				end := start + ((ds + 3) &^ 3)
				if end > uint64(len(data)) {
					return bad("truncated ELF note")
				}
				if ns != 4 || nt != 5 || !bytes.Equal(data[12:16], []byte("GNU\x00")) {
					if typ == 0x6474e553 {
						return bad("unsupported GNU property note")
					}
					data = data[end:]
					continue
				}
				desc := data[start : start+ds]
				for len(desc) > 0 {
					if len(desc) < 8 {
						return bad("truncated GNU property")
					}
					kind, n := bo.Uint32(desc), uint64(bo.Uint32(desc[4:]))
					next := 8 + ((n + 7) &^ 7)
					if next > uint64(len(desc)) {
						return bad("truncated GNU property data")
					}
					if kind == 0xc0008002 {
						if n != 4 {
							return bad("invalid x86 ISA property")
						}
						mask := bo.Uint32(desc[8:])
						if mask&^15 != 0 {
							return bad("unrecognized x86 ISA level")
						}
						for level := 1; level <= 4; level++ {
							if mask&(1<<uint(level-1)) != 0 {
								a.cpuLevel = max(a.cpuLevel, level)
							}
						}
					}
					desc = desc[next:]
				}
				data = data[end:]
			}
			continue
		}
		if sz%16 != 0 || sz/16 > maxDynamicEntries {
			return bad("invalid dynamic table")
		}
		for i := 0; i < len(data); i += 16 {
			tag, val := bo.Uint64(data[i:]), bo.Uint64(data[i+8:])
			if tag == 0 {
				break
			}
			switch tag {
			case 4, 5, 6, 7, 8, 9, 10, 11, 17, 18, 19, 20, 23, 2, 0x6ffffef5, 0x6ffffff0:
				if _, ok := tags[tag]; ok {
					return bad("duplicate symbol or relocation tag")
				}
				tags[tag] = val
			}
		}
	}
	if !d.object.dynamic {
		return a
	}
	symAddr, ok := tags[6]
	if !ok {
		return bad("dynamic symbol table unavailable")
	}
	if _, ok := tags[5]; !ok {
		return bad("missing dynamic symbol string table")
	}
	if tags[11] != 24 {
		return bad("unsupported dynamic symbol entry size")
	}
	sym, err := versionBytes(b, symAddr)
	if err != nil {
		return bad(err.Error())
	}
	str, err := versionBytes(b, tags[5])
	if err != nil || tags[10] == 0 || tags[10] > uint64(len(str)) {
		return bad("invalid symbol string table")
	}
	str = str[:tags[10]]
	var count uint64
	var gnuEmpty bool
	var gnuFirst uint64
	if addr, ok := tags[4]; ok {
		h, e := versionBytes(b, addr)
		if e != nil || len(h) < 8 {
			return bad("invalid SysV symbol hash")
		}
		buckets, n := uint64(bo.Uint32(h)), uint64(bo.Uint32(h[4:]))
		if buckets > maxABISymbols || n > maxABISymbols || 8+4*(buckets+n) > uint64(len(h)) {
			return bad("SysV symbol hash exceeds budget")
		}
		count = n
	} else if addr, ok := tags[0x6ffffef5]; ok {
		h, e := versionBytes(b, addr)
		if e != nil || len(h) < 16 {
			return bad("invalid GNU symbol hash")
		}
		nb, first, bloom := uint64(bo.Uint32(h)), uint64(bo.Uint32(h[4:])), uint64(bo.Uint32(h[8:]))
		start := 16 + 8*bloom
		chains := start + 4*nb
		if nb == 0 || bloom == 0 || nb > maxABISymbols || first > maxABISymbols || bloom > maxABISymbols || chains > uint64(len(h)) {
			return bad("GNU symbol hash exceeds budget")
		}
		count = first
		gnuFirst = first
		// The largest bucket index leads to the final contiguous chain.
		var hi uint64
		for i := uint64(0); i < nb; i++ {
			v := uint64(bo.Uint32(h[start+i*4:]))
			if v != 0 && (v < first || v >= maxABISymbols) {
				return bad("invalid GNU hash bucket")
			}
			hi = max(hi, v)
		}
		if hi == 0 {
			gnuEmpty = true
		}
		if hi != 0 {
			for i := hi; i < maxABISymbols; i++ {
				off := chains + 4*(i-first)
				if off+4 > uint64(len(h)) {
					return bad("truncated GNU hash chain")
				}
				if bo.Uint32(h[off:])&1 != 0 {
					count = i + 1
					break
				}
			}
			if count <= hi {
				return bad("GNU hash chain exceeds budget")
			}
		}
	} else {
		return bad("no supported dynamic symbol hash")
	}
	if count == 0 || count > maxABISymbols || count*24 > uint64(len(sym)) {
		return bad("invalid dynamic symbol count")
	}
	var vers []byte
	if addr, ok := tags[0x6ffffff0]; ok {
		vers, err = versionBytes(b, addr)
		if err != nil || count*2 > uint64(len(vers)) {
			return bad("truncated symbol versions")
		}
	}
	// Only strong undefined symbols referenced by a file-backed dynamic
	// relocation are required. Lazy PLT references are a contract requirement.
	used := map[uint64]bool{}
	var relocations uint64
	copies := map[uint64]bool{}
	reloc := func(addr, n, entry uint64) bool {
		if n == 0 {
			return true
		}
		if entry == 0 || n%entry != 0 || n/entry > maxABIRelocations-relocations {
			return false
		}
		relocations += n / entry
		data, e := versionBytes(b, addr)
		if e != nil || n > uint64(len(data)) {
			return false
		}
		for i := uint64(0); i < n; i += entry {
			info := bo.Uint64(data[i+8:])
			idx := info >> 32
			if idx >= count {
				// A GNU hash with all-zero buckets has no exported hash chain.
				// Undefined relocation indices can still identify symbols beyond
				// symoffset (GNU ld emits this for import-only executables).
				if !gnuEmpty || idx >= maxABISymbols || tags[5] <= symAddr || (idx+1)*24 > tags[5]-symAddr || (idx+1)*24 > uint64(len(sym)) {
					return false
				}
				count = idx + 1
			}
			if idx != 0 && uint32(info) != 0 {
				used[idx] = true
				// A COPY relocation defines storage in the executable, but
				// its value and version must be supplied by another object.
				if copyRelocation(d.object.arch, uint32(info)) {
					copies[idx] = true
				}
			}
		}
		return true
	}
	has := func(tag uint64) bool { _, ok := tags[tag]; return ok }
	if tags[8] != 0 && (!has(7) || tags[9] != 24 || !reloc(tags[7], tags[8], 24)) || tags[18] != 0 && (!has(17) || tags[19] != 16 || !reloc(tags[17], tags[18], 16)) {
		return bad("unsupported dynamic relocation table")
	}
	if tags[2] != 0 {
		var entry uint64
		if tags[20] == 7 {
			entry = 24
		} else if tags[20] == 17 {
			entry = 16
		}
		if !has(23) || !reloc(tags[23], tags[2], entry) {
			return bad("unsupported PLT relocation table")
		}
	}
	if vers != nil && count*2 > uint64(len(vers)) {
		return bad("truncated symbol versions")
	}
	// Linkers can emit aliases of COPY storage, e.g. weak environ
	// sharing __environ. Such an alias has a VERNEED index even though
	// its section index is defined. Only the actual copy needs a supplier.
	type copySlot struct {
		section     uint16
		value, size uint64
	}
	slot := func(p []byte) copySlot { return copySlot{bo.Uint16(p[6:]), bo.Uint64(p[8:]), bo.Uint64(p[16:])} }
	copySlots := map[copySlot]bool{}
	for idx := range copies {
		p := sym[idx*24:]
		if p[4]&15 == 1 && bo.Uint16(p[6:]) != 0 {
			copySlots[slot(p)] = true
		}
	}
	total := 0
	for i := uint64(1); i < count; i++ {
		p := sym[i*24:]
		bind, typ, vis := p[4]>>4, p[4]&15, p[5]&3
		sh := bo.Uint16(p[6:])
		imported := sh == 0 || copies[i]
		if copies[i] && (sh == 0 || typ != 1) {
			return bad("unsupported COPY relocation symbol")
		}
		if imported && (!used[i] || bind == 2) {
			continue
		}
		if !imported && (gnuEmpty || gnuFirst != 0 && i < gnuFirst) {
			continue
		}
		if !imported && (bind != 1 && bind != 2 && bind != 10 || vis == 1 || vis == 2) {
			continue
		}
		if imported && bind != 1 {
			return bad("unmodeled relocation symbol binding")
		}
		if typ == 3 || typ == 4 {
			if imported {
				return bad("unsupported relocation symbol type")
			}
			continue
		}
		off := uint64(bo.Uint32(p))
		if off >= uint64(len(str)) {
			return bad("invalid symbol name offset")
		}
		end := bytes.IndexByte(str[off:min(uint64(len(str)), off+4097)], 0)
		if end <= 0 {
			return bad("invalid or oversized symbol name")
		}
		name := string(str[off : off+uint64(end)])
		total += len(name)
		if total > 1<<20 || strings.ContainsAny(name, "\r\n") {
			return bad("symbol text budget exceeded")
		}
		s := abiSymbol{name: name, typ: typ, size: bo.Uint64(p[16:]), copy: copies[i]}
		if vers != nil {
			v := bo.Uint16(vers[i*2:])
			idx := v & 0x7fff
			s.hidden = v&0x8000 != 0
			if idx > 1 {
				if imported {
					s.version = d.requirementIndices[idx]
				} else {
					s.version = d.versionIndices[idx]
					if s.version == "" && typ == 1 && copySlots[slot(p)] {
						s.version = d.requirementIndices[idx]
					}
				}
				if s.version == "" {
					return bad("unresolved symbol version index")
				}
			}
			if idx == 0 {
				if !imported {
					continue // a local-version definition must never satisfy another object
				}
				// glibc treats a version table entry with no hash as an
				// unversioned lookup. Keep strong undefined or COPY references
				// with default visibility in the inventory; a COPY cannot
				// satisfy itself. Never assume this behavior for another loader.
				if (sh != 0 && !copies[i]) || vis != 0 || s.hidden {
					return bad(fmt.Sprintf("unsupported local-version relocation symbol %s (visibility %d, COPY %t)", name, vis, copies[i]))
				}
				s.zeroVersion = true
			}
		}
		if imported {
			a.imports = append(a.imports, s)
		} else {
			a.exports = append(a.exports, s)
		}
	}
	return a
}

func checkCPU(a *abiInfo, o Options, p string) *failure {
	if a == nil || a.problem != "" {
		msg := "ABI metadata unavailable"
		if a != nil {
			msg = a.problem
		}
		return issue(Unknown, "ABI_METADATA_INCOMPLETE", msg, p)
	}
	level := o.AMD64Level
	if f := checkARM(a, o.ARM64Target, p); f != nil {
		return f
	}
	if a.cpuLevel > 1 && level == 0 {
		return issue(Unknown, "CPU_TARGET_UNSPECIFIED", "ELF declares an elevated x86 ISA requirement; specify --amd64-level", p)
	}
	if level != 0 && a.cpuLevel > level {
		return issue(Fail, "CPU_ISA_MISMATCH", fmt.Sprintf("ELF declares x86-64-v%d but target is v%d", a.cpuLevel, level), p)
	}
	return nil
}

func (d *dependencyResolver) checkABI(order []string) *failure {
	exports := map[string]map[string][]abiSymbol{}
	for _, p := range order {
		a := d.objects[p].n.abi
		if f := checkCPU(a, d.fs.options, p); f != nil {
			return f
		}
		for _, s := range a.exports {
			if d.fs.spend(1) != nil {
				return issue(Unknown, "ABI_BUDGET", "Symbol graph budget exceeded", p)
			}
			if exports[s.name] == nil {
				exports[s.name] = map[string][]abiSymbol{}
			}
			exports[s.name][s.version] = append(exports[s.name][s.version], s)
			if !s.hidden {
				if s.version != "" {
					exports[s.name][""] = append(exports[s.name][""], s)
				}
			}
		}
	}
	for _, p := range order {
		for _, s := range d.objects[p].n.abi.imports {
			if d.fs.spend(1) != nil {
				return issue(Unknown, "ABI_BUDGET", "Symbol graph budget exceeded", p)
			}
			// Versioned lookup semantics differ under musl. Refuse to assert compatibility.
			if d.loader == "musl" && s.version != "" {
				// musl resolves default-version symbols by name. Accept only
				// when every visible default candidate has exactly the required
				// version, avoiding false success on ambiguous/default mismatches.
				candidates := exports[s.name][""]
				if len(candidates) == 0 && len(exports[s.name]) != 0 {
					return issue(Unknown, "ABI_SYMBOL_VERSION_UNVERIFIED", "No default-version musl symbol: "+s.name, p)
				}
				for _, c := range candidates {
					if c.version != s.version {
						return issue(Unknown, "ABI_SYMBOL_VERSION_UNVERIFIED", "Musl default symbol does not uniquely match requested version: "+s.name, p)
					}
				}
				if len(candidates) > 0 {
					s.version = ""
				}
			} else if s.zeroVersion && d.loader != "glibc" {
				return issue(Unknown, "ABI_VERSION_UNSUPPORTED", "Zero-version non-glibc lookup not modeled", p)
			}
			if len(exports[s.name][s.version]) == 0 {
				if len(exports[s.name]) > 0 {
					return issue(Unknown, "ABI_SYMBOL_VERSION_UNVERIFIED", "Symbol name exists but exact version/default binding is not established: "+s.name, p)
				}
				f := issue(Fail, "ABI_SYMBOL_MISSING", "Required relocation symbol is absent from the inspected process export inventory: "+s.name, p)
				f.finding.Expected = s.name
				if s.version != "" {
					f.finding.Expected += "@" + s.version
				}
				return f
			}
			if d.fs.options.StrictBinding {
				providers := exports[s.name][s.version]
				matching := 0
				for _, provider := range providers {
					if d.fs.spend(1) != nil {
						return issue(Unknown, "ABI_BUDGET", "Symbol provider budget exceeded", p)
					}
					if s.typ == 0 || provider.typ == 0 || s.typ == provider.typ || s.typ == 2 && provider.typ == 10 {
						if !s.copy || s.size == provider.size {
							matching++
						}
					}
				}
				if matching == 0 {
					return issue(Unknown, "ABI_BINDING_UNVERIFIED", "Symbol type or COPY storage size differs from available providers: "+s.name, p)
				}
				if matching != len(providers) {
					return issue(Unknown, "ABI_BINDING_AMBIGUOUS", "Symbol providers disagree on type or COPY storage size: "+s.name, p)
				}
			}
		}
	}
	return nil
}
