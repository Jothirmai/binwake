package binwake

import (
	"encoding/binary"
	"fmt"
)

const maxVersionRecords = 2048

type versionRequirement struct {
	provider, name string
	weak           bool
}

type versionTags struct {
	need, needNum, def, defNum uint64
	seen                       map[uint64]bool
}

func elfHash(s string) uint32 {
	var h uint32
	for i := 0; i < len(s); i++ {
		h = (h << 4) + uint32(s[i])
		g := h & 0xf0000000
		if g != 0 {
			h ^= g >> 24
		}
		h &^= g
	}
	return h
}

// GNU symbol-version records are linked structures addressed through
// PT_LOAD segments. Read only file-backed bytes within the retained prefix.
func versionBytes(b []byte, addr uint64) ([]byte, error) {
	bo := binary.LittleEndian
	phoff := bo.Uint64(b[32:40])
	ents, num := uint64(bo.Uint16(b[54:56])), uint64(bo.Uint16(b[56:58]))
	var out []byte
	for i := uint64(0); i < num; i++ {
		p := b[phoff+i*ents : phoff+(i+1)*ents]
		if bo.Uint32(p) != 1 {
			continue
		}
		start, va, sz := bo.Uint64(p[8:16]), bo.Uint64(p[16:24]), bo.Uint64(p[32:40])
		if addr < va || addr-va >= sz {
			continue
		}
		off := start + addr - va
		if off >= uint64(len(b)) {
			return nil, fmt.Errorf("version table outside retained ELF prefix")
		}
		if out != nil {
			return nil, fmt.Errorf("ambiguous file-backed version table")
		}
		out = b[off:min(uint64(len(b)), start+sz)]
	}
	if out == nil {
		return nil, fmt.Errorf("version table is not file-backed")
	}
	return out, nil
}

func readVersions(b []byte, t versionTags, get func(uint64) (string, error), d *dynamicInfo) error {
	if t.needNum > maxVersionRecords || t.defNum > maxVersionRecords {
		return fmt.Errorf("version record count exceeds limit")
	}
	if t.seen[0x6ffffffe] != t.seen[0x6fffffff] || t.seen[0x6ffffffc] != t.seen[0x6ffffffd] {
		return fmt.Errorf("incomplete version table tags")
	}
	bo := binary.LittleEndian
	record := func(table []byte, off uint64, n uint64) ([]byte, error) {
		if off > uint64(len(table)) || n > uint64(len(table))-off {
			return nil, fmt.Errorf("truncated version table")
		}
		return table[off : off+n], nil
	}
	total := 0
	if t.needNum != 0 {
		table, err := versionBytes(b, t.need)
		if err != nil {
			return err
		}
		var off uint64
		for i := uint64(0); i < t.needNum; i++ {
			p, err := record(table, off, 16)
			if err != nil {
				return err
			}
			count := uint64(bo.Uint16(p[2:4]))
			if bo.Uint16(p[:2]) != 1 || count == 0 || count > maxVersionRecords {
				return fmt.Errorf("invalid VERNEED header")
			}
			provider, err := get(uint64(bo.Uint32(p[4:8])))
			if err != nil || provider == "" {
				return fmt.Errorf("invalid VERNEED provider")
			}
			aux, next := uint64(bo.Uint32(p[8:12])), uint64(bo.Uint32(p[12:16]))
			if aux < 16 {
				return fmt.Errorf("invalid VERNEED auxiliary offset")
			}
			apos := off + aux
			for j := uint64(0); j < count; j++ {
				total++
				if total > maxVersionRecords {
					return fmt.Errorf("version auxiliary record count exceeds limit")
				}
				a, err := record(table, apos, 16)
				if err != nil {
					return err
				}
				name, err := get(uint64(bo.Uint32(a[8:12])))
				if err != nil || name == "" || elfHash(name) != bo.Uint32(a[:4]) {
					return fmt.Errorf("invalid VERNEED version name or hash")
				}
				idx := bo.Uint16(a[6:8]) & 0x7fff
				if d.requirementIndices == nil {
					d.requirementIndices = map[uint16]string{}
				}
				if idx > 1 {
					if old, exists := d.requirementIndices[idx]; exists && old != name {
						return fmt.Errorf("conflicting version requirement index")
					}
					d.requirementIndices[idx] = name
				}
				d.requirements = append(d.requirements, versionRequirement{provider, name, bo.Uint16(a[4:6])&2 != 0})
				an := uint64(bo.Uint32(a[12:16]))
				if j+1 < count && an < 16 || j+1 == count && an != 0 {
					return fmt.Errorf("invalid VERNEED auxiliary chain")
				}
				apos += an
			}
			if i+1 < t.needNum && next < 16 || i+1 == t.needNum && next != 0 {
				return fmt.Errorf("invalid VERNEED chain")
			}
			off += next
		}
	}
	if t.defNum != 0 {
		table, err := versionBytes(b, t.def)
		if err != nil {
			return err
		}
		d.versions = map[string]bool{}
		var off uint64
		for i := uint64(0); i < t.defNum; i++ {
			p, err := record(table, off, 20)
			if err != nil {
				return err
			}
			count := uint64(bo.Uint16(p[6:8]))
			if bo.Uint16(p[:2]) != 1 || count == 0 || count > maxVersionRecords {
				return fmt.Errorf("invalid VERDEF header")
			}
			aux, next := uint64(bo.Uint32(p[12:16])), uint64(bo.Uint32(p[16:20]))
			if aux < 20 {
				return fmt.Errorf("invalid VERDEF auxiliary offset")
			}
			apos := off + aux
			for j := uint64(0); j < count; j++ {
				total++
				if total > maxVersionRecords {
					return fmt.Errorf("version auxiliary record count exceeds limit")
				}
				a, err := record(table, apos, 8)
				if err != nil {
					return err
				}
				name, err := get(uint64(bo.Uint32(a[:4])))
				if err != nil || name == "" {
					return fmt.Errorf("invalid VERDEF name")
				}
				if j == 0 {
					if elfHash(name) != bo.Uint32(p[8:12]) {
						return fmt.Errorf("invalid VERDEF name hash")
					}
					d.versions[name] = true
					if d.versionIndices == nil {
						d.versionIndices = map[uint16]string{}
					}
					idx := bo.Uint16(p[4:6]) & 0x7fff
					if old, exists := d.versionIndices[idx]; exists && old != name {
						return fmt.Errorf("conflicting version definition index")
					}
					d.versionIndices[idx] = name
				}
				an := uint64(bo.Uint32(a[4:8]))
				if j+1 < count && an < 8 || j+1 == count && an != 0 {
					return fmt.Errorf("invalid VERDEF auxiliary chain")
				}
				apos += an
			}
			if i+1 < t.defNum && next < 20 || i+1 == t.defNum && next != 0 {
				return fmt.Errorf("invalid VERDEF chain")
			}
			off += next
		}
	}
	return nil
}
