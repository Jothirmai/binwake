package binwake

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

const (
	cacheMagic            = "glibc-ld.so.cache1.1"
	oldCacheMagic         = "ld.so-1.7.0"
	maxCacheSize    int64 = 8 << 20
	maxCacheEntries       = 65536
)

type cacheEntry struct {
	name, file string
	flags      uint32
	hwcap      uint64
	osversion  uint32
}

type loaderCache struct {
	entries   map[string][]cacheEntry
	problem   string
	cost      int64
	bigEndian bool
	hwcaps    []string
}

func cacheCandidate(b []byte) bool {
	return bytes.HasPrefix(b, []byte(cacheMagic)) || bytes.HasPrefix(b, []byte(oldCacheMagic))
}

// Decode the native-endian glibc 1.1 format and its old-format compatibility
// envelope. Offsets in the new table are relative to its own header. Reject
// malformed or non-native tables rather than guessing at loader behavior.
// Layout reference: glibc sysdeps/generic/dl-cache.h and elf/dl-cache.c.
func inspectCache(b []byte, size int64) loaderCache {
	failure := func(s string) loaderCache { return loaderCache{problem: s, cost: 128 + int64(len(s))} }
	if size > maxCacheSize || size != int64(len(b)) {
		return failure("loader cache exceeds inspection limit")
	}
	var bo binary.ByteOrder = binary.LittleEndian
	full := b
	if bytes.HasPrefix(b, []byte(oldCacheMagic)) {
		if len(b) < 16 {
			return failure("truncated compatibility cache")
		}
		found := -1
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			count := uint64(order.Uint32(b[12:16]))
			off := (16 + 12*count + 7) &^ uint64(7)
			if count <= maxCacheEntries && off+48 <= uint64(len(b)) && bytes.HasPrefix(b[off:], []byte(cacheMagic)) {
				if found != -1 && found != int(off) {
					return failure("ambiguous compatibility cache byte order")
				}
				found = int(off)
			}
		}
		if found < 0 {
			return failure("invalid compatibility cache table")
		}
		b = b[found:]
	}
	if len(b) < 48 || !bytes.HasPrefix(b, []byte(cacheMagic)) {
		return failure("unsupported glibc cache format")
	}
	switch b[28] & 3 {
	case 0, 2:
	case 3:
		bo = binary.BigEndian
	default:
		return failure("unsupported glibc cache byte order")
	}
	count := uint64(bo.Uint32(b[20:24]))
	strSize := uint64(bo.Uint32(b[24:28]))
	strStart := 48 + count*24
	if count > maxCacheEntries || strStart > uint64(len(b)) || strSize > uint64(len(b))-strStart {
		return failure("invalid glibc cache table size")
	}
	strEnd := strStart + strSize
	get := func(off uint32) (string, error) {
		i := uint64(off)
		if i < strStart || i >= strEnd {
			return "", fmt.Errorf("cache string offset out of bounds")
		}
		end := bytes.IndexByte(b[i:min(i+4097, strEnd)], 0)
		if end <= 0 {
			return "", fmt.Errorf("empty, unterminated or oversized cache string")
		}
		return string(b[i : i+uint64(end)]), nil
	}
	out := loaderCache{entries: map[string][]cacheEntry{}, cost: 128, bigEndian: bo == binary.BigEndian}
	// Modern glibc extension offsets are file-relative, with names in
	// the cache string table. Unknown/invalid extensions fail closed.
	ext := uint64(bo.Uint32(b[32:36]))
	if ext != 0 {
		if ext%4 != 0 || ext+8 > uint64(len(full)) || bo.Uint32(full[ext:]) != uint32(3936625012) {
			return failure("invalid cache extension directory")
		}
		n := uint64(bo.Uint32(full[ext+4:]))
		if n > 32 || ext+8+n*16 > uint64(len(full)) {
			return failure("invalid cache extension count")
		}
		for i := uint64(0); i < n; i++ {
			desc := full[ext+8+i*16:]
			tag, flags := bo.Uint32(desc), bo.Uint32(desc[4:])
			off, size := uint64(bo.Uint32(desc[8:])), uint64(bo.Uint32(desc[12:]))
			if off > uint64(len(full)) || size > uint64(len(full))-off || flags != 0 {
				return failure("invalid cache extension section")
			}
			if tag != 1 {
				continue
			}
			if len(out.hwcaps) != 0 || off%4 != 0 || size == 0 || size%4 != 0 || size/4 > 64 {
				return failure("invalid glibc hwcaps extension")
			}
			for j := uint64(0); j < size; j += 4 {
				name, e := get(bo.Uint32(full[off+j:]))
				if e != nil {
					return failure("invalid hwcaps name offset")
				}
				out.hwcaps = append(out.hwcaps, name)
			}
		}
	}
	var last string
	for i := uint64(0); i < count; i++ {
		p := b[48+i*24 : 48+(i+1)*24]
		name, err := get(bo.Uint32(p[4:8]))
		if err != nil || strings.ContainsAny(name, "/\r\n") {
			return failure("invalid glibc cache library name")
		}
		file, err := get(bo.Uint32(p[8:12]))
		if err != nil || !strings.HasPrefix(file, "/") || strings.ContainsAny(file, "\r\n") {
			return failure("invalid glibc cache library path")
		}
		if i > 0 {
			cmp, ok := cacheCompare(last, name)
			if !ok || cmp < 0 || cmp == 0 && last != name {
				return failure("invalid or ambiguous glibc cache ordering")
			}
		}
		last = name
		out.entries[name] = append(out.entries[name], cacheEntry{name, file, bo.Uint32(p[:4]), bo.Uint64(p[16:24]), bo.Uint32(p[12:16])})
		out.cost += int64(128 + len(name) + len(file))
		if out.cost > 16<<20 {
			return failure("decoded cache metadata exceeds budget")
		}
	}
	return out
}

// glibc compares digit runs numerically and sorts in descending order. Bound
// numeric runs to avoid relying on overflowing native C integer arithmetic.
func cacheCompare(a, b string) (int, bool) {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for len(a) > 0 && len(b) > 0 {
		x, y := a[0], b[0]
		if digit(x) && digit(y) {
			read := func(s string) (int, string, bool) {
				n, i := 0, 0
				for i < len(s) && digit(s[i]) {
					if i >= 9 {
						return 0, "", false
					}
					n = n*10 + int(s[i]-'0')
					i++
				}
				return n, s[i:], true
			}
			av, ar, ok := read(a)
			if !ok {
				return 0, false
			}
			bv, br, ok := read(b)
			if !ok {
				return 0, false
			}
			if av != bv {
				return av - bv, true
			}
			a, b = ar, br
			continue
		}
		if digit(x) {
			return 1, true
		}
		if digit(y) {
			return -1, true
		}
		if x != y {
			return int(x) - int(y), true
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b), true
}

func parseKernel(s string) uint32 {
	xs := strings.Split(s, ".")
	if len(xs) != 3 {
		return 0
	}
	var n uint32
	for i, x := range xs {
		v, e := strconv.ParseUint(x, 10, 8)
		if e != nil || i == 0 && v == 0 {
			return 0
		}
		n = n<<8 | uint32(v)
	}
	return n
}
func (c *loaderCache) lookup(arch, name string) (string, string) {
	return c.lookupTarget(arch, name, Options{}, 0, false)
}
func (c *loaderCache) lookupTarget(arch, name string, o Options, abiFlags uint32, modern bool) (string, string) {
	return c.lookupTargetProfile(arch, name, o, abiFlags, modern, false)
}
func (c *loaderCache) lookupTargetProfile(arch, name string, o Options, abiFlags uint32, modern, ignoresOSVersion bool) (string, string) {
	if c == nil {
		return "", "loader cache metadata unavailable"
	}
	if c.problem != "" {
		return "", c.problem
	}
	if c.bigEndian != (arch == "s390x") {
		return "", "cache byte order differs from image"
	}
	want := map[string]uint32{"amd64": 0x303, "arm64": 0xa03, "ppc64le": 0x503, "s390x": 0x403, "riscv64": 0x1003}[arch]
	if arch == "riscv64" && abiFlags&6 == 0 {
		want = 0xf03
	}
	if want == 0 {
		return "", "unsupported cache ABI"
	}
	selected := ""
	rank := 0
	for _, e := range c.entries[name] {
		// Generic/legacy flags can change selection across loader versions.
		if e.flags == 1 || e.flags == 3 {
			return "", "generic cache flags are ambiguous"
		}
		if e.flags != want {
			continue
		}
		if !ignoresOSVersion && e.osversion != 0 && (parseKernel(o.TargetKernel) == 0 || parseKernel(o.TargetKernel) < e.osversion) {
			return "", fmt.Sprintf("cache entry for %s requires target kernel >= %d.%d.%d; declare the deployment kernel with --target-kernel (not the CI runner kernel)", name, e.osversion>>16, e.osversion>>8&255, e.osversion&255)
		}
		level := 1
		if e.hwcap != 0 {
			if arch != "amd64" || o.AMD64Level == 0 || !modern || e.hwcap>>32 != 1<<30 {
				return "", "cache entry has unmodeled CPU/ISA capability"
			}
			index := uint32(e.hwcap)
			if uint64(index) >= uint64(len(c.hwcaps)) {
				return "", "cache hwcap extension index unavailable"
			}
			name := c.hwcaps[index]
			switch name {
			case "x86-64-v2":
				level = 2
			case "x86-64-v3":
				level = 3
			case "x86-64-v4":
				level = 4
			default:
				return "", "unmodeled cache hwcap name"
			}
			if !strings.Contains(e.file, "/glibc-hwcaps/"+name+"/") {
				return "", "cache hwcap path does not match extension"
			}
			if level > o.AMD64Level {
				continue
			}
		}
		if selected == "" || level > rank {
			selected = e.file
			rank = level
		}
		if level == rank && selected != e.file && level > 1 {
			return "", "ambiguous cache hwcap candidates"
		}
	}
	return selected, ""
}
