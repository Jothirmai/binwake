package binwake

import (
	"bytes"
	"encoding/binary"
	"fmt"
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
	entries map[string][]cacheEntry
	problem string
	cost    int64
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
	bo := binary.LittleEndian
	if bytes.HasPrefix(b, []byte(oldCacheMagic)) {
		if len(b) < 16 {
			return failure("truncated compatibility cache")
		}
		oldCount := uint64(bo.Uint32(b[12:16]))
		off := (16 + 12*oldCount + 7) &^ uint64(7)
		if oldCount > maxCacheEntries || off > uint64(len(b)) {
			return failure("invalid compatibility cache table")
		}
		b = b[off:]
	}
	if len(b) < 48 || !bytes.HasPrefix(b, []byte(cacheMagic)) {
		return failure("unsupported glibc cache format")
	}
	if b[28]&3 != 0 && b[28]&3 != 2 {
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
	out := loaderCache{entries: map[string][]cacheEntry{}, cost: 128}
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

func (c *loaderCache) lookup(arch, name string) (string, string) {
	if c == nil {
		return "", "loader cache metadata unavailable"
	}
	if c.problem != "" {
		return "", c.problem
	}
	want := uint32(0x303)
	if arch == "arm64" {
		want = 0xa03
	}
	selected := ""
	for _, e := range c.entries[name] {
		// Generic/legacy flags can change selection across loader versions.
		if e.flags == 1 || e.flags == 3 {
			return "", "generic cache flags are ambiguous"
		}
		if e.flags != want {
			continue
		}
		if e.hwcap != 0 || e.osversion != 0 {
			return "", "cache entry depends on CPU capability or kernel version"
		}
		if selected == "" {
			selected = e.file
		}
	}
	return selected, ""
}
