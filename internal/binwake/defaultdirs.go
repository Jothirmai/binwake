package binwake

import (
	"bytes"
	"strings"
)

// glibc builds a NUL-delimited system_dirs constant from its configured
// trusted directories (elf/dl-load.c, elf/gen-trusted-dirs.awk). Recognize
// only common complete layouts in read-only, file-backed load segments of a
// loader with the expected SONAME. Unknown/custom layouts remain unresolved.
// This is a known-loader profile, not a general ELF decompiler.
func glibcDefaultDirs(b []byte, arch, soname string) []string {
	var triplet string
	switch arch {
	case "amd64":
		if soname != "ld-linux-x86-64.so.2" {
			return nil
		}
		triplet = "x86_64-linux-gnu"
	case "arm64":
		if soname != "ld-linux-aarch64.so.1" {
			return nil
		}
		triplet = "aarch64-linux-gnu"
	case "riscv64":
		if soname != "ld-linux-riscv64-lp64d.so.1" && soname != "ld-linux-riscv64-lp64.so.1" {
			return nil
		}
		triplet = "riscv64-linux-gnu"
	case "ppc64le":
		if soname != "ld64.so.2" {
			return nil
		}
		triplet = "powerpc64le-linux-gnu"
	case "s390x":
		if soname != "ld64.so.1" {
			return nil
		}
		triplet = "s390x-linux-gnu"
	default:
		return nil
	}
	profiles := [][]string{
		{"/lib/" + triplet, "/usr/lib/" + triplet, "/lib", "/usr/lib"},
		{"/lib64", "/usr/lib64"},
		{"/lib", "/usr/lib"},
	}
	bo := elfOrder(b)
	phoff := bo.Uint64(b[32:40])
	ents, num := uint64(bo.Uint16(b[54:56])), uint64(bo.Uint16(b[56:58]))
	var chosen []string
	var chosenPattern string
	for _, dirs := range profiles {
		pattern := strings.Join(dirs, "/\x00") + "/\x00"
		found := false
		for i := uint64(0); i < num; i++ {
			p := b[phoff+i*ents : phoff+(i+1)*ents]
			if bo.Uint32(p) != 1 || bo.Uint32(p[4:8])&2 != 0 {
				continue
			}
			off, sz := bo.Uint64(p[8:16]), bo.Uint64(p[32:40])
			if off > uint64(len(b)) || sz > uint64(len(b))-off {
				continue
			}
			if bytes.Contains(b[off:off+sz], []byte(pattern)) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		if chosen != nil {
			if strings.Contains(chosenPattern, pattern) {
				continue
			}
			return nil
		}
		chosen, chosenPattern = dirs, pattern
	}
	return chosen
}
