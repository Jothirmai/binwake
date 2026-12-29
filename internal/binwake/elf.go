package binwake

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Only bounded ELF headers are read. A header beyond that bound is inconclusive,
// not a static-binary pass.
const headerLimit = 64 << 10

type executable struct {
	format, arch, interpreter, argument, problem string
	uncertain                                    bool
	dynamic                                      bool
	objectType                                   uint16
	flags                                        uint32
}

func inspectHeader(b []byte, size int64) executable {
	if len(b) >= 4 && bytes.Equal(b[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return elfHeader(b, size)
	}
	if bytes.HasPrefix(b, []byte("#!")) {
		e := executable{format: "script"}
		end := bytes.IndexByte(b, '\n')
		if end < 0 {
			if size > int64(len(b)) || len(b) >= 256 {
				e.problem = "shebang exceeds inspection or kernel line limit"
				e.uncertain = true
				return e
			}
			end = len(b)
		}
		if end >= 256 {
			e.problem = "shebang exceeds 255 bytes"
			e.uncertain = true
			return e
		}
		line := strings.Trim(string(b[2:end]), " \t")
		if line == "" {
			e.problem = "empty shebang interpreter"
			return e
		}
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			e.interpreter = line
		} else {
			e.interpreter = line[:i]
			e.argument = strings.Trim(line[i:], " \t")
		}
		if strings.ContainsRune(e.interpreter, 0) {
			e.problem = "NUL in interpreter path"
			return e
		}
		if strings.HasSuffix(e.interpreter, "\r") {
			e.problem = "CRLF shebang produces an interpreter path ending in carriage return"
			return e
		}
		if strings.HasSuffix(e.argument, "\r") {
			e.problem = "CRLF in shebang argument"
			e.uncertain = true
		}
		return e
	}
	return executable{format: "unknown", problem: "not an ELF executable or a script with a shebang"}
}

func elfHeader(b []byte, size int64) executable {
	return elfObjectHeader(b, size, true)
}

// Shared objects need loadable segments, but need not have an executable entry.
func elfObjectHeader(b []byte, size int64, requireEntry bool) executable {
	e := executable{format: "ELF"}
	bad := func(s string) executable { e.problem = s; return e }
	uncertain := func(s string) executable { e.problem = s; e.uncertain = true; return e }
	if len(b) < 16 || b[6] != 1 {
		return bad("invalid ELF identification")
	}
	var order binary.ByteOrder
	switch b[5] {
	case 1:
		order = binary.LittleEndian
	case 2:
		order = binary.BigEndian
	default:
		return bad("invalid ELF byte order")
	}
	var min, entryMin int
	var phoff uint64
	var ents, num uint16
	if b[4] == 2 {
		min, entryMin = 64, 56
		if len(b) < min {
			return bad("truncated ELF64 header")
		}
		phoff = order.Uint64(b[32:40])
		ents = order.Uint16(b[54:56])
		num = order.Uint16(b[56:58])
	} else if b[4] == 1 {
		min, entryMin = 52, 32
		if len(b) < min {
			return bad("truncated ELF32 header")
		}
		phoff = uint64(order.Uint32(b[28:32]))
		ents = order.Uint16(b[42:44])
		num = order.Uint16(b[44:46])
	} else {
		return bad("invalid ELF class")
	}
	if order.Uint32(b[20:24]) != 1 {
		return bad("invalid ELF header version")
	}
	var entryPoint uint64
	var ehsize uint16
	if b[4] == 2 {
		entryPoint = order.Uint64(b[24:32])
		ehsize = order.Uint16(b[52:54])
	} else {
		entryPoint = uint64(order.Uint32(b[24:28]))
		ehsize = order.Uint16(b[40:42])
	}
	if int(ehsize) < min {
		return bad("invalid ELF header size")
	}
	machine := order.Uint16(b[18:20])
	switch machine {
	case 62:
		e.arch = "amd64"
	case 183:
		e.arch = "arm64"
	case 243:
		e.arch = "riscv64"
	case 21:
		if b[5] == 1 {
			e.arch = "ppc64le"
		} else {
			e.arch = "ppc64"
		}
	case 22:
		e.arch = "s390x"
	case 3:
		e.arch = "386"
	case 40:
		e.arch = "arm"
	default:
		e.arch = fmt.Sprintf("ELF_MACHINE_%d", machine)
	}
	if (machine == 62 || machine == 183 || machine == 243 || machine == 21 && e.arch == "ppc64le") && (b[4] != 2 || b[5] != 1) || machine == 22 && (b[4] != 2 || b[5] != 2) {
		return bad("ELF class or byte order does not match the supported architecture")
	}
	if b[4] == 2 {
		e.flags = order.Uint32(b[48:52])
	}
	typ := order.Uint16(b[16:18])
	e.objectType = typ
	if typ != 2 && typ != 3 {
		return bad("ELF is not an executable or dynamic object")
	}
	if num == 0xffff {
		return uncertain("extended ELF program header count is not supported")
	}
	if num == 0 || int(ents) < entryMin {
		return bad("ELF has no valid program headers")
	}
	tableSize := uint64(ents) * uint64(num)
	if phoff > uint64(size) || tableSize > uint64(size)-phoff {
		return bad("ELF program header table extends past file")
	}
	if phoff > uint64(len(b)) || tableSize > uint64(len(b))-phoff {
		return uncertain("ELF program headers exceed inspection limit")
	}
	load := false
	entryMapped := false
	for i := uint64(0); i < uint64(num); i++ {
		p := b[phoff+i*uint64(ents) : phoff+(i+1)*uint64(ents)]
		kind := order.Uint32(p[:4])
		var off, sz uint64
		if b[4] == 2 {
			off = order.Uint64(p[8:16])
			sz = order.Uint64(p[32:40])
		} else {
			off = uint64(order.Uint32(p[4:8]))
			sz = uint64(order.Uint32(p[16:20]))
		}
		if kind == 2 {
			e.dynamic = true
		}
		if kind == 1 || kind == 2 || kind == 3 {
			if off > uint64(size) || sz > uint64(size)-off {
				return bad("ELF segment extends past file")
			}
		}
		if kind == 1 {
			load = true
			var addr, mem uint64
			var flags uint32
			if b[4] == 2 {
				addr = order.Uint64(p[16:24])
				mem = order.Uint64(p[40:48])
				flags = order.Uint32(p[4:8])
			} else {
				addr = uint64(order.Uint32(p[8:12]))
				mem = uint64(order.Uint32(p[20:24]))
				flags = order.Uint32(p[24:28])
			}
			if mem < sz {
				return bad("ELF load segment file size exceeds memory size")
			}
			if flags&1 != 0 && entryPoint >= addr && entryPoint-addr < mem {
				entryMapped = true
			}
		}
		if kind != 3 {
			continue
		}
		if e.interpreter != "" {
			return bad("ELF contains multiple PT_INTERP segments")
		}
		if sz < 2 || sz > 4096 {
			return bad("invalid ELF interpreter size")
		}
		if off > uint64(len(b)) || sz > uint64(len(b))-off {
			return uncertain("ELF interpreter exceeds inspection limit")
		}
		text := b[off : off+sz]
		if text[len(text)-1] != 0 || bytes.IndexByte(text[:len(text)-1], 0) >= 0 {
			return bad("invalid ELF interpreter string")
		}
		e.interpreter = string(text[:len(text)-1])
		if !strings.HasPrefix(e.interpreter, "/") {
			return uncertain("non-absolute ELF interpreter path")
		}
	}
	if !load {
		return bad("ELF contains no loadable segment")
	}
	if requireEntry && (entryPoint == 0 || !entryMapped) {
		return uncertain("ELF entry point is zero or outside executable load segments")
	}
	return e
}

// ELF64 dynamic metadata uses the object's native byte order; callers
// validate the ELF header and class before accessing program-header fields.
func elfOrder(b []byte) binary.ByteOrder {
	if len(b) > 5 && b[5] == 2 {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

func supportedELFABI(arch string) bool {
	switch arch {
	case "amd64", "arm64", "riscv64", "ppc64le", "s390x":
		return true
	}
	return false
}
func copyRelocation(arch string, typ uint32) bool {
	switch arch {
	case "amd64":
		return typ == 5
	case "arm64":
		return typ == 1024
	case "riscv64":
		return typ == 4
	case "ppc64le":
		return typ == 19
	case "s390x":
		return typ == 9
	}
	return false
}
