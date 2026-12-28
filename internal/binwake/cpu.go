package binwake

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime/debug"
	"strings"
)

type armTarget struct {
	major, minor int
	lse, crypto  bool
}

func parseArmTarget(s string) (armTarget, error) {
	var a armTarget
	fields := strings.Split(s, ",")
	v := fields[0]
	if len(v) != 4 || v[0] != 'v' || v[2] != '.' || (v[1] != '8' && v[1] != '9') || v[3] < '0' || v[3] > '9' || v[1] == '9' && v[3] > '5' {
		return a, fmt.Errorf("ARM64 target must be v8.0-v8.9 or v9.0-v9.5 optionally followed by ,lse and/or ,crypto")
	}
	a.major = int(v[1] - '0')
	a.minor = int(v[3] - '0')
	a.lse = a.major == 9 || a.minor >= 1
	seen := map[string]bool{}
	for _, f := range fields[1:] {
		if seen[f] {
			return a, fmt.Errorf("duplicate ARM64 feature")
		}
		seen[f] = true
		switch f {
		case "lse":
			a.lse = true
		case "crypto":
			a.crypto = true
		default:
			return a, fmt.Errorf("unknown ARM64 feature")
		}
	}
	return a, nil
}
func (a armTarget) supports(b armTarget) bool {
	level := a.major == b.major && a.minor >= b.minor || a.major == 9 && b.major == 8 && a.minor+5 >= b.minor
	return level && (!b.lse || a.lse) && (!b.crypto || a.crypto)
}
func goISA(b []byte, arch string) (int, string, error) {
	// Inline Go build information from a writable, file-backed PT_LOAD.
	// Avoid untrusted ELF section decompression or pointer-based metadata.
	// Bounded varints and input slices prevent large allocations.
	if len(b) < 64 {
		return 0, "", nil
	}
	magic := []byte("\xff Go buildinf:")
	bo := binary.LittleEndian
	phoff, ents, num := bo.Uint64(b[32:40]), uint64(bo.Uint16(b[54:56])), uint64(bo.Uint16(b[56:58]))
	var found []byte
	for i := uint64(0); i < num; i++ {
		p := b[phoff+i*ents : phoff+(i+1)*ents]
		if bo.Uint32(p) != 1 || bo.Uint32(p[4:])&2 == 0 {
			continue
		}
		off, sz := bo.Uint64(p[8:]), bo.Uint64(p[32:])
		if off >= uint64(len(b)) {
			continue
		}
		sz = min(sz, uint64(len(b))-off)
		data := b[off : off+sz]
		for j := 0; j+32 <= len(data); {
			k := bytes.Index(data[j:], magic)
			if k < 0 {
				break
			}
			j += k
			if (off+uint64(j))%16 == 0 && len(data)-j >= 32 && data[j+15]&2 != 0 {
				if found != nil {
					return 0, "", fmt.Errorf("ambiguous inline Go build metadata")
				}
				found = data[j+32:]
			}
			j += len(magic)
		}
	}
	if found == nil {
		return 0, "", nil
	}
	decode := func(data []byte, limit uint64) (string, []byte, error) {
		n, h := binary.Uvarint(data)
		if h <= 0 || n > limit || n > uint64(len(data)-h) {
			return "", nil, fmt.Errorf("invalid Go build metadata")
		}
		return string(data[h : h+int(n)]), data[h+int(n):], nil
	}
	ver, rest, err := decode(found, 4096)
	if err != nil || !strings.HasPrefix(ver, "go") {
		return 0, "", fmt.Errorf("invalid Go build version metadata")
	}
	mod, _, err := decode(rest, 1<<20)
	if err != nil {
		return 0, "", err
	}
	if len(mod) < 32 {
		return 0, "", nil
	}
	info, err := debug.ParseBuildInfo(mod[16 : len(mod)-16])
	if err != nil {
		return 0, "", fmt.Errorf("invalid Go build settings")
	}
	for _, s := range info.Settings {
		if arch == "amd64" && s.Key == "GOAMD64" {
			if len(s.Value) != 2 || s.Value[0] != 'v' || s.Value[1] < '1' || s.Value[1] > '4' {
				return 0, "", fmt.Errorf("unknown GOAMD64 metadata")
			}
			return int(s.Value[1] - '0'), "", nil
		}
		if arch == "arm64" && s.Key == "GOARM64" {
			if _, e := parseArmTarget(s.Value); e != nil {
				return 0, "", e
			}
			return 0, s.Value, nil
		}
	}
	return 0, "", nil
}
func checkARM(a *abiInfo, target, p string) *failure {
	if a == nil || a.armLevel == "" {
		return nil
	}
	need, e := parseArmTarget(a.armLevel)
	if e != nil {
		return issue(Unknown, "CPU_TARGET_UNSUPPORTED", "Unrecognized declared ARM64 requirement", p)
	}
	if target == "" {
		if need.major == 8 && need.minor == 0 && !need.lse && !need.crypto {
			return nil
		}
		return issue(Unknown, "CPU_TARGET_UNSPECIFIED", "Go ELF declares elevated ARM64 requirements; specify --arm64-target", p)
	}
	have, e := parseArmTarget(target)
	if e != nil {
		return issue(Unknown, "CPU_TARGET_UNSUPPORTED", "Unrecognized ARM64 target profile", p)
	}
	if !have.supports(need) {
		return issue(Fail, "CPU_ISA_MISMATCH", "Go ELF declares "+a.armLevel+" but target is "+target, p)
	}
	return nil
}
