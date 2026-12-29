package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"binwake/internal/binwake"
	"golang.org/x/sys/unix"
)

func observedTarget() (binwake.TargetProfile, error) {
	var u unix.Utsname
	if e := unix.Uname(&u); e != nil {
		return binwake.TargetProfile{}, e
	}
	machine := unix.ByteSliceToString(u.Machine[:])
	arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64", "riscv64": "riscv64", "ppc64le": "ppc64le", "s390x": "s390x"}[machine]
	if unix.ByteSliceToString(u.Sysname[:]) != "Linux" || arch == "" {
		return binwake.TargetProfile{}, fmt.Errorf("unsupported native target OS or architecture")
	}
	p := binwake.TargetProfile{SchemaVersion: 1, Platform: "linux/" + arch, KernelRelease: unix.ByteSliceToString(u.Release[:]), ObservedAt: time.Now().UTC(), Source: "local-linux-uname"}
	_, e := p.Validate()
	return p, e
}
func targetProfileCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("target-profile", flag.ContinueOnError)
	f.SetOutput(errOut)
	if f.Parse(args) != nil || f.NArg() != 0 {
		return 2
	}
	p, e := observedTarget()
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	if e = json.NewEncoder(out).Encode(p); e != nil {
		return 2
	}
	return 0
}
func readTargetProfile(file string) (binwake.TargetProfile, error) {
	var p binwake.TargetProfile
	b, e := readLimited(file, 16<<10)
	if e != nil {
		return p, e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&p); e != nil {
		return p, e
	}
	if e = dec.Decode(new(any)); e != io.EOF {
		return p, fmt.Errorf("invalid trailing target profile data")
	}
	_, e = p.Validate()
	return p, e
}
func bindTargetProfile(o *binwake.Options, file string) error {
	if strings.TrimSpace(file) == "" {
		return nil
	}
	p, e := readTargetProfile(file)
	if e != nil {
		return e
	}
	return o.BindTargetProfile(p)
}
