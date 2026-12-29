package main

import (
	"binwake/internal/binwake"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRuntimeControlledState(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	r := binwake.Report{RootDigest: digest, PolicyHash: digest}
	for _, test := range []struct {
		state string
		want  binwake.Status
	}{{`{"Status":"exited","ExitCode":0}`, binwake.Pass}, {`{"Status":"exited","ExitCode":7}`, binwake.Fail}, {`{"Status":"exited","ExitCode":137,"OOMKilled":true}`, binwake.Unknown}} {
		cleanup := false
		call := func(_ context.Context, args ...string) ([]byte, error) {
			switch args[0] {
			case "info":
				return []byte("linux/x86_64"), nil
			case "image":
				if strings.Contains(strings.Join(args, " "), "Config.Volumes") {
					return []byte("null"), nil
				}
				if strings.Contains(strings.Join(args, " "), "RepoDigests") {
					return []byte(`["registry.invalid/x@` + digest + `"]`), nil
				}
				return []byte("linux/amd64"), nil
			case "create", "start":
				return nil, nil
			case "inspect":
				if strings.Contains(strings.Join(args, " "), ".Mounts") {
					return []byte("[]"), nil
				}
				return []byte(test.state), nil
			case "rm":
				cleanup = strings.Contains(strings.Join(args, " "), "-v")
				return nil, nil
			}
			return nil, errors.New("unexpected call")
		}
		out := runNative(context.Background(), call, "registry.invalid/x@"+digest, "linux/amd64", "exit", 0, r)
		if out.Status != test.want || !cleanup || out.Status == binwake.Pass && out.Report == nil {
			t.Fatalf("%+v cleanup=%v", out, cleanup)
		}
	}
}

func TestRuntimeVolumeGuard(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, declared := range []bool{true, false} {
		created, started, cleaned := false, false, false
		call := func(_ context.Context, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch args[0] {
			case "info":
				return []byte("linux/amd64"), nil
			case "image":
				if strings.Contains(joined, "RepoDigests") {
					return []byte(`["registry.invalid/x@` + digest + `"]`), nil
				}
				if strings.Contains(joined, "Config.Volumes") {
					if declared {
						return []byte(`{"/data":{}}`), nil
					}
					return []byte("null"), nil
				}
				return []byte("linux/amd64"), nil
			case "create":
				created = true
				return nil, nil
			case "inspect":
				return []byte(`[{"Type":"volume","Destination":"/data"}]`), nil
			case "start":
				started = true
				return nil, nil
			case "rm":
				cleaned = strings.Contains(joined, "-v")
				return nil, nil
			}
			return nil, errors.New("unexpected call")
		}
		result := runNative(context.Background(), call, "registry.invalid/x@"+digest, "linux/amd64", "exit", 0, binwake.Report{RootDigest: digest, PolicyHash: digest})
		if result.Status != binwake.Unknown || started || declared && created || !declared && (!created || !cleaned) {
			t.Fatalf("unsafe volume behavior: %+v", result)
		}
	}
}

func TestCrossPlatformRuntimeCannotClaimNative(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	r := binwake.Report{RootDigest: digest, PolicyHash: digest}
	started := false
	call := func(_ context.Context, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		switch args[0] {
		case "info":
			return []byte("linux/x86_64"), nil
		case "image":
			if strings.Contains(joined, "RepoDigests") {
				return []byte(`["registry.invalid/x@` + digest + `"]`), nil
			}
			if strings.Contains(joined, "Config.Volumes") {
				return []byte("null"), nil
			}
			return []byte("linux/arm64"), nil
		case "create", "rm":
			return nil, nil
		case "start":
			started = true
			return nil, nil
		case "inspect":
			if strings.Contains(joined, ".Mounts") {
				return []byte("[]"), nil
			}
			return []byte(`{"Status":"exited","ExitCode":0}`), nil
		}
		return nil, errors.New("unexpected call")
	}
	img := "registry.invalid/x@" + digest
	no := runRuntime(context.Background(), call, img, "linux/arm64", "exit", 0, r, false)
	if started || no.Status != binwake.Unknown {
		t.Fatalf("%+v", no)
	}
	yes := runRuntime(context.Background(), call, img, "linux/arm64", "exit", 0, r, true)
	if !started || yes.Status != binwake.Pass || yes.Execution != "cross-platform" || yes.Report == nil || strings.Join(yes.Report.Checks, ",") != "startup,cross-platform-runtime-exit" || yes.Report.PolicyHash == r.PolicyHash {
		t.Fatalf("%+v", yes)
	}
}
