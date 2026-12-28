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
				if strings.Contains(strings.Join(args, " "), "RepoDigests") {
					return []byte(`["registry.invalid/x@` + digest + `"]`), nil
				}
				return []byte("linux/amd64"), nil
			case "create", "start":
				return nil, nil
			case "inspect":
				return []byte(test.state), nil
			case "rm":
				cleanup = true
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
