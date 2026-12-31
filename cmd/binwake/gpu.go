package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"time"

	"binwake/internal/binwake"
)

func gpuPreflightCommand(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("gpu-preflight", flag.ContinueOnError)
	flags.SetOutput(stderr)
	image := flags.String("image", "", "immutable registry image digest")
	layout := flags.String("layout", "", "local OCI layout")
	contract := flags.String("contract", "", "operator-captured GPU mount contract JSON")
	bundle := flags.String("bundle", "", "directory containing verified library bytes")
	node := flags.String("node-id", "", "expected target node identity")
	min := flags.String("min-driver", "", "operator-declared minimum driver version for the workload")
	age := flags.Duration("max-age", time.Hour, "maximum observation age (up to 24h)")
	timeout := flags.Duration("timeout", 3*time.Minute, "overall timeout")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *timeout <= 0 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	r := binwake.GPUPreflight(ctx, *image, *layout, *contract, *bundle, *node, *min, *age, time.Now().UTC())
	r.ScannerVersion = version
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return 2
	}
	return r.ExitCode()
}
