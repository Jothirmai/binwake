package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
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
	plugins := flags.String("plugins", "", "comma-separated explicit dynamic plugin paths")
 loader := flags.String("plugin-loader", "", "explicit loader for independent plugin analysis")
 age := flags.Duration("max-age", time.Hour, "maximum observation age (up to 24h)")
	timeout := flags.Duration("timeout", 3*time.Minute, "overall timeout")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *timeout <= 0 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	r := binwake.GPUPreflightPlugins(ctx, *image, *layout, *contract, *bundle, *node, *min, *age, time.Now().UTC(), *plugins, *loader)
	r.ScannerVersion = version
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return 2
	}
	return r.ExitCode()
}

func gpuCDICaptureCommand(args []string, stdout, stderr io.Writer) int {
 flags:=flag.NewFlagSet("gpu-cdi-capture",flag.ContinueOnError)
 flags.SetOutput(stderr)
 spec:=flags.String("spec","","trusted local NVIDIA CDI YAML")
 bundle:=flags.String("bundle","","new private evidence directory")
 node:=flags.String("node-id","","observed node identity")
 platform:=flags.String("platform","","linux/amd64 or linux/arm64")
 root:=flags.String("root-digest","","immutable OCI root digest")
 image:=flags.String("image-digest","","selected manifest digest")
 driver:=flags.String("driver","","observed NVIDIA driver version")
 devices:=flags.String("devices","","comma-separated qualified CDI device names")
 if flags.Parse(args)!=nil || flags.NArg()!=0{return 2}
 r,err:=binwake.CaptureNVIDIACDI(*spec,*bundle,*node,*platform,*root,*image,*driver,*devices,time.Now().UTC())
 if err!=nil {fmt.Fprintln(stderr,err);return 2}
 enc:=json.NewEncoder(stdout);enc.SetIndent("","  ");if enc.Encode(r)!=nil{return 2}
 if r.Complete{return 0};return 2
}
