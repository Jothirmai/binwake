package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"binwake/internal/binwake"
)

type workloadReport struct {
	Container, Role string
	Report          binwake.Report
}

func workloadCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("workload", flag.ContinueOnError)
	f.SetOutput(errOut)
	targetProfile := f.String("target-profile", "", "observed target profile JSON for explicitly selected native target")
	file := f.String("deployment", "", "rendered workload file")
	contextFile := f.String("context-file", "", "operator JSON snapshot of immutable Kubernetes context objects")
	contextKeyFile := f.String("context-key", "", "protected 32-byte HMAC context key")
	timeout := f.Duration("timeout", 10*time.Minute, "overall timeout")
	abi := f.Bool("abi", true, "verify dynamic dependencies and ABI")
	permissions := f.Bool("permissions", true, "verify known launch identity")
	advanced := f.Bool("shell-analysis", false, "bounded AST analysis of declared shell argv and environment")
	shell := f.Bool("shell-delegation", true, "inspect supported shell delegation")
	scope := f.String("scope", "", "additional paths")
	cache := f.String("cache-dir", "", "persistent verified compressed layer cache")
	maxCache := f.Int64("cache-bytes", 2<<30, "persistent cache budget")
	if f.Parse(args) != nil || f.NArg() != 0 || *timeout <= 0 || *timeout > time.Hour {
		return 2
	}
	b, e := readLimited(*file, 4<<20)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	ds, e := binwake.ParseWorkloads(b)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	if *contextFile != "" || *contextKeyFile != "" {
		items, key, e := readContextSnapshot(*contextFile, *contextKeyFile)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		for _, d := range ds {
			if e = d.BindContext(items, key); e != nil {
				fmt.Fprintln(errOut, e)
				return 2
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	o := binwake.DefaultOptions()
	o.ABI = *abi
	o.Dependencies = *abi
	o.Permissions = *permissions
	o.ShellDelegation = *shell || *advanced
	o.ShellAnalysis = *advanced
	o.Scope = *scope
	o.Cache = binwake.NewLayerCache(64 << 20)
	if *cache != "" {
		c, e := binwake.NewPersistentCache(*cache, *maxCache)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		defer c.Close()
		o.DiskCache = c
	}
	var reports []workloadReport
	rc := 0
	for _, d := range ds {
		opt := o
		opt.Deployment = d
		if d.Platform != "" {
			opt.Platform = d.Platform
			opt.RequirePlatforms = d.Platform
		}
		if e := bindTargetProfile(&opt, *targetProfile); e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		r := binwake.Scan(ctx, d.Image(), "", opt)
		r.ToolVersion = version
		reports = append(reports, workloadReport{d.Name, d.Role, r})
		if r.ExitCode() == 1 {
			rc = 1
		} else if r.ExitCode() == 2 && rc == 0 {
			rc = 2
		}
	}
	e = json.NewEncoder(out).Encode(reports)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	return rc
}
