package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"binwake/internal/binwake"
)

// Policy files contain only semantic scanner settings. Network destinations,
// signing keys, filesystem cache paths and executable choices remain CLI
// configuration. All selected flags are included in the resulting policy hash.
type scanPolicy struct {
	Assertions               []binwake.ImageAssertion `json:"assertions"`
	MaxDiscardedPayloadBytes *int64                   `json:"max_discarded_payload_bytes"`
	Platform                 string                   `json:"platform"`
	RequirePlatforms         string                   `json:"require_platforms"`
	Command                  string                   `json:"command"`
	Dependencies             bool                     `json:"dependencies"`
	ABI                      bool                     `json:"abi"`
	AMD64Level               int                      `json:"amd64_level"`
	TargetKernel             string                   `json:"target_kernel"`
	ARM64Target              string                   `json:"arm64_target"`
	StrictBinding            bool                     `json:"strict_binding"`
	DiscoverPlugins          bool                     `json:"discover_plugins"`
	Plugins                  string                   `json:"plugins"`
	PluginLoader             string                   `json:"plugin_loader"`
	Scope                    string                   `json:"scope"`
	ArchiveStrict            bool                     `json:"strict_archive_architecture"`
	Permissions              bool                     `json:"permissions"`
	ShellAnalysis            bool                     `json:"shell_analysis"`
	ShellDelegation          bool                     `json:"shell_delegation"`
	MaxCompressed            int64                    `json:"max_compressed"`
	MaxUncompressed          int64                    `json:"max_uncompressed"`
	MaxEntries               int                      `json:"max_entries"`
	MaxImages                int                      `json:"max_images"`
}

func loadScanPolicy(path string) (binwake.Options, error) {
	o := binwake.DefaultOptions()
	if path == "" {
		return o, nil
	}
	b, e := readLimited(path, 64<<10)
	if e != nil {
		return o, e
	}
	p := scanPolicy{Platform: o.Platform, MaxCompressed: o.MaxCompressed, MaxUncompressed: o.MaxUncompressed, MaxEntries: o.MaxEntries, MaxImages: o.MaxImages}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&p); e != nil {
		return o, e
	}
	var extra any
	if e = dec.Decode(&extra); e != io.EOF {
		return o, fmt.Errorf("invalid trailing policy data")
	}
	o.Assertions = p.Assertions
	o.MaxDiscardedPayloadBytes = p.MaxDiscardedPayloadBytes
	o.Platform = p.Platform
	o.RequirePlatforms = p.RequirePlatforms
	o.Command = p.Command
	o.Dependencies = p.Dependencies || p.ABI || p.Plugins != "" || p.DiscoverPlugins
	o.ABI = p.ABI
	o.AMD64Level = p.AMD64Level
	o.ARM64Target = p.ARM64Target
	o.TargetKernel = p.TargetKernel
	o.StrictBinding = p.StrictBinding
	o.DiscoverPlugins = p.DiscoverPlugins
	o.Plugins = p.Plugins
	o.PluginLoader = p.PluginLoader
	o.Scope = p.Scope
	o.ArchiveStrict = p.ArchiveStrict
	o.Permissions = p.Permissions
	o.ShellDelegation = p.ShellDelegation || p.ShellAnalysis
	o.ShellAnalysis = p.ShellAnalysis
	o.MaxCompressed = p.MaxCompressed
	o.MaxUncompressed = p.MaxUncompressed
	o.MaxEntries = p.MaxEntries
	o.MaxImages = p.MaxImages
	return o, o.Validate()
}
func policyArgument(args []string) (string, error) {
	var policy string
	found := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--policy-file" || strings.HasPrefix(a, "--policy-file=") {
			if found {
				return "", fmt.Errorf("duplicate policy-file")
			}
			found = true
			if a == "--policy-file" {
				i++
				if i >= len(args) {
					return "", fmt.Errorf("missing policy-file")
				}
				policy = args[i]
			} else {
				policy = strings.TrimPrefix(a, "--policy-file=")
			}
			if policy == "" {
				return "", fmt.Errorf("empty policy-file")
			}
		}
	}
	return policy, nil
}
func batchCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("batch", flag.ContinueOnError)
	f.SetOutput(errOut)
	list := f.String("refs", "", "line-separated digest-pinned registry image references")
	policy := f.String("policy-file", "", "semantic scan policy JSON")
	jobs := f.Int("jobs", 2, "concurrent image scans (1-4)")
	timeout := f.Duration("timeout", 10*time.Minute, "overall batch timeout")
	cache := f.String("cache-dir", "", "persistent compressed content cache")
	cacheBytes := f.Int64("cache-bytes", 2<<30, "persistent cache budget")
	if f.Parse(args) != nil || f.NArg() != 0 || *jobs < 1 || *jobs > 4 || *timeout <= 0 || *timeout > time.Hour {
		return 2
	}
	o, e := loadScanPolicy(*policy)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	b, e := readLimited(*list, 1<<20)
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	var refs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		ref := strings.TrimSpace(line)
		if ref == "" || strings.HasPrefix(ref, "#") {
			continue
		}
		_, dg, ok := strings.Cut(ref, "@sha256:")
		if !ok || len(dg) != 64 || seen[ref] || len(ref) > 4096 || strings.ContainsAny(ref, " \t\r\x00") {
			fmt.Fprintln(errOut, "batch requires distinct digest-pinned references")
			return 2
		}
		seen[ref] = true
		refs = append(refs, ref)
	}
	if len(refs) == 0 || len(refs) > 1000 {
		fmt.Fprintln(errOut, "batch requires 1-1000 images")
		return 2
	}
	if *cache != "" {
		c, e := binwake.NewPersistentCache(*cache, *cacheBytes)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		defer c.Close()
		o.DiskCache = c
	}
	o.Cache = binwake.NewLayerCache(64 << 20)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	rc := 0
	if _, e = io.WriteString(out, "["); e != nil {
		return 2
	}
	enc := json.NewEncoder(out)
	for start := 0; start < len(refs); start += *jobs {
		end := min(start+*jobs, len(refs))
		reports := make([]binwake.Report, end-start)
		var wg sync.WaitGroup
		for i := start; i < end; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r := binwake.Scan(ctx, refs[i], "", o)
				r.ToolVersion = version
				reports[i-start] = r
			}(i)
		}
		wg.Wait()
		for i, r := range reports {
			if r.ExitCode() == 1 {
				rc = 1
			} else if r.ExitCode() == 2 && rc == 0 {
				rc = 2
			}
			if start+i > 0 {
				if _, e = io.WriteString(out, ","); e != nil {
					return 2
				}
			}
			if e = enc.Encode(r); e != nil {
				return 2
			}
		}
	}
	if _, e = io.WriteString(out, "]\n"); e != nil {
		return 2
	}

	return rc
}
