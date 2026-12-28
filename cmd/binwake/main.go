package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode"

	"binwake/internal/binwake"
)

var version = "dev"

func usage(w io.Writer) {
	fmt.Fprintln(w, "Binwake — native container startup validation\n\nUsage:\n  binwake check [options] IMAGE\n  binwake check [options] --layout DIRECTORY\n  binwake compare --baseline REPORT --candidate REPORT\n  binwake attest --report REPORT --key PRIVATE.pem\n  binwake predicate --report REPORT\n  binwake verify --attestation FILE --key PUBLIC.pem --digest DIGEST --policy-hash HASH --platforms LIST --checks LIST\n  binwake admission --policy FILE --key PUBLIC.pem [--request FILE | --tls-cert FILE --tls-key FILE]\n  binwake render --report REPORT --format junit|sarif\n  binwake version\n\nOptions go before IMAGE. Exit codes: 0 pass, 1 definite failure, 2 incomplete/usage.")
}
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '�'
		}
		return r
	}, s)
}
func textReport(w io.Writer, r binwake.Report) {
	fmt.Fprintf(w, "%s  %s  %s\n", r.Status, safe(r.Image), safe(r.RootDigest))
	for _, x := range r.Results {
		fmt.Fprintf(w, "  %s  %s  %s\n", x.Status, safe(x.Platform), safe(x.Digest))
		if x.Startup != "" {
			fmt.Fprintf(w, "    startup: %s\n", safe(x.Startup))
		}
		for _, step := range x.Chain {
			fmt.Fprintf(w, "    %s: %s (%s %s)", safe(step.Role), safe(step.Path), safe(step.Format), safe(step.Architecture))
			if step.RequiredBy != "" {
				fmt.Fprintf(w, " required by %s (%s)", safe(step.RequiredBy), safe(step.Needed))
			}
			fmt.Fprintln(w)
		}
		for _, f := range x.Findings {
			fmt.Fprintf(w, "    %s: %s", safe(f.Code), safe(f.Message))
			if f.Path != "" {
				fmt.Fprintf(w, " [%s]", safe(f.Path))
			}
			if f.EvidenceLayer != "" {
				fmt.Fprintf(w, " [evidence layer: %s]", safe(f.EvidenceLayer))
			}
			fmt.Fprintln(w)
		}
	}
}
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		usage(stdout)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if args[0] == "admission" {
		return admissionCommand(args[1:], stdout, stderr)
	}
	if args[0] == "render" || args[0] == "compare" || args[0] == "attest" || args[0] == "verify" || args[0] == "predicate" {
		return reportCommand(args, stdout, stderr)
	}
	if args[0] != "check" {
		usage(stderr)
		return 2
	}
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	o := binwake.DefaultOptions()
	flags.StringVar(&o.Platform, "platform", "all", "all, linux/amd64, or linux/arm64")
	flags.StringVar(&o.RequirePlatforms, "require-platforms", "", "comma-separated required selected native platforms")
	flags.BoolVar(&o.ShellDelegation, "shell-delegation", false, "inspect bounded literal shell exec delegation")
	flags.BoolVar(&o.ABI, "abi", false, "check relocation symbol availability and declared x86 ISA (enables dependencies)")
	flags.IntVar(&o.AMD64Level, "amd64-level", 0, "declared target ISA level 1-4 (0 unspecified)")
	flags.StringVar(&o.Plugins, "plugins", "", "comma-separated declared plugin paths")
	flags.StringVar(&o.PluginLoader, "plugin-loader", "", "absolute image loader used for independent plugin dependency inspection")
	flags.BoolVar(&o.ArchiveStrict, "strict-archive-architecture", false, "require every scoped archive ELF to match the native platform")
	flags.StringVar(&o.Scope, "scope", "", "comma-separated absolute paths for additional ELF and JAR architecture inspection")
	flags.BoolVar(&o.Permissions, "permissions", false, "verify known launch identity and path mode bits")
	deploy := flags.String("deployment", "", "rendered Kubernetes workload YAML or JSON file (digest-pinned image)")
	container := flags.String("container", "", "workload container name")
	flags.IntVar(&o.Parallel, "parallel", 1, "bounded concurrent platform scans (1-4)")
	cache := flags.Bool("cache", false, "reuse verified layer metadata in this process")
	baseline := flags.String("baseline", "", "compare against registry baseline (JSON comparison output)")
	baselineLayout := flags.String("baseline-layout", "", "compare against local baseline layout (JSON comparison output)")
	flags.BoolVar(&o.Dependencies, "dependencies", false, "also inspect bounded ELF shared-library dependency chains")
	flags.StringVar(&o.Command, "command", "", "literal executable override (no shell expansion)")
	f := flags.String("format", "text", "text, json, junit or sarif")
	l := flags.String("layout", "", "read a local OCI image layout directory")
	timeout := flags.Duration("timeout", 3*time.Minute, "overall inspection timeout")
	flags.Int64Var(&o.MaxCompressed, "max-compressed", o.MaxCompressed, "compressed byte budget per image")
	flags.Int64Var(&o.MaxUncompressed, "max-uncompressed", o.MaxUncompressed, "uncompressed byte budget per image")
	flags.IntVar(&o.MaxEntries, "max-entries", o.MaxEntries, "tar entry budget per image")
	flags.IntVar(&o.MaxImages, "max-images", o.MaxImages, "image count budget per index")
	if err := flags.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if (*l == "" && flags.NArg() != 1) || (*l != "" && flags.NArg() != 0) || (*f != "text" && *f != "json" && *f != "junit" && *f != "sarif") || *timeout <= 0 || *timeout > time.Hour {
		usage(stderr)
		return 2
	}
	if (*baseline != "" || *baselineLayout != "") && (*f != "json" || *baseline != "" && *baselineLayout != "" || *deploy != "") {
		fmt.Fprintln(stderr, "baseline comparison requires JSON format, one baseline and image-only options")
		return 2
	}
	if o.ABI || o.Plugins != "" {
		o.Dependencies = true
	}
	if *cache || *baseline != "" || *baselineLayout != "" {
		o.Cache = binwake.NewLayerCache(64 << 20)
	}
	if *deploy != "" {
		d, err := binwake.ReadDeployment(*deploy, *container)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		o.Deployment = d
		if d.Platform != "" {
			if o.Platform != "all" && o.Platform != d.Platform {
				fmt.Fprintln(stderr, "deployment and selected platform disagree")
				return 2
			}
			if o.RequirePlatforms != "" && o.RequirePlatforms != d.Platform {
				fmt.Fprintln(stderr, "deployment and required platforms disagree")
				return 2
			}
			o.Platform = d.Platform
			o.RequirePlatforms = d.Platform
		}
	} else if *container != "" {
		fmt.Fprintln(stderr, "--container needs --deployment")
		return 2
	}
	if err := o.Validate(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	ref := ""
	if flags.NArg() == 1 {
		ref = flags.Arg(0)
	}
	if *baseline != "" || *baselineLayout != "" {
		a := binwake.Scan(ctx, *baseline, *baselineLayout, o)
		b := binwake.Scan(ctx, ref, *l, o)
		a.ToolVersion = version
		b.ToolVersion = version
		c := binwake.Compare(a, b)
		hits, misses := o.Cache.Stats()
		result := struct {
			Comparison          binwake.Comparison `json:"comparison"`
			Baseline, Candidate binwake.Report
			CacheHits           int64 `json:"cache_hits"`
			CacheMisses         int64 `json:"cache_misses"`
		}{c, a, b, hits, misses}
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(result); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return (binwake.Report{Status: c.Status}).ExitCode()
	}
	r := binwake.Scan(ctx, ref, *l, o)
	r.ToolVersion = version
	if *f == "json" {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(r); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else if *f == "junit" {
		if err := binwake.WriteJUnit(stdout, r); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else if *f == "sarif" {
		if err := binwake.WriteSARIF(stdout, r); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else {
		textReport(stdout, r)
	}
	return r.ExitCode()
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
