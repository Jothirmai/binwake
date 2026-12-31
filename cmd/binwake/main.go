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
	fmt.Fprintln(w, "Binwake — native container startup validation\n\nUsage:\n  binwake check [options] IMAGE\n  binwake check [options] --layout DIRECTORY\n  binwake check [options] --oci-archive FILE\n  binwake check [options] --deployment FILE --container NAME\n  binwake compare --baseline REPORT --candidate REPORT\n  binwake attest --report REPORT --key PRIVATE.pem\n  binwake predicate --report REPORT\n  binwake verify --attestation FILE --key PUBLIC.pem --digest DIGEST --policy-hash HASH --platforms LIST --checks LIST\n  binwake batch --refs FILE [--policy-file FILE]\n  binwake workload --deployment FILE\n  binwake target-profile\n  binwake gpu-cdi-capture --spec FILE --bundle DIR --devices nvidia.com/gpu=0 [metadata options]\n  binwake gpu-preflight --contract FILE --bundle DIR --node-id ID --min-driver VERSION --image IMAGE_AT_DIGEST\n  binwake observe --pod FILE --node FILE --report FILE --container NAME\n  binwake manifest-proof --image IMAGE_AT_DIGEST\n  binwake runtime --trusted-image --image IMAGE --report REPORT --platform PLATFORM\n  binwake publish --image IMAGE --attestation FILE --key PUBLIC.pem\n  binwake discover --image IMAGE\n  binwake admission --policy FILE --key PUBLIC.pem [--request FILE | --tls-cert FILE --tls-key FILE]\n  binwake render --report REPORT --format junit|sarif|cyclonedx\n  binwake version\n\nOptions go before IMAGE. Exit codes: 0 pass, 1 definite failure, 2 incomplete/usage.")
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
		if x.LayerAccounting != nil {
			fmt.Fprintf(w, "    regular-file payload: %d bytes; retained: %d; discarded: %d\n", x.LayerAccounting.PayloadBytes, x.LayerAccounting.VisiblePayloadBytes, x.LayerAccounting.DiscardedPayloadBytes)
		}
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
			if f.Remediation != "" {
				fmt.Fprintf(w, "    remediation: %s\n", safe(f.Remediation))
			}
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
	if args[0] == "verify-cosign" {
		return cosignCommand(args[1:], stdout, stderr)
	}
	if args[0] == "batch" {
		return batchCommand(args[1:], stdout, stderr)
	}
	if args[0] == "manifest-proof" {
		return manifestProofCommand(args[1:], stdout, stderr)
	}
	if args[0] == "observe" {
		return observeCommand(args[1:], stdout, stderr)
	}
	if args[0] == "gpu-cdi-capture" { return gpuCDICaptureCommand(args[1:],stdout,stderr) }
	if args[0] == "gpu-preflight" {
		return gpuPreflightCommand(args[1:], stdout, stderr)
	}
	if args[0] == "target-profile" {
		return targetProfileCommand(args[1:], stdout, stderr)
	}
	if args[0] == "runtime" {
		return runtimeCommand(args[1:], stdout, stderr)
	}
	if args[0] == "workload" {
		return workloadCommand(args[1:], stdout, stderr)
	}
	if args[0] == "admission" {
		return admissionCommand(args[1:], stdout, stderr)
	}
	if args[0] == "render" || args[0] == "compare" || args[0] == "attest" || args[0] == "verify" || args[0] == "predicate" || args[0] == "publish" || args[0] == "discover" {
		return reportCommand(args, stdout, stderr)
	}
	if args[0] != "check" {
		usage(stderr)
		return 2
	}
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policyFile, e := policyArgument(args[1:])
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 2
	}
	o, e := loadScanPolicy(policyFile)
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 2
	}
	flags.String("policy-file", policyFile, "semantic scan policy JSON (explicit flags override selected values)")
	flags.StringVar(&o.Platform, "platform", o.Platform, "all, linux/amd64, or linux/arm64")
	flags.StringVar(&o.RequirePlatforms, "require-platforms", o.RequirePlatforms, "comma-separated required selected native platforms")
	flags.BoolVar(&o.ShellAnalysis, "shell-analysis", o.ShellAnalysis, "bounded AST analysis of declared shell argv and environment (enables shell-delegation)")
	flags.BoolVar(&o.ShellDelegation, "shell-delegation", o.ShellDelegation, "inspect bounded literal shell exec delegation")
	flags.BoolVar(&o.ABI, "abi", o.ABI, "check relocation symbol availability and declared x86 ISA (enables dependencies)")
	flags.StringVar(&o.ARM64Target, "arm64-target", o.ARM64Target, "declared ARM64 target e.g. v8.0,lse,crypto")
	flags.BoolVar(&o.StrictBinding, "strict-binding", o.StrictBinding, "check candidate symbol types and COPY sizes conservatively")
	flags.BoolVar(&o.DiscoverPlugins, "discover-plugins", o.DiscoverPlugins, "discover recognized language native plugins; requires plugin-loader")
	targetProfile := flags.String("target-profile", "", "observed target profile JSON captured on the actual target host")
	flags.StringVar(&o.TargetKernel, "target-kernel", o.TargetKernel, "declared target Linux kernel major.minor.patch")
	flags.IntVar(&o.AMD64Level, "amd64-level", o.AMD64Level, "declared target ISA level 1-4 (0 unspecified)")
	flags.StringVar(&o.Plugins, "plugins", o.Plugins, "comma-separated declared plugin paths")
	flags.StringVar(&o.PluginLoader, "plugin-loader", o.PluginLoader, "absolute image loader used for independent plugin dependency inspection")
	flags.BoolVar(&o.ArchiveStrict, "strict-archive-architecture", o.ArchiveStrict, "require every scoped archive ELF to match the native platform")
	flags.StringVar(&o.Scope, "scope", o.Scope, "comma-separated absolute paths for additional ELF and JAR architecture inspection")
	flags.BoolVar(&o.Permissions, "permissions", o.Permissions, "verify known launch identity and path mode bits")
	deploy := flags.String("deployment", "", "rendered Kubernetes workload YAML or JSON file (digest-pinned image)")
	contextFile := flags.String("context-file", "", "operator JSON snapshot of immutable Kubernetes context objects")
	contextKeyFile := flags.String("context-key", "", "protected 32-byte HMAC key for context binding")
	container := flags.String("container", "", "workload container name")
	flags.IntVar(&o.Parallel, "parallel", 1, "bounded concurrent platform scans (1-4)")
	cache := flags.Bool("cache", false, "reuse verified layer metadata in this process")
	cacheDir := flags.String("cache-dir", "", "persistent verified compressed layer cache directory")
	cacheBytes := flags.Int64("cache-bytes", 2<<30, "persistent cache capacity in bytes")
	baseline := flags.String("baseline", "", "compare against registry baseline (JSON comparison output)")
	baselineLayout := flags.String("baseline-layout", "", "compare against local baseline layout (JSON comparison output)")
	flags.BoolVar(&o.Dependencies, "dependencies", o.Dependencies, "also inspect bounded ELF shared-library dependency chains")
	flags.StringVar(&o.Command, "command", o.Command, "literal executable override (no shell expansion)")
	f := flags.String("format", "text", "text, json, junit, sarif or cyclonedx")
	l := flags.String("layout", "", "read a local OCI image layout directory")
	archive := flags.String("oci-archive", "", "read an uncompressed OCI layout tarball")
	archiveBytes := flags.Int64("max-archive-bytes", 4<<30, "total OCI archive byte budget")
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
	if (*l == "" && *archive == "" && (flags.NArg() > 1 || flags.NArg() == 0 && *deploy == "")) || ((*l != "" || *archive != "") && flags.NArg() != 0) || (*l != "" && *archive != "") || (*f != "text" && *f != "json" && *f != "junit" && *f != "sarif" && *f != "cyclonedx") || *timeout <= 0 || *timeout > time.Hour {
		usage(stderr)
		return 2
	}
	if (*baseline != "" || *baselineLayout != "") && (*f != "json" || *baseline != "" && *baselineLayout != "" || *deploy != "") {
		fmt.Fprintln(stderr, "baseline comparison requires JSON format, one baseline and image-only options")
		return 2
	}
	if o.ShellAnalysis {
		o.ShellDelegation = true
	}
	if o.ABI || o.Plugins != "" || o.DiscoverPlugins {
		o.Dependencies = true
	}
	if *cache || *baseline != "" || *baselineLayout != "" {
		o.Cache = binwake.NewLayerCache(64 << 20)
	}
	if *cacheDir != "" {
		c, e := binwake.NewPersistentCache(*cacheDir, *cacheBytes)
		if e != nil {
			fmt.Fprintln(stderr, e)
			return 2
		}
		defer c.Close()
		o.DiskCache = c
	}
	if *deploy != "" {
		d, err := binwake.ReadDeployment(*deploy, *container)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		if *contextFile != "" || *contextKeyFile != "" {
			items, k, e := readContextSnapshot(*contextFile, *contextKeyFile)
			if e != nil {
				fmt.Fprintln(stderr, e)
				return 2
			}
			if e = d.BindContext(items, k); e != nil {
				fmt.Fprintln(stderr, e)
				return 2
			}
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
	} else if *container != "" || *contextFile != "" || *contextKeyFile != "" {
		fmt.Fprintln(stderr, "--container needs --deployment")
		return 2
	}
	if e := bindTargetProfile(&o, *targetProfile); e != nil {
		fmt.Fprintln(stderr, e)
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
	} else if o.Deployment != nil && *l == "" && *archive == "" {
		ref = o.Deployment.Image()
	}
	scanCandidate := func() binwake.Report {
		if *archive != "" {
			return binwake.ScanArchive(ctx, *archive, *archiveBytes, o)
		}
		return binwake.Scan(ctx, ref, *l, o)
	}
	if *baseline != "" || *baselineLayout != "" {
		a := binwake.Scan(ctx, *baseline, *baselineLayout, o)
		b := scanCandidate()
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
	r := scanCandidate()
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
	} else if *f == "cyclonedx" {
		if err := binwake.WriteCycloneDX(stdout, r); err != nil {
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

