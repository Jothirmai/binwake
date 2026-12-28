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
	fmt.Fprintln(w, "Binwake — native container startup validation\n\nUsage:\n  binwake check [options] IMAGE\n  binwake check [options] --layout DIRECTORY\n  binwake version\n\nOptions go before IMAGE. Exit codes: 0 pass, 1 definite failure, 2 incomplete/usage.")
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
	flags.BoolVar(&o.Dependencies, "dependencies", false, "also inspect bounded ELF shared-library dependency chains")
	flags.StringVar(&o.Command, "command", "", "literal executable override (no shell expansion)")
	f := flags.String("format", "text", "text or json")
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
	if (*l == "" && flags.NArg() != 1) || (*l != "" && flags.NArg() != 0) || (*f != "text" && *f != "json") || *timeout <= 0 || *timeout > time.Hour {
		usage(stderr)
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
	r := binwake.Scan(ctx, ref, *l, o)
	if *f == "json" {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(r); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else {
		textReport(stdout, r)
	}
	return r.ExitCode()
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
