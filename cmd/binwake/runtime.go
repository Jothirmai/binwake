package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"

	"binwake/internal/binwake"
	"github.com/google/go-containerregistry/pkg/name"
)

type runtimeState struct {
	Status    string
	Running   bool
	ExitCode  int
	Error     string
	OOMKilled bool
	Health    *struct{ Status string }
}
type runtimeEvidence struct {
	Image     string          `json:"image"`
	Digest    string          `json:"digest"`
	Platform  string          `json:"platform"`
	Mode      string          `json:"mode"`
	Execution string          `json:"execution,omitempty"`
	Status    binwake.Status  `json:"status"`
	ExitCode  *int            `json:"exit_code,omitempty"`
	Message   string          `json:"message"`
	Report    *binwake.Report `json:"report,omitempty"`
}
type dockerRunner func(context.Context, ...string) ([]byte, error)

func dockerCall(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	// Limit client output and never persist or print application logs.
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	e := cmd.Run()
	return out.b, e
}

type limitedBuffer struct{ b []byte }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := 256<<10 - len(b.b)
	if remaining > 0 {
		b.b = append(b.b, p[:min(remaining, n)]...)
	}
	return n, nil
}

func runNative(ctx context.Context, call dockerRunner, image, platform, mode string, expected int, report binwake.Report) runtimeEvidence {
	return runRuntime(ctx, call, image, platform, mode, expected, report, false)
}

func runRuntime(ctx context.Context, call dockerRunner, image, platform, mode string, expected int, report binwake.Report, allowCross bool) runtimeEvidence {
	e := runtimeEvidence{Image: image, Digest: report.RootDigest, Platform: platform, Mode: mode, Status: binwake.Unknown}
	unknown := func(msg string) runtimeEvidence { e.Message = msg; return e }
	p, err := call(ctx, "info", "--format", "{{.OSType}}/{{.Architecture}}")
	if err != nil {
		return unknown("native Docker daemon unavailable")
	}
	host := strings.TrimSpace(string(p))
	host = strings.ReplaceAll(host, "x86_64", "amd64")
	host = strings.ReplaceAll(host, "aarch64", "arm64")
	e.Execution = "native"
	if host != platform {
		if !allowCross || (host != "linux/amd64" && host != "linux/arm64") {
			return unknown("Docker daemon architecture is not the declared native target")
		}
		e.Execution = "cross-platform"
	}
	p, err = call(ctx, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", "--", image)
	if err != nil || strings.TrimSpace(string(p)) != platform {
		return unknown("digest-pinned native image unavailable locally; pull explicitly before runtime verification")
	}
	p, err = call(ctx, "image", "inspect", "--format", "{{json .RepoDigests}}", "--", image)
	var refs []string
	if err != nil || json.Unmarshal(p, &refs) != nil {
		return unknown("local immutable image identity unavailable")
	}
	matched := false
	for _, r := range refs {
		if strings.HasSuffix(r, "@"+report.RootDigest) {
			matched = true
		}
	}
	if !matched {
		return unknown("local image digest does not match static evidence")
	}
	// Docker automatically creates writable anonymous volumes for image
	// VOLUME declarations even with --read-only. Reject before create.
	p, err = call(ctx, "image", "inspect", "--format", "{{json .Config.Volumes}}", "--", image)
	var volumes map[string]any
	if err != nil || json.Unmarshal(p, &volumes) != nil || len(volumes) > 0 {
		return unknown("image declares writable volumes or volume metadata is unavailable")
	}
	var rnd [16]byte
	if _, err = rand.Read(rnd[:]); err != nil {
		return unknown("runtime identifier unavailable")
	}
	name := fmt.Sprintf("binwake-runtime-%x", rnd)
	// Best-effort cleanup even when the caller cancels or Docker create times out.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = call(cleanup, "rm", "-f", "-v", name)
	}()
	_, err = call(ctx, "create", "--name", name, "--pull=never", "--platform", platform, "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m", "--cpus=1", "--log-driver=none", "--no-healthcheck="+fmt.Sprint(mode != "health"), "--", image)
	if err != nil {
		return unknown("isolated runtime container could not be created")
	}
	// Validate the created container mounts as a second independent guard.
	// A trusted image/daemon may still inject volume or bind configuration.
	p, err = call(ctx, "inspect", "--format", "{{json .Mounts}}", name)
	var mounts []json.RawMessage
	if err != nil || json.Unmarshal(p, &mounts) != nil || len(mounts) > 0 {
		return unknown("runtime container has unexpected mounts")
	}
	_, err = call(ctx, "start", name)
	if err != nil {
		return unknown("container start infrastructure failure")
	}
	for {
		data, err := call(ctx, "inspect", "--format", "{{json .State}}", name)
		var state runtimeState
		if err != nil || json.Unmarshal(data, &state) != nil {
			return unknown("container runtime state unavailable")
		}
		if state.OOMKilled || state.Error != "" {
			return unknown("container could not run under the restricted verification environment")
		}
		if state.Status == "exited" || state.Status == "dead" {
			exit := state.ExitCode
			e.ExitCode = &exit
			if mode == "exit" && exit == expected {
				e.Status = binwake.Pass
				e.Message = "Isolated process returned the declared exit code"
			} else {
				e.Status = binwake.Fail
				e.Message = "Process exited without satisfying the declared runtime check"
			}
			break
		}
		if mode == "health" && state.Running && state.Health != nil && state.Health.Status == "healthy" {
			e.Status = binwake.Pass
			e.Message = "Isolated container reported healthy"
			break
		}
		if mode == "health" && state.Health != nil && state.Health.Status == "unhealthy" {
			e.Status = binwake.Fail
			e.Message = "Container health check reported unhealthy"
			break
		}
		select {
		case <-ctx.Done():
			return unknown("runtime observation timed out")
		case <-time.After(250 * time.Millisecond):
		}
	}
	if e.Status == binwake.Pass {
		if len(report.Checks) == 0 {
			report.Checks = []string{"startup"}
		}
		report.Checks = append(report.Checks, e.Execution+"-runtime-"+mode)
		// Explicitly bind the restricted profile and expectation to the policy.
		// Duration is included by the caller, making this a distinct policy from
		// purely static inspection. No claim is made about a live Kubernetes Pod.
		binding := fmt.Sprintf("binwake-%s-v2\x00%s\x00%s\x00%d", e.Execution, report.PolicyHash, mode, expected)
		report.PolicyHash = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(binding)))
		e.Report = &report
	}
	return e
}
func runtimeCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("runtime", flag.ContinueOnError)
	f.SetOutput(errOut)
	image := f.String("image", "", "locally pulled, immutable trusted image")
	reportFile := f.String("report", "", "passing image-only static report for one platform")
	platform := f.String("platform", "", "native linux/amd64 or linux/arm64")
	mode := f.String("mode", "exit", "exit or health")
	expected := f.Int("expect-exit", 0, "expected exit code (exit mode)")
	timeout := f.Duration("timeout", 30*time.Second, "bounded runtime observation")
	cross := f.Bool("allow-cross-platform", false, "allow explicitly configured cross-platform Docker execution, never count as native evidence")
	trusted := f.Bool("trusted-image", false, "explicitly authorize running trusted image code on the native Docker daemon")
	if f.Parse(args) != nil || f.NArg() != 0 || !*trusted || *timeout <= 0 || *timeout > 10*time.Minute || (*mode != "exit" && *mode != "health") || *expected < 0 || *expected > 255 || (*platform != "linux/amd64" && *platform != "linux/arm64") {
		fmt.Fprintln(errOut, "runtime requires explicit trusted image authorization, native platform and bounded mode")
		return 2
	}
	var report binwake.Report
	if e := readJSON(*reportFile, &report); e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	_, digest, ok := strings.Cut(*image, "@")
	if _, e := name.NewDigest(*image); e != nil {
		fmt.Fprintln(errOut, "invalid immutable image reference")
		return 2
	}
	count := 0
	for _, r := range report.Results {
		if r.Status == binwake.Pass && r.Platform == *platform {
			count++
		} else if r.Status != binwake.Skipped {
			count += 100
		}
	}
	if !ok || len(digest) != 71 || digest != report.RootDigest || report.Status != binwake.Pass || report.ContractHash != "" || report.CommandOverride != "" || report.ToolVersion != version || count != 1 {
		fmt.Fprintln(errOut, "runtime requires matching versioned, passing, digest-bound, single-platform image-only evidence of the default command")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	e := runRuntime(ctx, dockerCall, *image, *platform, *mode, *expected, report, *cross)
	if e.Report != nil {
		e.Report.PolicyHash = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(e.Report.PolicyHash+"\x00"+timeout.String())))
	}
	if err := json.NewEncoder(out).Encode(e); err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	return (binwake.Report{Status: e.Status}).ExitCode()
}
