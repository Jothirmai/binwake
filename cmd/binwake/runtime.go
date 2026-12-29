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
	Image          string          `json:"image"`
	Digest         string          `json:"digest"`
	Platform       string          `json:"platform"`
	Mode           string          `json:"mode"`
	Execution      string          `json:"execution,omitempty"`
	Status         binwake.Status  `json:"status"`
	ExitCode       *int            `json:"exit_code,omitempty"`
	Message        string          `json:"message"`
	Report         *binwake.Report `json:"report,omitempty"`
	EvidenceKind   string          `json:"evidence_kind,omitempty"`
	ProfileHash    string          `json:"profile_hash,omitempty"`
	StaticStatus   binwake.Status  `json:"static_status,omitempty"`
	ExtendedStatus binwake.Status  `json:"extended_status,omitempty"`
	KernelRelease  string          `json:"kernel_release,omitempty"`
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
	return runRuntimeProfile(ctx, call, image, platform, mode, expected, report, allowCross, nil)
}
func runRuntimeProfile(ctx context.Context, call dockerRunner, image, platform, mode string, expected int, report binwake.Report, allowCross bool, launch *runtimeLaunch) runtimeEvidence {
	e := runtimeEvidence{Image: image, Digest: report.RootDigest, Platform: platform, Mode: mode, Status: binwake.Unknown}
	unknown := func(msg string) runtimeEvidence { e.Message = msg; return e }
	if launch != nil {
		e.EvidenceKind = "isolated-runtime-observation"
		e.StaticStatus = report.Status
		if launch.extended != nil {
			e.ExtendedStatus = launch.extended.Status
		}
		if allowCross {
			return unknown("runtime profiles require native execution")
		}
	}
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
	if launch != nil {
		kernel, err := call(ctx, "info", "--format", "{{.KernelVersion}}")
		if err != nil {
			return unknown("native Docker daemon kernel observation unavailable")
		}
		e.KernelRelease = strings.TrimSpace(string(kernel))
		observed := binwake.TargetProfile{SchemaVersion: 1, Platform: platform, KernelRelease: e.KernelRelease, ObservedAt: time.Now().UTC(), Source: "local-linux-uname"}
		normalized, err := observed.Validate()
		if err != nil || report.TargetKernel != "" && normalized != report.TargetKernel || launch.extended != nil && launch.extended.TargetKernel != "" && normalized != launch.extended.TargetKernel {
			return unknown("daemon kernel cannot establish the declared target profile")
		}
		e.ProfileHash = profileBinding(launch, report, platform, e.KernelRelease, mode, expected)
		if launch.profile.Args != nil {
			raw, err := call(ctx, "image", "inspect", "--format", "{{json .Config.Entrypoint}}", "--", image)
			var entry []string
			if err != nil || json.Unmarshal(raw, &entry) != nil || len(entry) == 0 || entry[0] == "" {
				return unknown("argument replacement requires a verified explicit image entrypoint")
			}
			matched := false
			for _, z := range report.Results {
				if z.Platform == platform && z.Status == binwake.Pass && z.Startup == entry[0] {
					matched = true
				}
			}
			if !matched {
				return unknown("profile entrypoint differs from static startup evidence")
			}
		}
		// Ensure inherited values have not changed since the HMAC binding.
		for k, v := range launch.env {
			if x, ok := os.LookupEnv(k); !ok || x != v {
				return unknown("runtime profile environment changed before execution")
			}
		}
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
	create := []string{"create", "--name", name, "--pull=never", "--platform", platform, "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m", "--cpus=1", "--log-driver=none", "--no-healthcheck=" + fmt.Sprint(mode != "health")}
	if launch != nil {
		for _, k := range launch.profile.Environment {
			create = append(create, "--env", k)
		}
	}
	create = append(create, "--", image)
	if launch != nil {
		create = append(create, launch.profile.Args...)
	}
	_, err = call(ctx, create...)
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
	if e.Status == binwake.Pass && launch == nil {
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
	profile := f.String("profile", "", "explicit isolated runtime test profile JSON")
	profileKey := f.String("profile-key", "", "protected 32-byte HMAC key for inherited environment")
	unresolved := f.String("unresolved-report", "", "optional matching extended static report; confirmed failures are rejected")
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
	var launch *runtimeLaunch
	if *profile != "" {
		if *cross || !matchingImageReport(report, digest, *platform, version, false) {
			fmt.Fprintln(errOut, "runtime profile requires a native, matching passing core static report")
			return 2
		}
		l, err := readRuntimeLaunch(*profile, *profileKey, *timeout)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if *unresolved != "" {
			var deep binwake.Report
			if err = readJSON(*unresolved, &deep); err != nil || !matchingImageReport(deep, digest, *platform, version, true) {
				fmt.Fprintln(errOut, "extended report must match the image/platform and contain no confirmed failure")
				return 2
			}
			l.extended = &deep
		}
		launch = l
	} else if *profileKey != "" || *unresolved != "" {
		fmt.Fprintln(errOut, "profile-key and unresolved-report require --profile")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	e := runRuntimeProfile(ctx, dockerCall, *image, *platform, *mode, *expected, report, *cross, launch)
	if e.Report != nil {
		e.Report.PolicyHash = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(e.Report.PolicyHash+"\x00"+timeout.String())))
	}
	if err := json.NewEncoder(out).Encode(e); err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	return (binwake.Report{Status: e.Status}).ExitCode()
}
