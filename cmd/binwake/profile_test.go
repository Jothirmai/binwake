package main

import (
	"binwake/internal/binwake"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfileRuntimeDoesNotPromoteStatic(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	r := binwake.Report{SchemaVersion: 1, RootDigest: digest, PolicyHash: digest, Status: binwake.Pass, ToolVersion: "test", Results: []binwake.Result{{Platform: "linux/amd64", Status: binwake.Pass, Startup: "/wrapper"}}}
	deep := r
	deep.Status = binwake.Unknown
	deep.Results = []binwake.Result{{Platform: "linux/amd64", Status: binwake.Unknown}}
	dir := t.TempDir()
	p := filepath.Join(dir, "p.json")
	key := filepath.Join(dir, "key")
	t.Setenv("BINWAKE_TEST_TOKEN", "private-example")
	if e := os.WriteFile(p, []byte(`{"schema_version":1,"args":["--version"],"environment":["BINWAKE_TEST_TOKEN"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(key, []byte(strings.Repeat("k", 32)), 0600); e != nil {
		t.Fatal(e)
	}
	l, e := readRuntimeLaunch(p, key, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	l.extended = &deep
	if !matchingImageReport(deep, digest, "linux/amd64", "test", true) {
		t.Fatal("deep unknown rejected")
	}
	deep.Status = binwake.Fail
	if matchingImageReport(deep, digest, "linux/amd64", "test", true) {
		t.Fatal("failed report accepted")
	}
	deep.Status = binwake.Unknown
	created := false
	call := func(_ context.Context, a ...string) ([]byte, error) {
		s := strings.Join(a, " ")
		switch a[0] {
		case "info":
			if strings.Contains(s, "KernelVersion") {
				return []byte("6.8.0-test"), nil
			}
			return []byte("linux/amd64"), nil
		case "image":
			if strings.Contains(s, "RepoDigests") {
				return []byte(`["registry.invalid/image@` + digest + `"]`), nil
			}
			if strings.Contains(s, "Config.Volumes") {
				return []byte("null"), nil
			}
			if strings.Contains(s, "Config.Entrypoint") {
				return []byte(`["/wrapper"]`), nil
			}
			return []byte("linux/amd64"), nil
		case "create":
			if strings.Contains(s, "private-example") || !strings.Contains(s, "--env BINWAKE_TEST_TOKEN") || !strings.HasSuffix(s, "--version") {
				t.Fatal("profile launch lost arguments or exposed secret")
			}
			created = true
			return nil, nil
		case "inspect":
			if strings.Contains(s, ".Mounts") {
				return []byte("[]"), nil
			}
			return []byte(`{"Status":"exited","ExitCode":0}`), nil
		case "start", "rm":
			return nil, nil
		}
		return nil, fmt.Errorf("unknown command")
	}
	result := runRuntimeProfile(context.Background(), call, "registry.invalid/image@"+digest, "linux/amd64", "exit", 0, r, false, l)
	b, _ := json.Marshal(result)
	if !created || result.Status != binwake.Pass || result.Report != nil || result.ExtendedStatus != binwake.Unknown || !strings.HasPrefix(result.ProfileHash, "hmac-sha256:") || strings.Contains(string(b), "private-example") {
		t.Fatalf("unsafe evidence: %s", b)
	}
	oldHash := result.ProfileHash
	t.Setenv("BINWAKE_TEST_TOKEN", "changed")
	result = runRuntimeProfile(context.Background(), call, "registry.invalid/image@"+digest, "linux/amd64", "exit", 0, r, false, l)
	if result.Status != binwake.Unknown || result.Report != nil || oldHash == "" {
		t.Fatal("changed env accepted")
	}
}
func TestObserveExactDeployment(t *testing.T) {
	root := "sha256:" + strings.Repeat("a", 64)
	child := "sha256:" + strings.Repeat("b", 64)
	unscheduled := fmt.Sprintf(`{"kind":"Pod","metadata":{"namespace":"test","name":"p"},"spec":{"containers":[{"name":"app","image":"registry.invalid/x@%s"}],"nodeSelector":{"kubernetes.io/arch":"amd64"}}}`, root)
	dep, e := binwake.ParseDeployment([]byte(unscheduled), "app")
	if e != nil {
		t.Fatal(e)
	}
	r := binwake.Report{SchemaVersion: 1, ToolVersion: "test", RootDigest: root, PolicyHash: root, ContractHash: dep.Hash, Status: binwake.Unknown, Results: []binwake.Result{{Platform: "linux/amd64", Digest: child, Status: binwake.Unknown}}}
	pod := fmt.Sprintf(`{"kind":"Pod","metadata":{"namespace":"test","name":"p","uid":"puid","resourceVersion":"3"},"spec":{"nodeName":"node","containers":[{"name":"app","image":"registry.invalid/x@%s"}],"nodeSelector":{"kubernetes.io/arch":"amd64"}},"status":{"phase":"Succeeded","containerStatuses":[{"name":"app","imageID":"registry.invalid/x@%s","containerID":"containerd://abc","restartCount":0,"state":{"terminated":{"exitCode":0,"reason":"Completed","startedAt":"2026-01-01T00:00:00Z","finishedAt":"2026-01-01T00:00:01Z"}}}]}}`, root, child)
	node := `{"kind":"Node","metadata":{"name":"node","uid":"nuid","resourceVersion":"4","labels":{"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"}},"status":{"nodeInfo":{"architecture":"amd64","operatingSystem":"linux","kernelVersion":"6.8.0-test"}}}`
	got := observeDeployment([]byte(pod), []byte(node), r, "app", "exit", 0, "test")
	if got.Status != binwake.Pass || got.StaticStatus != binwake.Unknown {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []string{strings.Replace(pod, child, root, 1), strings.Replace(pod, `"restartCount":0`, `"restartCount":1`, 1), strings.Replace(pod, `"nodeName":"node"`, `"nodeName":"other"`, 1), strings.Replace(pod, `"name":"app","image":`, `"name":"app","args":["changed"],"image":`, 1)} {
		if o := observeDeployment([]byte(bad), []byte(node), r, "app", "exit", 0, "test"); o.Status != binwake.Unknown {
			t.Fatalf("accepted changed snapshot: %+v", o)
		}
	}
}

func TestCheckDeploymentUsesDeclaredImage(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pod.json")
	if e := os.WriteFile(p, []byte(`{"kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"app","image":"invalid reference"}]}}`), 0600); e != nil {
		t.Fatal(e)
	}
	var out, errOut bytes.Buffer
	rc := run([]string{"check", "--deployment", p, "--container", "app", "--format", "json"}, &out, &errOut)
	var report binwake.Report
	if rc != 2 || json.Unmarshal(out.Bytes(), &report) != nil || report.Image != "invalid reference" {
		t.Fatalf("deployment image not selected: rc=%d out=%s err=%s", rc, out.String(), errOut.String())
	}
}
