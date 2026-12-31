package binwake

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGPUDriverVersions(t *testing.T) {
	for _, tc := range []struct {
		actual, minimum string
		want            bool
	}{
		{"550.54.14", "535.104.05", true},
		{"535.104.05", "535.104.5", true},
		{"535.99.99", "535.104.05", false},
		{"535.104", "535.104.1", false},
	} {
		a, err := gpuVersion(tc.actual)
		if err != nil {
			t.Fatal(err)
		}
		b, err := gpuVersion(tc.minimum)
		if err != nil || gpuDriverMeets(a, b) != tc.want {
			t.Fatalf("driver policy %v: %v", tc, err)
		}
	}
	for _, v := range []string{"", "550", "550.x", "550.-1", "550.54.14.0", "550.54\n"} {
		if _, err := gpuVersion(v); err == nil {
			t.Fatalf("invalid driver version accepted: %q", v)
		}
	}
}

func TestGPUContractEvidence(t *testing.T) {
	dir := t.TempDir()
	content := []byte("fixture evidence; ELF is examined only during projection")
	if err := os.WriteFile(filepath.Join(dir, "driver"), content, 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	base := gpuContract{SchemaVersion: 1, RootDigest: shaBytes([]byte("root")),
		ImageDigest: shaBytes([]byte("image")), Platform: "linux/amd64",
		NodeID: "node-one", ObservedAt: now, DriverVersion: "550.54.14", Complete: true,
		Mounts: []gpuMount{{Destination: "/lib/libcuda.so.1", File: "driver",
			SHA256: shaBytes(content), ReadOnly: true}}}
	parse := func(g gpuContract) (*gpuContract, error) {
		data, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		return parseGPUContract(data, dir, "node-one", now, time.Hour)
	}
	g, err := parse(base)
	if err != nil || !validDigest(g.hash) {
		t.Fatalf("valid contract: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*gpuContract)
	}{
		{"node", func(c *gpuContract) { c.NodeID = "node-two" }},
		{"stale", func(c *gpuContract) { c.ObservedAt = now.Add(-2 * time.Hour) }},
		{"future", func(c *gpuContract) { c.ObservedAt = now.Add(time.Second) }},
		{"incomplete", func(c *gpuContract) { c.Complete = false }},
		{"tampered", func(c *gpuContract) { c.Mounts[0].SHA256 = shaBytes([]byte("other")) }},
		{"traversal", func(c *gpuContract) { c.Mounts[0].File = "../driver" }},
		{"duplicate", func(c *gpuContract) { c.Mounts = append(c.Mounts, c.Mounts[0]) }},
		{"noncuda", func(c *gpuContract) { c.Mounts[0].Destination = "/lib/libnvidia-ml.so.1" }},
		{"writable", func(c *gpuContract) { c.Mounts[0].ReadOnly = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Mounts = append([]gpuMount(nil), base.Mounts...)
			tc.edit(&c)
			if _, err := parse(c); err == nil {
				t.Fatalf("invalid evidence accepted")
			}
		})
	}
	if err := os.Symlink("driver", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	base.Mounts[0].File = "alias"
	if _, err := parse(base); err == nil {
		t.Fatal("symlink evidence accepted")
	}
}

func TestGPUSelectionDoesNotAcceptAmbiguousChild(t *testing.T) {
	g := &gpuContract{RootDigest: shaBytes([]byte("root")), ImageDigest: shaBytes([]byte("img")), Platform: "linux/amd64"}
	match := Result{Digest: g.ImageDigest, Platform: g.Platform, Status: Pass}
	report := Report{RootDigest: g.RootDigest, Results: []Result{match, {Status: Skipped, Platform: "linux/arm64"}}}
	if gpuSelectedResult(report, g) == nil {
		t.Fatal("selected native child not identified")
	}
	report.Results = append(report.Results, match)
	if gpuSelectedResult(report, g) != nil {
		t.Fatal("ambiguous child accepted")
	}
}
