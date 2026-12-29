package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"binwake/internal/binwake"
)

func proofFixture(t *testing.T, sameConfig bool) (manifestProof, string, string) {
	t.Helper()
	marshal := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	config := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	if sameConfig {
		other = config
	}
	leaf := func(c, layer string) []byte {
		return marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": c, "size": 123}, "layers": []any{map[string]any{"digest": "sha256:" + strings.Repeat(layer, 64), "size": 1, "mediaType": "application/vnd.oci.image.layer.v1.tar"}}})
	}
	a, b := leaf(config, "c"), leaf(other, "d")
	child, otherChild := manifestSHA(a), manifestSHA(b)
	index := marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": child, "size": len(a)}, map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": otherChild, "size": len(b)}}})
	root := manifestSHA(index)
	return manifestProof{1, root, map[string][]byte{root: index, child: a, otherChild: b}}, child, config
}

func TestManifestProofUniqueConfig(t *testing.T) {
	p, child, config := proofFixture(t, false)
	b, _ := json.Marshal(p)
	if !verifyManifestGraph(b, p.Root, child, config) {
		t.Fatal("valid proof rejected")
	}
	if verifyManifestGraph(b, p.Root, child, "sha256:"+strings.Repeat("f", 64)) {
		t.Fatal("wrong config accepted")
	}
	for d := range p.Manifests {
		if d != p.Root && d != child {
			delete(p.Manifests, d)
		}
	}
	b, _ = json.Marshal(p)
	if verifyManifestGraph(b, p.Root, child, config) {
		t.Fatal("missing sibling accepted")
	}
	p, child, config = proofFixture(t, true)
	b, _ = json.Marshal(p)
	if verifyManifestGraph(b, p.Root, child, config) {
		t.Fatal("ambiguous identical config accepted")
	}
	p, child, config = proofFixture(t, false)
	p.Manifests[child] = append(p.Manifests[child], byte(' '))
	b, _ = json.Marshal(p)
	if verifyManifestGraph(b, p.Root, child, config) {
		t.Fatal("tampered manifest accepted")
	}
}

func TestRuntimeIdentityAdapters(t *testing.T) {
	p, child, config := proofFixture(t, false)
	proof, _ := json.Marshal(p)
	r := &binwake.Result{Digest: child, ConfigDigest: config}
	start := time.Unix(1767225600, 0).UTC()
	finish := start.Add(time.Second)
	exit := 0
	var a observedContainer
	a.ImageID = "example.invalid/x@" + p.Root
	a.State.Terminated = &struct {
		ExitCode              *int
		Reason                string
		StartedAt, FinishedAt time.Time
	}{&exit, "Completed", start, finish}
	labels := map[string]string{"io.kubernetes.pod.uid": "uid", "io.kubernetes.pod.name": "pod", "io.kubernetes.pod.namespace": "ns", "io.kubernetes.container.name": "app"}
	for _, kind := range []string{"containerd", "cri-o", "docker"} {
		t.Run(kind, func(t *testing.T) {
			a.ContainerID = kind + "://container-id"
			var runtime any
			if kind == "docker" {
				runtime = []any{map[string]any{"Id": "container-id", "Image": config, "Config": map[string]any{"Image": a.ImageID, "Labels": labels}, "State": map[string]any{"Running": false, "Status": "exited", "StartedAt": start, "FinishedAt": finish, "ExitCode": 0}}}
			} else {
				runtime = map[string]any{"status": map[string]any{"id": "container-id", "imageRef": a.ImageID, "imageId": config, "image": map[string]any{"image": config}, "labels": labels, "state": "CONTAINER_EXITED", "startedAt": fmt.Sprint(start.UnixNano()), "finishedAt": fmt.Sprint(finish.UnixNano()), "exitCode": 0}}
			}
			data, _ := json.Marshal(runtime)
			in := observationInputs{runtime: data, manifest: proof, runtimeKind: kind}
			if !verifyRuntimeIdentity(in, &a, "uid", "ns", "pod", "app", "linux/amd64", p.Root, r) {
				t.Fatalf("valid %s proof rejected", kind)
			}
			for _, pair := range [][2]string{{"container-id", "wrong-id"}, {config, p.Root}, {"uid", "wrong-uid"}, {"exited", "dead"}, {"CONTAINER_EXITED", "CONTAINER_RUNNING"}} {
				if !bytes.Contains(data, []byte(pair[0])) {
					continue
				}
				bad := in
				bad.runtime = bytes.ReplaceAll(data, []byte(pair[0]), []byte(pair[1]))
				if verifyRuntimeIdentity(bad, &a, "uid", "ns", "pod", "app", "linux/amd64", p.Root, r) {
					t.Fatalf("accepted mutation: %s", pair[0])
				}
			}
		})
	}
}

func TestObserveRebindsImmutableContextAndScratch(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	spec := fmt.Sprintf(`{"kind":"Pod","metadata":{"name":"p","namespace":"ns"},"spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"name":"app","image":"example.invalid/x@%s","envFrom":[{"secretRef":{"name":"config"}}],"volumeMounts":[{"name":"scratch","mountPath":"/work"}]}],"volumes":[{"name":"scratch","emptyDir":{}}]}}`, digest)
	secret := json.RawMessage(`{"kind":"Secret","metadata":{"name":"config","namespace":"ns","uid":"secret-uid"},"immutable":true,"data":{"TOKEN":"dGVzdC1vbmx5"}}`)
	key := bytes.Repeat([]byte{7}, 32)
	d, e := binwake.ParseDeployment([]byte(spec), "app")
	if e != nil {
		t.Fatal(e)
	}
	if e = d.BindContext([]json.RawMessage{secret}, key); e != nil {
		t.Fatal(e)
	}
	r := binwake.Report{SchemaVersion: 1, ToolVersion: "v", RootDigest: digest, PolicyHash: digest, ContractHash: d.Hash, Status: binwake.Unknown, Checks: []string{"external-context"}, Results: []binwake.Result{{Platform: "linux/amd64", Digest: digest, Status: binwake.Unknown}}}
	pod := strings.Replace(spec, `"namespace":"ns"`, `"namespace":"ns","uid":"puid","resourceVersion":"1"`, 1)
	pod = strings.Replace(pod, `"spec":{`, `"spec":{"nodeName":"n",`, 1)
	pod = pod[:len(pod)-1] + fmt.Sprintf(`,"status":{"phase":"Succeeded","containerStatuses":[{"name":"app","imageID":"example.invalid/x@%s","containerID":"containerd://id","state":{"terminated":{"exitCode":0,"reason":"Completed","startedAt":"2026-01-01T00:00:00Z","finishedAt":"2026-01-01T00:00:01Z"}}}]}}`, digest)
	node := []byte(`{"kind":"Node","metadata":{"name":"n","uid":"nid","resourceVersion":"2","labels":{"kubernetes.io/os":"linux","kubernetes.io/arch":"amd64"}},"status":{"nodeInfo":{"architecture":"amd64","operatingSystem":"linux","kernelVersion":"6.8.0"}}}`)
	in := observationInputs{objects: []json.RawMessage{secret}, contextKey: key}
	got := observeDeploymentWithEvidence([]byte(pod), node, r, "app", "exit", 0, "v", in)
	if got.Status != binwake.Pass || got.ContextBinding != "immutable-resources-rebound" || got.StaticStatus != binwake.Unknown {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []observationInputs{{}, {objects: in.objects, contextKey: bytes.Repeat([]byte{8}, 32)}, {objects: []json.RawMessage{json.RawMessage(strings.Replace(string(secret), "secret-uid", "other-uid", 1))}, contextKey: key}, {objects: []json.RawMessage{json.RawMessage(strings.Replace(string(secret), `"immutable":true`, `"immutable":false`, 1))}, contextKey: key}} {
		o := observeDeploymentWithEvidence([]byte(pod), node, r, "app", "exit", 0, "v", bad)
		if o.Status != binwake.Unknown {
			t.Fatalf("invalid context accepted: %+v", o)
		}
	}
}
