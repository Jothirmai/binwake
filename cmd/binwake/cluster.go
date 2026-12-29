package main

import (
	"binwake/internal/binwake"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func readContextSnapshot(path, keyFile string) ([]json.RawMessage, []byte, error) {
	if path == "" {
		if keyFile != "" {
			return nil, nil, fmt.Errorf("context key requires snapshot")
		}
		return nil, nil, nil
	}
	b, e := readLimited(path, 4<<20)
	if e != nil {
		return nil, nil, e
	}
	if !uniqueJSON(b) {
		return nil, nil, fmt.Errorf("ambiguous context snapshot JSON")
	}
	items, e := binwake.ParseContextObjects(b)
	if e != nil {
		return nil, nil, e
	}
	key, e := contextKey(keyFile)
	return items, key, e
}
func contextKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	b, e := readLimited(path, 32)
	if e != nil || len(b) != 32 {
		return nil, fmt.Errorf("context key requires exactly 32 protected bytes")
	}
	return b, nil
}

type clusterClient struct {
	base       string
	client     *http.Client
	tokenPath  string
	namespaces map[string]bool
}

func newClusterClient(namespaces []string) (*clusterClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if port == "" {
		port = os.Getenv("KUBERNETES_SERVICE_PORT")
	}
	n, e := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, "/\\?#@") || e != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("in-cluster Kubernetes service address unavailable")
	}
	dir := "/var/run/secrets/kubernetes.io/serviceaccount"
	ca, e := readLimited(filepath.Join(dir, "ca.crt"), 256<<10)
	if e != nil {
		return nil, fmt.Errorf("cluster CA unavailable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("invalid cluster CA")
	}
	server := "https://" + net.JoinHostPort(host, port)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, MaxIdleConnsPerHost: 4}, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("Kubernetes API redirect denied") }}
	c := &clusterClient{base: server, client: client, tokenPath: filepath.Join(dir, "token"), namespaces: map[string]bool{}}
	for _, ns := range namespaces {
		if ns == "" || strings.ContainsAny(ns, "/\\?#@%") {
			return nil, fmt.Errorf("invalid context namespace")
		}
		c.namespaces[ns] = true
	}
	return c, nil
}
func (c *clusterClient) get(ctx context.Context, p string) (json.RawMessage, error) {
	token, e := readLimited(c.tokenPath, 64<<10)
	if e != nil {
		return nil, fmt.Errorf("Kubernetes service token unavailable")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.base+p, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	res, e := c.client.Do(req)
	if e != nil {
		return nil, fmt.Errorf("Kubernetes API unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Kubernetes API denied or could not resolve context resource")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		return nil, fmt.Errorf("Kubernetes API body exceeds budget")
	}
	return b, nil
}
func (c *clusterClient) nodePlatform(ctx context.Context, node string) (string, error) {
	if node == "" || strings.ContainsAny(node, "/\\?#@%") {
		return "", fmt.Errorf("invalid node")
	}
	b, e := c.get(ctx, "/api/v1/nodes/"+url.PathEscape(node))
	if e != nil {
		return "", e
	}
	var n struct {
		Kind     string
		Metadata struct {
			Name   string
			Labels map[string]string
		}
		Status struct {
			NodeInfo struct{ Architecture, OperatingSystem string }
		}
	}
	if json.Unmarshal(b, &n) != nil || n.Kind != "Node" || n.Metadata.Name != node || n.Status.NodeInfo.OperatingSystem != "linux" || n.Metadata.Labels["kubernetes.io/os"] != "linux" || n.Metadata.Labels["kubernetes.io/arch"] != n.Status.NodeInfo.Architecture {
		return "", fmt.Errorf("node metadata and actual OS/architecture disagree")
	}
	return "linux/" + n.Status.NodeInfo.Architecture, nil
}
func (c *clusterClient) bind(ctx context.Context, d *binwake.Deployment, key []byte) error {
	refs, e := d.ContextReferences()
	if e != nil {
		return e
	}
	objects := []json.RawMessage{}
	total := 0
	for _, r := range refs {
		if !c.namespaces[r.Namespace] {
			return fmt.Errorf("external context namespace not allowed")
		}
		kind := "configmaps"
		if r.Kind == "Secret" {
			kind = "secrets"
		}
		b, e := c.get(ctx, "/api/v1/namespaces/"+url.PathEscape(r.Namespace)+"/"+kind+"/"+url.PathEscape(r.Name))
		if e != nil {
			return e
		}
		total += len(b)
		if total > 4<<20 {
			return fmt.Errorf("cluster context exceeds byte budget")
		}
		objects = append(objects, b)
	}
	return d.BindContext(objects, key)
}
