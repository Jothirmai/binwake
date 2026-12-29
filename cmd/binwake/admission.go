package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"binwake/internal/binwake"
)

func admissionCommand(args []string, out, errOut io.Writer) int {
	f := flag.NewFlagSet("admission", flag.ContinueOnError)
	f.SetOutput(errOut)
	policyFile := f.String("policy", "", "trusted policy JSON")
	keyFile := f.String("key", "", "trusted Ed25519 public key PEM")
	request := f.String("request", "", "local AdmissionReview JSON (offline mode)")
	listen := f.String("listen", ":8443", "HTTPS webhook listen address")
	cert := f.String("tls-cert", "", "server TLS certificate")
	tlsKey := f.String("tls-key", "", "server TLS private key")
	verifyNodes := f.Bool("verify-scheduled-nodes", false, "allow scheduled spec changes only after a trusted Kubernetes API node check")
	contextNamespaces := f.String("context-namespaces", "", "explicit namespaces for live immutable context lookup")
	contextKeyFile := f.String("context-key", "", "protected 32-byte HMAC context key")
	cosignPath := f.String("cosign-path", "", "absolute path to trusted Cosign for keyless admission")
	requestTimeout := f.Duration("request-timeout", 4*time.Second, "verification deadline (1–25s)")
	maxInflight := f.Int("max-inflight", 8, "maximum concurrent admission evaluations (1–64)")
	reload := f.Duration("reload-interval", 5*time.Second, "reload trusted policy/key files without restart")
	fail := func(err error) int { fmt.Fprintln(errOut, err); return 2 }
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return 2
	}
	if *reload < time.Second || *reload > time.Hour || *requestTimeout < time.Second || *requestTimeout > 25*time.Second || *maxInflight < 1 || *maxInflight > 64 {
		return fail(fmt.Errorf("invalid policy reload interval"))
	}
	load := func() (binwake.AdmissionPolicy, ed25519.PublicKey, error) {
		var p binwake.AdmissionPolicy
		if e := readJSON(*policyFile, &p); e != nil {
			return p, nil, e
		}
		var key ed25519.PublicKey
		if *keyFile != "" {
			b, e := readLimited(*keyFile, 16<<10)
			if e != nil {
				return p, nil, e
			}
			key, e = binwake.ParsePublicKey(b)
			if e != nil {
				return p, nil, e
			}
		}
		if p.KeylessIdentity != "" && *cosignPath == "" {
			return p, key, fmt.Errorf("keyless policy requires an explicitly configured Cosign executable")
		}
		return p, key, binwake.ValidateAdmissionPolicy(p, key)
	}
	p, key, e := load()
	if e != nil {
		return fail(e)
	}
	resolvers := binwake.AdmissionResolvers{}
	if *cosignPath != "" {
		resolvers.Keyless, e = keylessResolver(*cosignPath)
		if e != nil {
			return fail(e)
		}
	}
	if *verifyNodes || *contextNamespaces != "" {
		cluster, e := newClusterClient(splitNonempty(*contextNamespaces))
		if e != nil {
			return fail(e)
		}
		if *verifyNodes {
			resolvers.NodePlatform = cluster.nodePlatform
		}
		if *contextNamespaces != "" {
			_, e := contextKey(*contextKeyFile)
			if e != nil {
				return fail(e)
			}
			resolvers.Context = func(ctx context.Context, d *binwake.Deployment) error {
				key, e := contextKey(*contextKeyFile)
				if e != nil {
					return e
				}
				return cluster.bind(ctx, d, key)
			}
		}
	} else if *contextKeyFile != "" {
		return fail(fmt.Errorf("context key requires approved context namespaces"))
	}
	if *request != "" {
		var r binwake.AdmissionReview
		b, e := readLimited(*request, 2<<20)
		if e != nil {
			return fail(e)
		}
		if e = json.Unmarshal(b, &r); e != nil {
			return fail(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), *requestTimeout)
		defer cancel()
		response := binwake.EvaluateAdmissionWithResolvers(ctx, r, p, key, resolvers)
		if e = json.NewEncoder(out).Encode(response); e != nil {
			return fail(e)
		}
		if response.Response.Allowed {
			return 0
		}
		return 1
	}
	if *cert == "" || *tlsKey == "" {
		return fail(fmt.Errorf("HTTPS admission server requires certificate and key"))
	}
	certs := &tlsReloader{cert: *cert, key: *tlsKey, interval: *reload}
	if _, e := certs.refresh(time.Now()); e != nil {
		return fail(e)
	}
	stats := &admissionStats{}
	mux := http.NewServeMux()
	var mu sync.Mutex
	lastLoad := time.Now()
	var policyErr error
	current := func() (binwake.AdmissionPolicy, ed25519.PublicKey, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(lastLoad) >= *reload {
			p, key, policyErr = load()
			lastLoad = time.Now()
		}
		return p, key, policyErr
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if c, _ := certs.refresh(time.Now()); c == nil {
			http.Error(w, "TLS replacement unavailable", 503)
			return
		}
		if _, _, err := current(); err != nil {
			http.Error(w, "policy unavailable", 503)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		stats.write(w)
		c, err := certs.refresh(time.Now())
		healthy := 0
		if c != nil && err == nil {
			healthy = 1
		}
		fmt.Fprintf(w, "# TYPE binwake_admission_tls_reload_ok gauge\nbinwake_admission_tls_reload_ok %d\n", healthy)
	})
	slots := make(chan struct{}, *maxInflight)
	mux.HandleFunc("/validate", func(w http.ResponseWriter, r *http.Request) {
		stats.requests.Add(1)
		start := time.Now()
		defer func() { stats.observe(time.Since(start)) }()
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			stats.busy.Add(1)
			http.Error(w, "admission server busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != "POST" {
			stats.errors.Add(1)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if e != nil {
			stats.errors.Add(1)
			http.Error(w, "invalid admission body", http.StatusBadRequest)
			return
		}
		var review binwake.AdmissionReview
		if e = json.Unmarshal(data, &review); e != nil {
			stats.errors.Add(1)
			http.Error(w, "invalid admission review", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		policy, pub, e := current()
		if e != nil {
			stats.errors.Add(1)
			http.Error(w, "trusted policy unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), *requestTimeout)
		defer cancel()
		response := binwake.EvaluateAdmissionWithResolvers(ctx, review, policy, pub, resolvers)
		if response.Response.Allowed {
			stats.allowed.Add(1)
		} else {
			stats.denied.Add(1)
		}
		_ = json.NewEncoder(w).Encode(response)
	})
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: *requestTimeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.get}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), *requestTimeout+time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if e = server.ListenAndServeTLS("", ""); e != nil && !errors.Is(e, http.ErrServerClosed) {
		return fail(e)
	}
	return 0
}
