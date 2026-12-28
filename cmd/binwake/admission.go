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
	reload := f.Duration("reload-interval", 5*time.Second, "reload trusted policy/key files without restart")
	fail := func(err error) int { fmt.Fprintln(errOut, err); return 2 }
	if e := f.Parse(args); e != nil || f.NArg() != 0 {
		return 2
	}
	if *reload < time.Second || *reload > time.Hour {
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
		return p, key, binwake.ValidateAdmissionPolicy(p, key)
	}
	p, key, e := load()
	if e != nil {
		return fail(e)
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
		response := binwake.EvaluateAdmission(r, p, key)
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
		if _, _, err := current(); err != nil {
			http.Error(w, "policy unavailable", 503)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	slots := make(chan struct{}, 8)
	mux.HandleFunc("/validate", func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "admission server busy", http.StatusServiceUnavailable)
			return
		}
		if r.Method != "POST" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if e != nil {
			http.Error(w, "invalid admission body", http.StatusBadRequest)
			return
		}
		var review binwake.AdmissionReview
		if e = json.Unmarshal(data, &review); e != nil {
			http.Error(w, "invalid admission review", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		policy, pub, e := current()
		if e != nil {
			http.Error(w, "trusted policy unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		_ = json.NewEncoder(w).Encode(binwake.EvaluateAdmissionContext(ctx, review, policy, pub))
	})
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if e = server.ListenAndServeTLS(*cert, *tlsKey); e != nil && !errors.Is(e, http.ErrServerClosed) {
		return fail(e)
	}
	return 0
}
