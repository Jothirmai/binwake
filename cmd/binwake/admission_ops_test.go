package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTLSRotationAndExpiry(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
	now := time.Now().Truncate(time.Second)
	write := func(serial int64, from, until time.Time) {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fixture"}, NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if e != nil {
			t.Fatal(e)
		}
		k, e := x509.MarshalPKCS8PrivateKey(priv)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(1, now.Add(-time.Hour), now.Add(time.Hour))
	r := tlsReloader{cert: cert, key: key, interval: time.Second}
	if c, e := r.refresh(now); e != nil || c.Leaf.SerialNumber.Int64() != 1 {
		t.Fatal(e)
	}
	if e := os.WriteFile(key, []byte("bad"), 0600); e != nil {
		t.Fatal(e)
	}
	if c, e := r.refresh(now.Add(time.Second)); e == nil || c.Leaf.SerialNumber.Int64() != 1 {
		t.Fatal("lost previous valid certificate or readiness did not fail")
	}
	write(2, now.Add(-time.Hour), now.Add(time.Minute))
	if c, e := r.refresh(now.Add(2 * time.Second)); e != nil || c.Leaf.SerialNumber.Int64() != 2 {
		t.Fatal(e)
	}
	if c, e := r.refresh(now.Add(2 * time.Minute)); c != nil || e == nil {
		t.Fatal("expired TLS certificate served")
	}
}
func TestAdmissionMetrics(t *testing.T) {
	var s admissionStats
	s.requests.Add(1)
	s.allowed.Add(1)
	s.observe(3 * time.Millisecond)
	var b bytes.Buffer
	s.write(&b)
	for _, v := range []string{"binwake_admission_requests_total 1", "binwake_admission_allowed_total 1", "binwake_admission_duration_seconds_count 1", "le=\"0.005\"} 1"} {
		if !strings.Contains(b.String(), v) {
			t.Fatalf("missing %s: %s", v, b.String())
		}
	}
}
