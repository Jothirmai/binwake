package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Retain the last valid pair during a projected Secret update. Never keep
// serving an expired key pair, and signal that a replacement is invalid.
type tlsReloader struct {
	mu        sync.Mutex
	cert, key string
	interval  time.Duration
	last      time.Time
	active    *tls.Certificate
	err       error
}

func (r *tlsReloader) refresh(now time.Time) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == nil || now.Sub(r.last) >= r.interval {
		r.last = now
		c, err := tls.LoadX509KeyPair(r.cert, r.key)
		if err == nil {
			c.Leaf, err = x509.ParseCertificate(c.Certificate[0])
			if err == nil && (now.Before(c.Leaf.NotBefore) || !now.Before(c.Leaf.NotAfter)) {
				err = fmt.Errorf("TLS certificate outside validity period")
			}
		}
		if err == nil {
			r.active = &c
		}
		r.err = err
	}
	if r.active == nil || now.Before(r.active.Leaf.NotBefore) || !now.Before(r.active.Leaf.NotAfter) {
		return nil, fmt.Errorf("no valid TLS certificate")
	}
	return r.active, r.err
}
func (r *tlsReloader) get(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c, err := r.refresh(time.Now())
	if c != nil {
		return c, nil
	}
	return nil, err
}

type admissionStats struct {
	requests, allowed, denied, busy, errors atomic.Uint64
	histMu                                  sync.Mutex
	nanos, completed                        uint64
	buckets                                 [7]uint64
}

var latencyBounds = [...]time.Duration{5 * time.Millisecond, 25 * time.Millisecond, 100 * time.Millisecond, 500 * time.Millisecond, time.Second, 5 * time.Second, 25 * time.Second}

func (s *admissionStats) observe(d time.Duration) {
	s.histMu.Lock()
	defer s.histMu.Unlock()
	s.nanos += uint64(d)
	s.completed++
	for i, b := range latencyBounds {
		if d <= b {
			s.buckets[i]++
		}
	}
}
func (s *admissionStats) write(w io.Writer) {
	for _, v := range []struct {
		name  string
		count uint64
	}{
		{"requests", s.requests.Load()}, {"allowed", s.allowed.Load()}, {"denied", s.denied.Load()}, {"busy", s.busy.Load()}, {"errors", s.errors.Load()},
	} {
		fmt.Fprintf(w, "# TYPE binwake_admission_%s_total counter\nbinwake_admission_%s_total %d\n", v.name, v.name, v.count)
	}
	s.histMu.Lock()
	buckets, completed, nanos := s.buckets, s.completed, s.nanos
	s.histMu.Unlock()
	fmt.Fprintln(w, "# TYPE binwake_admission_duration_seconds histogram")
	for i, b := range latencyBounds {
		fmt.Fprintf(w, "binwake_admission_duration_seconds_bucket{le=\"%g\"} %d\n", b.Seconds(), buckets[i])
	}
	fmt.Fprintf(w, "binwake_admission_duration_seconds_bucket{le=\"+Inf\"} %d\nbinwake_admission_duration_seconds_count %d\nbinwake_admission_duration_seconds_sum %g\n", completed, completed, float64(nanos)/float64(time.Second))
}
