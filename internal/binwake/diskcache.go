package binwake

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"golang.org/x/sys/unix"
)

// PersistentCache stores only compressed content-addressed bytes. Every hit is
// reparsed and checked against the manifest digest, size and DiffID. A cache
// under attacker control can cause an incomplete scan, never a trusted PASS.
type PersistentCache struct {
	root         *os.Root
	max          int64
	mu           sync.Mutex
	hits, misses int64
}

func NewPersistentCache(dir string, max int64) (*PersistentCache, error) {
	if dir == "" || max <= 0 || max > 64<<30 {
		return nil, fmt.Errorf("invalid persistent cache directory or budget")
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("cache directory must be a private non-symlink directory")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, e
	}
	return &PersistentCache{root: root, max: max}, nil
}
func (c *PersistentCache) Close() error { return c.root.Close() }
func (c *PersistentCache) Stats() (int64, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}
func (c *PersistentCache) stats(hit bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if hit {
		c.hits++
	} else {
		c.misses++
	}
}

type compressedLayer struct {
	v1.Layer
	open func() (io.ReadCloser, error)
}

func (l compressedLayer) Compressed() (io.ReadCloser, error) { return l.open() }

type teeCloser struct {
	io.Reader
	closer io.Closer
}

func (t teeCloser) Close() error { return t.closer.Close() }

func (c *PersistentCache) read(ctx context.Context, img v1.Image, desc v1.Descriptor, diff v1.Hash, maxRaw int64, maxEntries int, meta *int64, o Options) ([]layerEntry, int64, error) {
	if !validDigest(desc.Digest.String()) {
		return nil, 0, fmt.Errorf("invalid cache digest")
	}
	name := desc.Digest.Hex
	// Fail closed on tampered content. Never consume cache-supplied metadata.
	if f, e := c.root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0); e == nil {
		st, err := f.Stat()
		if err == nil && st.Mode().IsRegular() && st.Size() == desc.Size {
			c.stats(true)
			r, n, e := readLayer(ctx, compressedLayer{open: func() (io.ReadCloser, error) { return f, nil }}, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
			if e != nil {
				_ = c.root.Remove(name)
			}
			return r, n, e
		}
		_ = f.Close()
	}
	c.stats(false)
	l, e := img.LayerByDigest(desc.Digest)
	if e != nil {
		return nil, 0, e
	}
	// Serialize cross-process cache writes using a rooted lock file. Use
	// nonblocking locks: a busy cache never blocks correctness or inspection.
	lock, e := c.root.OpenFile(".lock", os.O_CREATE|os.O_RDWR|unix.O_NONBLOCK, 0600)
	if e != nil {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	defer lock.Close()
	if st, e := lock.Stat(); e != nil || !st.Mode().IsRegular() {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	// Existing files are never trusted; capacity checks count all cache files.
	df, e := c.root.Open(".")
	if e != nil {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	entries, e := df.ReadDir(10001)
	_ = df.Close()
	if e != nil && e != io.EOF || len(entries) > 10000 {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	used := int64(0)
	for _, entry := range entries {
		if len(entry.Name()) == 64 || strings.HasPrefix(entry.Name(), ".tmp-") {
			st, e := entry.Info()
			if e == nil && st.Mode().IsRegular() {
				if st.Size() > c.max-used {
					used = c.max
					break
				}
				used += st.Size()
			}
		}
	}
	if desc.Size < 0 || desc.Size > c.max-used {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return nil, 0, e
	}
	temp := fmt.Sprintf(".tmp-%x", random)
	f, e := c.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return readLayer(ctx, l, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	}
	defer c.root.Remove(temp)
	defer f.Close()
	// Do not let a cache write failure masquerade as a successful cache hit.
	wrap := compressedLayer{Layer: l, open: func() (io.ReadCloser, error) {
		src, e := l.Compressed()
		if e != nil {
			return nil, e
		}
		return teeCloser{io.TeeReader(src, f), src}, nil
	}}
	r, n, e := readLayer(ctx, wrap, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
	if e != nil {
		return nil, 0, e
	}
	if e = f.Sync(); e == nil {
		e = f.Close()
		if e == nil {
			_ = c.root.Rename(temp, name)
		}
	}
	return r, n, nil
}
