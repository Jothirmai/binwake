package binwake

import (
	"context"
	"fmt"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"sync"
)

type layerCacheEntry struct {
	entries             []layerEntry
	raw, metadata, cost int64
}
type LayerCache struct {
	mu           sync.Mutex
	entries      map[string]layerCacheEntry
	max, used    int64
	hits, misses int64
}

// Cache reuses verified immutable layer facts only inside this process.
// No untrusted persisted metadata is accepted. Saturation bypasses caching.
func NewLayerCache(maxBytes int64) *LayerCache {
	if maxBytes < 0 || maxBytes > 256<<20 {
		maxBytes = 64 << 20
	}
	return &LayerCache{max: maxBytes, entries: map[string]layerCacheEntry{}}
}
func (c *LayerCache) Stats() (int64, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}
func (c *LayerCache) read(ctx context.Context, img v1.Image, desc v1.Descriptor, diff v1.Hash, maxRaw int64, maxEntries int, meta *int64, o Options) ([]layerEntry, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	key := fmt.Sprintf("%s/%d/%s/%s/%t/%t/%t/%t/%t/%t", desc.Digest, desc.Size, desc.MediaType, diff, o.Dependencies, o.ShellDelegation, o.ShellAnalysis, o.ABI, o.Scope != "", o.hashAllFiles())
	c.mu.Lock()
	x, ok := c.entries[key]
	if ok {
		c.hits++
	} else {
		c.misses++
	}
	c.mu.Unlock()
	if ok {
		if x.raw > maxRaw || len(x.entries) > maxEntries || meta != nil && x.metadata > *meta {
			return nil, 0, fmt.Errorf("verified cached layer exceeds current inspection budget")
		}
		if meta != nil {
			*meta -= x.metadata
		}
		return x.entries, x.raw, nil
	}
	before := int64(0)
	if meta != nil {
		before = *meta
	}
	var entries []layerEntry
	var raw int64
	var e error
	if o.DiskCache != nil {
		entries, raw, e = o.DiskCache.read(ctx, img, desc, diff, maxRaw, maxEntries, meta, o)
	} else {
		var layer v1.Layer
		layer, e = img.LayerByDigest(desc.Digest)
		if e == nil {
			entries, raw, e = readLayer(ctx, layer, desc, diff, maxRaw, maxEntries, meta, o.Dependencies, o.ShellDelegation, o)
		}
	}
	if e != nil {
		return nil, 0, e
	}
	metadata := int64(0)
	if meta != nil {
		metadata = before - *meta
	}
	cost := metadata + int64(len(entries))*512
	for _, entry := range entries {
		cost += int64(len(entry.name))
		if entry.n != nil {
			cost += int64(len(entry.n.link) + len(entry.n.sha) + len(entry.n.exe.problem) + len(entry.n.exe.interpreter) + len(entry.n.exe.argument))
		}
	}
	c.mu.Lock()
	if _, already := c.entries[key]; !already && cost <= c.max-c.used {
		c.entries[key] = layerCacheEntry{entries, raw, metadata, cost}
		c.used += cost
	}
	c.mu.Unlock()
	return entries, raw, nil
}
