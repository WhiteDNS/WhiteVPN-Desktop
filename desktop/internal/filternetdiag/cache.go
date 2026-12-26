package filternetdiag

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	FullScanCacheTTL    = 30 * time.Minute
	PartialScanCacheTTL = 10 * time.Minute
)

type CacheEntry struct {
	Fingerprint string        `json:"fingerprint"`
	Region      string        `json:"region"`
	StoredAt    time.Time     `json:"storedAt"`
	IsPartial   bool          `json:"isPartial"`
	Summary     ParsedSummary `json:"summary"`
}

type Cache struct {
	mu      sync.Mutex
	path    string
	entries map[string]CacheEntry
}

func NewCache(configDir string) *Cache {
	c := &Cache{
		path:    filepath.Join(configDir, "filternet_cache.json"),
		entries: map[string]CacheEntry{},
	}
	c.loadLocked()
	return c
}

func cacheKey(fingerprint, region string) string {
	return fingerprint + "|" + region
}

func (c *Cache) Get(fingerprint, region string, now time.Time) (*CacheEntry, bool) {
	if c == nil || fingerprint == "" || fingerprint == "unknown" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if region != "" {
		entry, ok := c.entries[cacheKey(fingerprint, NormalizeRegionID(region))]
		if ok && entryValid(entry, now) {
			cp := entry
			cp.Summary.Cached = true
			return &cp, true
		}
		return nil, false
	}

	var best *CacheEntry
	for _, entry := range c.entries {
		if entry.Fingerprint != fingerprint || !entryValid(entry, now) {
			continue
		}
		if best == nil || (!entry.IsPartial && best.IsPartial) || (entry.IsPartial == best.IsPartial && entry.StoredAt.After(best.StoredAt)) {
			cp := entry
			best = &cp
		}
	}
	if best == nil {
		return nil, false
	}
	best.Summary.Cached = true
	return best, true
}

func (c *Cache) Put(entry CacheEntry) {
	if c == nil || entry.Fingerprint == "" || entry.Fingerprint == "unknown" {
		return
	}
	if entry.StoredAt.IsZero() {
		entry.StoredAt = time.Now().UTC()
	}
	entry.Region = NormalizeRegionID(entry.Region)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[cacheKey(entry.Fingerprint, entry.Region)] = entry
	c.saveLocked()
}

func (c *Cache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = map[string]CacheEntry{}
	if c.path != "" {
		_ = os.Remove(c.path)
	}
}

func entryValid(entry CacheEntry, now time.Time) bool {
	ttl := FullScanCacheTTL
	if entry.IsPartial {
		ttl = PartialScanCacheTTL
	}
	return !now.Before(entry.StoredAt) && now.Sub(entry.StoredAt) <= ttl
}

func (c *Cache) loadLocked() {
	if c.path == "" {
		return
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return
	}
	var entries map[string]CacheEntry
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return
	}
	c.entries = entries
}

func (c *Cache) saveLocked() {
	if c.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(c.path), 0o755)
	raw, err := json.MarshalIndent(c.entries, "", "  ")
	if err != nil {
		return
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, c.path)
}
