package filternetdiag

import (
	"testing"
	"time"
)

func TestCacheSaveReloadExpiryAndClear(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	c := NewCache(dir)
	c.Put(CacheEntry{
		Fingerprint: "abc123",
		Region:      "ir",
		StoredAt:    now,
		IsPartial:   true,
		Summary:     ParsedSummary{Score: 42, Severity: "HIGH", Region: "ir"},
	})

	reloaded := NewCache(dir)
	hit, ok := reloaded.Get("abc123", "ir", now.Add(5*time.Minute))
	if !ok {
		t.Fatal("expected cache hit within partial TTL")
	}
	if !hit.Summary.Cached || hit.Summary.Score != 42 {
		t.Fatalf("unexpected hit: %+v", hit.Summary)
	}
	if _, ok := reloaded.Get("different-fp", "ir", now.Add(time.Minute)); ok {
		t.Fatal("expected cache miss on different fingerprint")
	}
	if _, ok := reloaded.Get("abc123", "ir", now.Add(PartialScanCacheTTL+time.Second)); ok {
		t.Fatal("expected cache miss after partial TTL")
	}

	// Full scan lasts 30m and takes priority when querying any region.
	reloaded.Put(CacheEntry{
		Fingerprint: "abc123",
		Region:      "global",
		StoredAt:    now.Add(-5 * time.Minute),
		IsPartial:   false,
		Summary:     ParsedSummary{Score: 80, Severity: "MODERATE", Region: "global"},
	})
	best, ok := reloaded.Get("abc123", "", now.Add(2*time.Minute))
	if !ok || best.Region != "global" {
		t.Fatalf("expected full scan preferred, got ok=%v region=%v", ok, best)
	}

	reloaded.Clear()
	if _, ok := NewCache(dir).Get("abc123", "", now); ok {
		t.Fatal("expected cache miss after Clear()")
	}
}
