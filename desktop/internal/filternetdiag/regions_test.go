package filternetdiag

import (
	"testing"

	"github.com/v7lthronyx1/filternet/pkg/filternet"
)

func TestAvailableRegionsLoadCleanly(t *testing.T) {
	regions := AvailableRegions()
	if len(regions) != 8 {
		t.Fatalf("expected 8 regions, got %d", len(regions))
	}
	for _, r := range regions {
		data, resolved, err := LoadRegionJSON(r.ID)
		if err != nil {
			t.Fatalf("LoadRegionJSON(%q) failed: %v", r.ID, err)
		}
		if resolved != r.ID {
			t.Fatalf("LoadRegionJSON(%q) resolved to %q", r.ID, resolved)
		}
		if _, err := filternet.ParseRegionConfig(data); err != nil {
			t.Fatalf("ParseRegionConfig(%q) failed: %v", r.ID, err)
		}
	}
}

func TestNormalizeRegionIDFallback(t *testing.T) {
	if got := NormalizeRegionID("unknown-xyz"); got != "ir" {
		t.Fatalf("expected fallback ir, got %q", got)
	}
	if got := NormalizeRegionID("  GLOBAL "); got != "global" {
		t.Fatalf("expected global, got %q", got)
	}
}
