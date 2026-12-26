package filternetdiag

import (
	"testing"

	"github.com/v7lthronyx1/filternet/pkg/filternet"
)

func TestParseReportExactSeveritiesAndCloudflareHTTPCode(t *testing.T) {
	rep := &filternet.Report{
		Version: "2.5.1",
		Region:  "ir",
		HTTPSStatus: filternet.HTTPFetchResult{
			OK:       true,
			HTTPCode: 204,
		},
		Protocols: filternet.ProtocolSuite{
			DoT1111: filternet.DoTCheckResult{TLSOK: true},
		},
		Summary: filternet.DiagnosisSummary{
			HealthScore:        20,
			CensorshipSeverity: "EXTREME",
			RootCauseVerdict:   "ISP_CORE_FILTERING_CONFIRMED",
			WorkingBareIPDoH:   []string{"https://9.9.9.9/dns-query"},
			DPIFingerprint:     []string{"SNI_RESET_INJECTION"},
			SNIResetConfirmed:  true,
			DNSSpoofed:         true,
		},
	}

	parsed := ParseReport(rep, "ir", "fp1", false, false, false)
	if parsed.Severity != "EXTREME" {
		t.Fatalf("expected EXTREME severity preserved, got %q", parsed.Severity)
	}
	if !parsed.CloudflareReachable || parsed.CloudflareHTTPCode != 204 {
		t.Fatalf("expected Cloudflare HTTPCode 204 reachable, got reachable=%v code=%d", parsed.CloudflareReachable, parsed.CloudflareHTTPCode)
	}
	if len(parsed.WorkingDoT) != 1 || parsed.WorkingDoT[0] != "tls://1.1.1.1:853" {
		t.Fatalf("expected working DoT populated, got %v", parsed.WorkingDoT)
	}

	rep.Summary.CensorshipSeverity = "MODERATE"
	parsedMod := ParseReport(rep, "ir", "fp1", false, false, false)
	if parsedMod.Severity != "MODERATE" {
		t.Fatalf("expected MODERATE severity preserved, got %q", parsedMod.Severity)
	}

	text := FormatSummaryText(parsed, Recommend(parsed))
	if text == "" {
		t.Fatal("expected non-empty summary text")
	}
}
