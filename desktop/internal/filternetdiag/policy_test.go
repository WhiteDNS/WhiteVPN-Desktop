package filternetdiag

import (
	"testing"

	"whitevpn-desktop/internal/fragment"
	"whitevpn-desktop/internal/mihomoconf"
	"whitevpn-desktop/internal/model"
)

func TestCleanNetworkNeverEnablesFragmentInStage1(t *testing.T) {
	summary := ParsedSummary{
		Score:           100,
		Severity:        "LOW",
		Verdict:         "CLEAN_UNFILTERED_CONNECTION",
		IsClean:         true,
		WorkingEvasions: []string{"split_5b", "rec_hdr_split", "rec_split_2", "split_2b"},
	}
	settings := model.DefaultWhiteVPNSettings()
	rec := Recommend(summary)
	if rec.EnableFragment {
		t.Fatal("expected EnableFragment=false on clean network")
	}
	stages := BuildAdaptivePlan(&summary, settings)
	if len(stages) < 2 {
		t.Fatalf("expected multiple adaptive stages, got %d", len(stages))
	}
	if stages[0].Fragments.Enabled {
		t.Fatal("Stage 1 must NOT enable fragment on a clean unfiltered network")
	}
	if !stages[0].AutoECH {
		t.Fatal("Stage 1 should keep AutoECH enabled on a clean network")
	}
}

func TestAntiFragTrapWithConfirmedMicroSplit(t *testing.T) {
	summary := ParsedSummary{
		Score:           45,
		Severity:        "HIGH",
		Verdict:         "ISP_CORE_FILTERING_CONFIRMED",
		SNIReset:        true,
		AntiFragTrap:    true,
		WorkingEvasions: []string{"split_5b", "rec_hdr_split"},
	}
	settings := model.DefaultWhiteVPNSettings()
	stages := BuildAdaptivePlan(&summary, settings)
	if len(stages) < 2 {
		t.Fatalf("expected at least 2 stages, got %d", len(stages))
	}
	if stages[0].Fragments.Enabled {
		t.Fatal("Stage 1 must suppress coarse fragment when AntiFragTrap is detected")
	}
	if !stages[1].Fragments.Enabled {
		t.Fatal("Stage 2 should try confirmed micro-split when AntiFragTrap is detected")
	}
	if _, err := fragment.Validate(stages[1].Fragments); err != nil {
		t.Fatalf("micro-split fragment settings failed validation: %v", err)
	}
}

func TestAntiFragTrapWithoutMicroSplitKeepsFragmentOff(t *testing.T) {
	summary := ParsedSummary{
		Score:           45,
		Severity:        "HIGH",
		Verdict:         "ISP_CORE_FILTERING_CONFIRMED",
		SNIReset:        true,
		AntiFragTrap:    true,
		WorkingEvasions: []string{"clean_sni_reality"},
	}
	settings := model.DefaultWhiteVPNSettings()
	rec := Recommend(summary)
	if rec.EnableFragment {
		t.Fatal("expected EnableFragment=false without confirmed micro-split")
	}
	stages := BuildAdaptivePlan(&summary, settings)
	for _, st := range stages {
		if st.Fragments.Enabled {
			t.Fatalf("stage %s unexpectedly enabled fragment without confirmed micro-split", st.Name)
		}
	}
}

func TestSNIResetDNSPoisonedQUICBlockedECHStripped(t *testing.T) {
	summary := ParsedSummary{
		Score:           30,
		Severity:        "HIGH",
		Verdict:         "ISP_CORE_FILTERING_CONFIRMED",
		SNIReset:        true,
		DNSPoisoned:     true,
		QUICBlocked:     true,
		HTTPSRRStripped: true,
		WorkingDoH:      []string{"https://9.9.9.9/dns-query"},
	}
	settings := model.DefaultWhiteVPNSettings()
	stages := BuildAdaptivePlan(&summary, settings)
	s1 := stages[0]
	if !s1.Fragments.Enabled {
		t.Fatal("Stage 1 should enable fragment on SNIReset without trap")
	}
	if s1.AutoECH {
		t.Fatal("Stage 1 should disable AutoECH when HTTPS RR is stripped")
	}
	if s1.DNSPrivacy != mihomoconf.DNSOverHTTPS || s1.DoHURL != "https://9.9.9.9/dns-query" {
		t.Fatalf("expected bare-IP DoH 9.9.9.9, got mode=%s url=%s", s1.DNSPrivacy, s1.DoHURL)
	}
	if !s1.DeprioritizeUDP {
		t.Fatal("Stage 1 should deprioritize UDP when QUIC is blocked")
	}
}

func TestExtremeSeveritySuggestsEmergencyEngine(t *testing.T) {
	summary := ParsedSummary{
		Score:           15,
		Severity:        "EXTREME",
		Verdict:         "ISP_CORE_FILTERING_CONFIRMED",
		AltPortsBlocked: true,
	}
	rec := Recommend(summary)
	if !rec.SuggestEmergencyEngine {
		t.Fatal("expected SuggestEmergencyEngine=true on EXTREME severity")
	}
	if !rec.PreferPort443 {
		t.Fatal("expected PreferPort443=true on EXTREME severity")
	}
}

func TestExplicitUserOverridesPreservedInStage1(t *testing.T) {
	customFrag := fragment.Settings{
		Enabled: true,
		RawJSON: fragment.Presets()[1],
		ALPN:    "h2",
	}
	customFrag, _ = fragment.Validate(customFrag)
	settings := model.DefaultWhiteVPNSettings()
	settings.Fragments = customFrag
	settings.DNSPrivacy = model.DNSPrivacySettings{
		Mode:        model.DNSPrivacyDoT,
		DoHURL:      model.DefaultDoHURL,
		DoTEndpoint: "tls://8.8.8.8:853",
	}
	settings.FrontingIPs = []string{"1.2.3.4", "5.6.7.8"}

	summary := ParsedSummary{
		Score:        40,
		Severity:     "HIGH",
		DNSPoisoned:  true,
		AntiFragTrap: true,
		WorkingDoH:   []string{"https://9.9.9.9/dns-query"},
	}
	stages := BuildAdaptivePlan(&summary, settings)
	s1 := stages[0]
	if !s1.Fragments.Enabled || s1.Fragments.ALPN != "h2" {
		t.Fatalf("expected user fragment preserved in Stage 1, got %+v", s1.Fragments)
	}
	if s1.DNSPrivacy != mihomoconf.DNSOverTLS || s1.DoTEndpoint != "tls://8.8.8.8:853" {
		t.Fatalf("expected user DoT preserved in Stage 1, got mode=%s dot=%s", s1.DNSPrivacy, s1.DoTEndpoint)
	}
	if s1.FrontingIP != "1.2.3.4" {
		t.Fatalf("expected primary fronting IP 1.2.3.4, got %s", s1.FrontingIP)
	}
	last := stages[len(stages)-1]
	if last.Name != "fronting_rescue" || last.FrontingIP != "5.6.7.8" {
		t.Fatalf("expected fronting_rescue stage with secondary IP 5.6.7.8, got %+v", last)
	}
}
