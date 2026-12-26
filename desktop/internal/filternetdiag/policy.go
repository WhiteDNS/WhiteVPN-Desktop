package filternetdiag

import (
	"net/url"
	"strings"

	"whitevpn-desktop/internal/fragment"
	"whitevpn-desktop/internal/mihomoconf"
	"whitevpn-desktop/internal/model"
)

const (
	MicroSplitFragmentJSON = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["1-5"],"delays":["5-15"],"maxSplit":"256"}}]}`
)

type AdaptiveStage struct {
	Name            string
	Fragments       fragment.Settings
	AutoECH         bool
	DNSPrivacy      mihomoconf.DNSPrivacyMode
	DoHURL          string
	DoTEndpoint     string
	FrontingIP      string
	DeprioritizeUDP bool
	PreferPort443   bool
	Reason          string
}

func hasConfirmedMicroSplit(evasions []string) bool {
	for _, ev := range evasions {
		switch strings.ToLower(strings.TrimSpace(ev)) {
		case "tls_header_micro_split", "split_5b", "rec_hdr_split", "split_2b":
			return true
		}
	}
	return false
}

func firstBareIPDoH(urls []string) string {
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" {
			continue
		}
		host := u.Hostname()
		if isBareIPv4(host) {
			return raw
		}
	}
	return ""
}

func firstBareIPDoT(endpoints []string) string {
	for _, raw := range endpoints {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "tls" {
			continue
		}
		if isBareIPv4(u.Hostname()) {
			return raw
		}
	}
	return ""
}

func isBareIPv4(host string) bool {
	dots := 0
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c == '.' {
			dots++
		} else if c < '0' || c > '9' {
			return false
		}
	}
	return dots == 3 && len(host) >= 7
}

func standardFragmentSettings() fragment.Settings {
	presets := fragment.Presets()
	s := fragment.Settings{
		Enabled: true,
		RawJSON: presets[2],
		ALPN:    "http/1.1",
	}
	if valid, err := fragment.Validate(s); err == nil {
		return valid
	}
	return s
}

func aggressiveFragmentSettings() fragment.Settings {
	presets := fragment.Presets()
	s := fragment.Settings{
		Enabled: true,
		RawJSON: presets[4],
		ALPN:    "http/1.1",
	}
	if valid, err := fragment.Validate(s); err == nil {
		return valid
	}
	return s
}

func microSplitFragmentSettings() fragment.Settings {
	s := fragment.Settings{
		Enabled: true,
		RawJSON: MicroSplitFragmentJSON,
		ALPN:    "http/1.1",
	}
	if valid, err := fragment.Validate(s); err == nil {
		return valid
	}
	return s
}

func Recommend(s ParsedSummary) Recommendation {
	rec := Recommendation{
		DNSMode: model.DNSPrivacyAutomatic,
	}

	if s.AntiFragTrap {
		if hasConfirmedMicroSplit(s.WorkingEvasions) {
			rec.EnableFragment = true
			rec.FragmentMicroSplit = true
			rec.ReasonsEN = append(rec.ReasonsEN, "Anti-fragment trap detected; use confirmed sub-5B TLS micro-split instead of coarse fragmentation.")
			rec.ReasonsFA = append(rec.ReasonsFA, "تله ضدفرگمنت شناسایی شد؛ به جای فرگمنت معمولی از برش ریز تأییدشده (۱ تا ۵ بایت) استفاده شود.")
		} else {
			rec.EnableFragment = false
			rec.ReasonsEN = append(rec.ReasonsEN, "Anti-fragment trap detected; keep TLS fragmentation disabled to avoid forged TCP resets.")
			rec.ReasonsFA = append(rec.ReasonsFA, "تله ضدفرگمنت شناسایی شد؛ برای جلوگیری از قطع اتصال با TCP RST فرگمنت خاموش بماند.")
		}
	} else if !s.IsClean && (s.SNIReset || s.InlineHTTP302) {
		rec.EnableFragment = true
		rec.ReasonsEN = append(rec.ReasonsEN, "Active SNI/TLS interception detected; enable TLS ClientHello fragmentation.")
		rec.ReasonsFA = append(rec.ReasonsFA, "فیلترینگ فعال روی SNI/TLS شناسایی شد؛ فرگمنت فعال شود.")
	} else if s.IsClean {
		rec.EnableFragment = false
		rec.ReasonsEN = append(rec.ReasonsEN, "Clean unfiltered path detected; fragmentation is not needed.")
		rec.ReasonsFA = append(rec.ReasonsFA, "مسیر بدون فیلترینگ است؛ نیازی به فرگمنت نیست.")
	}

	if s.HTTPSRRStripped {
		rec.DisableAutoECH = true
		rec.ReasonsEN = append(rec.ReasonsEN, "HTTPS RR / ECH metadata is stripped; disable Auto ECH to avoid handshake stalls.")
		rec.ReasonsFA = append(rec.ReasonsFA, "رکورد HTTPS RR / ECH حذف می‌شود؛ Auto ECH خاموش شود تا اتصال معطل نماند.")
	}

	if s.DNSPoisoned {
		if doh := firstBareIPDoH(s.WorkingDoH); doh != "" {
			rec.DNSMode = model.DNSPrivacyDoH
			rec.DoHURL = doh
			rec.ReasonsEN = append(rec.ReasonsEN, "Plaintext DNS is poisoned; use verified bare-IP DoH "+doh+".")
			rec.ReasonsFA = append(rec.ReasonsFA, "DNS عادی مسموم است؛ از DoH آی‌پی خالص تأییدشده ("+doh+") استفاده شود.")
		} else if dot := firstBareIPDoT(s.WorkingDoT); dot != "" {
			rec.DNSMode = model.DNSPrivacyDoT
			rec.DoTEndpoint = dot
			rec.ReasonsEN = append(rec.ReasonsEN, "Plaintext DNS is poisoned; use verified bare-IP DoT "+dot+".")
			rec.ReasonsFA = append(rec.ReasonsFA, "DNS عادی مسموم است؛ از DoT آی‌پی خالص تأییدشده ("+dot+") استفاده شود.")
		} else {
			rec.ReasonsEN = append(rec.ReasonsEN, "DNS is poisoned and no direct bare-IP DoH/DoT responded; keep DNS inside the tunnel.")
			rec.ReasonsFA = append(rec.ReasonsFA, "DNS مسموم است و هیچ DoH/DoT مستقیمی پاسخ نداد؛ DNS باید داخل تانل بماند.")
		}
	}

	if s.QUICBlocked {
		rec.DeprioritizeUDP = true
		rec.ReasonsEN = append(rec.ReasonsEN, "QUIC/UDP traffic is blocked; prioritize TCP-based nodes over UDP/QUIC.")
		rec.ReasonsFA = append(rec.ReasonsFA, "ترافیک QUIC/UDP مسدود است؛ نودهای مبتنی بر TCP در اولویت قرار گیرند.")
	}

	if s.AltPortsBlocked || s.Severity == "EXTREME" || s.Severity == "HIGH" {
		rec.PreferPort443 = true
		if s.AltPortsBlocked {
			rec.ReasonsEN = append(rec.ReasonsEN, "Alternate ports are blocked; prioritize TCP port 443 nodes.")
			rec.ReasonsFA = append(rec.ReasonsFA, "پورت‌های جایگزین مسدودند؛ نودهای پورت 443 در اولویت قرار گیرند.")
		}
	}

	if s.Severity == "EXTREME" || s.AllEncryptedDNSBlock {
		rec.SuggestEmergencyEngine = true
		rec.ReasonsEN = append(rec.ReasonsEN, "Severe filtering detected; consider switching to Psiphon or Tor engine if subscription nodes stall.")
		rec.ReasonsFA = append(rec.ReasonsFA, "فیلترینگ بسیار شدید است؛ در صورت عدم اتصال اشتراک، از موتورهای اضطراری Psiphon یا Tor استفاده کنید.")
	}

	return rec
}

func BuildAdaptivePlan(summary *ParsedSummary, settings model.WhiteVPNSettings) []AdaptiveStage {
	userFrag := settings.Fragments
	userDNSMode := mihomoconf.DNSPrivacyMode(settings.DNSPrivacy.Mode)
	if userDNSMode == "" {
		userDNSMode = mihomoconf.DNSAutomatic
	}
	primaryFronting := ""
	if len(settings.FrontingIPs) > 0 {
		primaryFronting = settings.FrontingIPs[0]
	}

	stage1 := AdaptiveStage{
		Name:        "primary_tuned",
		Fragments:   userFrag,
		AutoECH:     settings.AutoECH,
		DNSPrivacy:  userDNSMode,
		DoHURL:      settings.DNSPrivacy.DoHURL,
		DoTEndpoint: settings.DNSPrivacy.DoTEndpoint,
		FrontingIP:  primaryFronting,
		Reason:      "default settings",
	}

	bestDoH := firstBareIPDoH(nil)
	bestDoT := ""
	trapDetected := false
	microSplitConfirmed := false

	if summary != nil {
		rec := Recommend(*summary)
		trapDetected = summary.AntiFragTrap
		microSplitConfirmed = hasConfirmedMicroSplit(summary.WorkingEvasions)
		bestDoH = firstBareIPDoH(summary.WorkingDoH)
		bestDoT = firstBareIPDoT(summary.WorkingDoT)

		if !userFrag.Enabled {
			if summary.AntiFragTrap {
				stage1.Fragments.Enabled = false
			} else if !summary.IsClean && (summary.SNIReset || summary.InlineHTTP302) {
				stage1.Fragments = standardFragmentSettings()
			}
		}
		if rec.DisableAutoECH {
			stage1.AutoECH = false
		}
		if userDNSMode == model.DNSPrivacyAutomatic {
			if rec.DNSMode == model.DNSPrivacyDoH && rec.DoHURL != "" {
				stage1.DNSPrivacy = mihomoconf.DNSOverHTTPS
				stage1.DoHURL = rec.DoHURL
			} else if rec.DNSMode == model.DNSPrivacyDoT && rec.DoTEndpoint != "" {
				stage1.DNSPrivacy = mihomoconf.DNSOverTLS
				stage1.DoTEndpoint = rec.DoTEndpoint
			}
		}
		stage1.DeprioritizeUDP = rec.DeprioritizeUDP
		stage1.PreferPort443 = rec.PreferPort443
		stage1.Reason = "tuned from FilterNet report (" + summary.Severity + ")"
	}

	if bestDoH == "" {
		bestDoH = model.DefaultDoHURL
	}
	if bestDoT == "" {
		bestDoT = model.DefaultDoTEndpoint
	}

	stage2 := AdaptiveStage{
		Name:            "escalated_fragment_dns",
		AutoECH:         false,
		DNSPrivacy:      mihomoconf.DNSOverHTTPS,
		DoHURL:          bestDoH,
		DoTEndpoint:     bestDoT,
		FrontingIP:      primaryFronting,
		DeprioritizeUDP: true,
		PreferPort443:   true,
	}
	if trapDetected {
		if microSplitConfirmed {
			stage2.Fragments = microSplitFragmentSettings()
			stage2.Reason = "anti-fragment trap with confirmed micro-split"
		} else {
			stage2.Fragments = disabledFragments(userFrag)
			stage2.Reason = "anti-fragment trap; ECH off + bare-IP DoH + TCP/443"
		}
	} else {
		stage2.Fragments = aggressiveFragmentSettings()
		stage2.Reason = "escalated fragment + ECH off + bare-IP DoH + TCP/443"
	}

	stage3 := AdaptiveStage{
		Name:            "clean_tcp_443_no_frag",
		Fragments:       disabledFragments(userFrag),
		AutoECH:         false,
		DNSPrivacy:      mihomoconf.DNSOverHTTPS,
		DoHURL:          bestDoH,
		DoTEndpoint:     bestDoT,
		FrontingIP:      primaryFronting,
		DeprioritizeUDP: true,
		PreferPort443:   true,
		Reason:          "clean TCP/443 fallback without fragment or ECH",
	}

	raw := []AdaptiveStage{stage1, stage2, stage3}

	if len(settings.FrontingIPs) > 0 {
		rescueIP := settings.FrontingIPs[0]
		if len(settings.FrontingIPs) > 1 {
			rescueIP = settings.FrontingIPs[1]
		}
		raw = append(raw, AdaptiveStage{
			Name:            "fronting_rescue",
			Fragments:       disabledFragments(userFrag),
			AutoECH:         false,
			DNSPrivacy:      mihomoconf.DNSOverHTTPS,
			DoHURL:          bestDoH,
			DoTEndpoint:     bestDoT,
			FrontingIP:      rescueIP,
			DeprioritizeUDP: true,
			PreferPort443:   true,
			Reason:          "fronting IP rescue fallback",
		})
	}

	return dedupeStages(raw)
}

func disabledFragments(base fragment.Settings) fragment.Settings {
	base.Enabled = false
	return base
}

func stageEqual(a, b AdaptiveStage) bool {
	return a.Fragments.Enabled == b.Fragments.Enabled &&
		(!a.Fragments.Enabled || (a.Fragments.RawJSON == b.Fragments.RawJSON && a.Fragments.ALPN == b.Fragments.ALPN && a.Fragments.CipherSuites == b.Fragments.CipherSuites)) &&
		a.AutoECH == b.AutoECH &&
		a.DNSPrivacy == b.DNSPrivacy &&
		a.DoHURL == b.DoHURL &&
		a.DoTEndpoint == b.DoTEndpoint &&
		a.FrontingIP == b.FrontingIP &&
		a.DeprioritizeUDP == b.DeprioritizeUDP &&
		a.PreferPort443 == b.PreferPort443
}

func dedupeStages(stages []AdaptiveStage) []AdaptiveStage {
	out := make([]AdaptiveStage, 0, len(stages))
	for _, st := range stages {
		dup := false
		for _, prev := range out {
			if stageEqual(prev, st) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, st)
		}
	}
	return out
}
