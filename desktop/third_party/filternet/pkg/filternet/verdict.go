package filternet

import (
	"fmt"
	"strings"
)

type DiagnosisSummary struct {
	RootCauseVerdict     string   `json:"root_cause_verdict"`
	HealthScore          int      `json:"health_score"`
	CensorshipSeverity   string   `json:"censorship_severity"`
	DNSSpoofed           bool     `json:"dns_spoofed"`
	HTTPSRRStripped      bool     `json:"https_rr_stripped"`
	DoTBlocked           bool     `json:"dot_blocked"`
	QUICBlocked          bool     `json:"quic_blocked"`
	DomainDoHBlocked         bool     `json:"domain_doh_blocked"`
	BareIPDoHWorks           bool     `json:"bare_ip_doh_works"`
	Cloudflare1111H1Broken   bool     `json:"cloudflare_1111_h1_broken,omitempty"`
	WorkingBareIPDoH         []string `json:"working_bare_ip_doh,omitempty"`
	SNIResetConfirmed        bool     `json:"sni_reset_confirmed"`
	InlineHTTP302Injected    bool     `json:"inline_http302_injected"`
	AntiFragTrapDetected     bool     `json:"anti_frag_trap_detected,omitempty"`
	CaseSensitiveSNIFilter   bool     `json:"case_sensitive_sni_filter,omitempty"`
	TCP53CleanFallback       bool     `json:"tcp53_clean_fallback"`
	CleanTCP53Servers        []string `json:"clean_tcp53_servers,omitempty"`
	AltPortsBlocked          bool     `json:"alt_ports_blocked"`
	BestEvasionMethod        string   `json:"best_evasion_method"`
	DPIFingerprint           []string `json:"dpi_fingerprint,omitempty"`
	WorkingEvasions          []string `json:"working_evasions,omitempty"`
	BlockedEvasions          []string `json:"blocked_evasions,omitempty"`
	FastlyStalledCount       int      `json:"fastly_stalled_count"`
	FastlyAllStalled         bool     `json:"fastly_all_stalled,omitempty"`
	FastlyHealthyPOP         string   `json:"fastly_healthy_pop"`
	IntlSingleStreamRatio    float64  `json:"intl_single_stream_ratio,omitempty"`
	CloudBlockedCount    int      `json:"cloud_blocked_count"`
	CloudTotalCount      int      `json:"cloud_total_count"`
	RecommendedProtocols []string `json:"recommended_protocols"`
	RecommendedFragment  string   `json:"recommended_fragment"`
	RecommendedDNS       string   `json:"recommended_dns"`
	HeadlineFA           string   `json:"headline_fa"`
	HeadlineEN           string   `json:"headline_en"`
	FindingsFA           []string `json:"findings_fa"`
	FindingsEN           []string `json:"findings_en"`
	AggressivePlaybookFA []string `json:"aggressive_playbook_fa,omitempty"`
	AggressivePlaybookEN []string `json:"aggressive_playbook_en,omitempty"`
}

func BuildDiagnosisSummary(rep *Report) DiagnosisSummary {
	sum := DiagnosisSummary{
		HealthScore:          100,
		CensorshipSeverity:   "LOW",
		RootCauseVerdict:     "CLEAN_UNFILTERED_CONNECTION",
		BestEvasionMethod:    "none_needed",
		RecommendedProtocols: []string{"vless-reality-vision", "hysteria2", "wireguard"},
		RecommendedFragment:  "none",
		RecommendedDNS:       "https://1.1.1.1/dns-query",
	}

	httpsRRStripped := 0
	httpsRROK := 0
	for key, r := range rep.DNS {
		if strings.HasPrefix(r.Verdict, "SINKHOLE") || strings.HasPrefix(r.Verdict, "FORCED_SAFESEARCH") || strings.HasPrefix(r.Verdict, "PRIVATE_HIJACK") {
			sum.DNSSpoofed = true
		}
		if strings.Contains(key, "https_rr") {
			if strings.Contains(r.Verdict, "STRIPPED") {
				httpsRRStripped++
			} else if strings.HasPrefix(r.Verdict, "OK") {
				httpsRROK++
			}
		}
	}
	if httpsRRStripped > 0 && httpsRROK == 0 {
		sum.HTTPSRRStripped = true
	}

	p := rep.Protocols
	sum.DoTBlocked = !p.DoT1111.TLSOK && !p.DoTAdGuard.TLSOK
	sum.QUICBlocked = !p.QUICCF443.OK && !p.DoQAdGuard853.OK && p.PortQuiz443.OK
	sum.DomainDoHBlocked = !p.DoHDomainCF.OK && !p.DoHDomainGoogle.OK
	var workingDoH []string
	if p.DoHIP1111.OK {
		workingDoH = append(workingDoH, "https://1.1.1.1/dns-query")
	}
	if p.DoHIP9999.OK {
		workingDoH = append(workingDoH, "https://9.9.9.9/dns-query")
	}
	if p.DoHIP8888.OK {
		workingDoH = append(workingDoH, "https://8.8.8.8/dns-query")
	}
	if p.DoHIPAdGuard.OK {
		workingDoH = append(workingDoH, "https://94.140.14.14/dns-query")
	}
	if !p.DoHIP1111.OK && p.DoHIP1111H2.OK {
		sum.Cloudflare1111H1Broken = true
		if len(workingDoH) == 0 {
			workingDoH = append(workingDoH, "https://1.1.1.1/dns-query")
		}
	}
	sum.WorkingBareIPDoH = workingDoH
	sum.BareIPDoHWorks = len(workingDoH) > 0
	if len(workingDoH) > 0 {
		sum.RecommendedDNS = workingDoH[0]
	} else if sum.DomainDoHBlocked {
		sum.RecommendedDNS = "tunnel_dns_only"
	}
	var cleanTCP53Servers []string
	if sum.DNSSpoofed {
		for _, pair := range []struct {
			key string
			ip  string
		}{
			{"tcp53_1111_x", "1.1.1.1"},
			{"tcp53_8888_x", "8.8.8.8"},
			{"tcp53_9999_x", "9.9.9.9"},
		} {
			if t53, ok := rep.DNS[pair.key]; ok && strings.HasPrefix(t53.Verdict, "OK") {
				cleanTCP53Servers = append(cleanTCP53Servers, pair.ip)
			}
		}
		if len(cleanTCP53Servers) > 0 {
			sum.TCP53CleanFallback = true
			sum.CleanTCP53Servers = cleanTCP53Servers
		}
	}
	if p.PortQuiz443.OK && (!p.PortQuiz8443.OK || !p.PortQuiz2083.OK || !p.PortQuiz51820.OK) {
		sum.AltPortsBlocked = true
	}

	var d map[string]TLSResult
	d = rep.DPI
	synTrapConfirmed := false
	if d != nil {
		synH := d["synthetic_hetzner_404"]
		synV := d["synthetic_vultr_404"]
		synActiveInject := synH.Outcome == "TCP_RST_INJECTED" || strings.HasPrefix(synH.Outcome, "RAW_HTTP_") ||
			synV.Outcome == "TCP_RST_INJECTED" || strings.HasPrefix(synV.Outcome, "RAW_HTTP_")
		synCorroboratedDrop := !synH.OK && d["synthetic_hetzner_ctrl"].OK &&
			((!d["x_normal"].OK && d["x_normal"].Outcome != "" && d["x_normal"].Outcome != "TCP_TIMEOUT") ||
				d["do_spaces_normal"].Outcome == "TCP_RST_INJECTED" ||
				strings.HasPrefix(d["do_spaces_normal"].Outcome, "RAW_HTTP_"))
		synTrapConfirmed = synActiveInject || synCorroboratedDrop
		if synTrapConfirmed ||
			d["x_normal"].Outcome == "TCP_RST_INJECTED" ||
			d["x_rec_split_2"].Outcome == "TCP_RST_INJECTED" {
			sum.SNIResetConfirmed = true
		}
		for _, dr := range d {
			if strings.HasPrefix(dr.Outcome, "RAW_HTTP_") {
				sum.InlineHTTP302Injected = true
				break
			}
		}
		if !sum.InlineHTTP302Injected {
			for _, cr := range rep.Cloud {
				if strings.HasPrefix(cr.Outcome, "RAW_HTTP_") {
					sum.InlineHTTP302Injected = true
					break
				}
			}
		}
		if (d["cloudflare_tls"].OK && d["cf_clean_rec_split_2"].Outcome == "TCP_RST_INJECTED") ||
			((d["x_rec_split_2"].Outcome == "TCP_RST_INJECTED" || d["x_rec_split_5"].Outcome == "TCP_RST_INJECTED") &&
				(d["x_split_5b"].OK || d["x_rec_hdr_split"].OK || d["x_rec_split_10"].OK)) {
			sum.AntiFragTrapDetected = true
		}
		if (isActiveDPIOutcome(d["x_normal"].Outcome) && d["x_sni_mixed_case"].OK) ||
			(isActiveDPIOutcome(d["do_spaces_normal"].Outcome) && d["do_spaces_sni_mixed"].OK) {
			sum.CaseSensitiveSNIFilter = true
		}

		evasionSpecs := []struct {
			key  string
			name string
		}{
			{"x_clean_sni_reality", "clean_sni_reality"},
			{"x_split_5b", "split_5b"},
			{"x_rec_hdr_split", "rec_hdr_split"},
			{"x_split_2b", "split_2b"},
			{"x_rec_split_10", "rec_split_10"},
			{"x_sni_mixed_case", "sni_upper_mixed"},
			{"x_pad_before_sni", "pad_before_sni"},
			{"x_rec_split_2", "rec_split_2"},
			{"x_rec_split_5", "rec_split_5"},
			{"x_ech_grease", "ech_grease"},
		}
		for _, es := range evasionSpecs {
			dr, exists := d[es.key]
			if !exists {
				continue
			}
			if dr.OK {
				sum.WorkingEvasions = append(sum.WorkingEvasions, es.name)
			} else if dr.Outcome == "TCP_RST_INJECTED" || strings.HasPrefix(dr.Outcome, "RAW_HTTP_") {
				sum.BlockedEvasions = append(sum.BlockedEvasions, es.name+" ("+dr.Outcome+")")
			}
		}

		if !d["x_normal"].OK {
			if sum.AntiFragTrapDetected && (d["x_rec_hdr_split"].OK || d["x_split_5b"].OK) {
				sum.BestEvasionMethod = "tls_header_micro_split"
				sum.RecommendedFragment = "tlshello,1-5,5-15"
			} else if d["x_rec_split_10"].OK && !d["x_rec_split_2"].OK {
				sum.BestEvasionMethod = "tls_micro_record_10"
				sum.RecommendedFragment = "tlshello,10-20,10-20"
			} else if d["x_split_2b"].OK && !d["x_rec_split_2"].OK && !d["x_rec_split_5"].OK {
				sum.BestEvasionMethod = "tcp_split_2b"
				sum.RecommendedFragment = "tlshello,2-10,1-3"
			} else if d["x_rec_split_2"].OK || d["x_rec_split_5"].OK {
				sum.BestEvasionMethod = "tls_record_fragment"
				sum.RecommendedFragment = "tlshello,10-30,1-5"
			} else if d["x_sni_mixed_case"].OK {
				sum.BestEvasionMethod = "sni_case_normalization"
				sum.RecommendedFragment = "tlshello,1-5,5-15"
			} else {
				sum.BestEvasionMethod = "reality_xhttp_recommended"
				sum.RecommendedFragment = "tlshello,1-5,5-15"
			}
		} else if sum.AntiFragTrapDetected {
			if d["x_rec_hdr_split"].OK || d["x_split_5b"].OK {
				sum.BestEvasionMethod = "tls_header_micro_split"
				sum.RecommendedFragment = "tlshello,1-5,5-15"
			} else if d["x_rec_split_10"].OK {
				sum.BestEvasionMethod = "tls_micro_record_10"
				sum.RecommendedFragment = "tlshello,10-20,10-20"
			} else {
				sum.BestEvasionMethod = "tls_header_micro_split"
				sum.RecommendedFragment = "tlshello,1-5,5-15"
			}
		}
	}

	fastlyKeys := []string{
		"151.101.18.132_full",
		"151.101.130.132_full",
		"151.101.66.132_full",
		"146.75.118.132_full",
		"151.101.2.132_full",
		"151.101.194.132_full",
	}
	fastlyTested := 0
	for _, fk := range fastlyKeys {
		if fr, ok := rep.Fastly[fk]; ok {
			fastlyTested++
			if fr.Stalled {
				sum.FastlyStalledCount++
			} else if sum.FastlyHealthyPOP == "" {
				sum.FastlyHealthyPOP = strings.TrimSuffix(fk, "_full")
			}
		}
	}
	if fastlyTested > 0 && sum.FastlyStalledCount == fastlyTested && sum.FastlyHealthyPOP == "" {
		sum.FastlyAllStalled = true
	}

	for _, cr := range rep.Cloud {
		sum.CloudTotalCount++
		if !cr.OK {
			sum.CloudBlockedCount++
		}
	}

	penalty := 0
	if sum.DNSSpoofed {
		penalty += 18
	}
	if sum.HTTPSRRStripped {
		penalty += 7
	}
	if sum.DoTBlocked {
		penalty += 10
	}
	if sum.QUICBlocked {
		penalty += 15
	}
	if sum.DomainDoHBlocked {
		penalty += 10
	}
	httpBlockConfirmed := isConfirmedHTTPBlockSig(rep.HTTPBlock.BlockSig)
	if httpBlockConfirmed {
		sum.DPIFingerprint = append(sum.DPIFingerprint, rep.HTTPBlock.BlockSig)
	}
	if sum.InlineHTTP302Injected {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "INLINE_HTTP302_ON_443")
	}
	if sum.AntiFragTrapDetected {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "ANTI_FRAG_RST_TRAP_ON_CDN")
	} else if sum.SNIResetConfirmed {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "SNI_RESET_INJECTION")
	}
	if sum.CaseSensitiveSNIFilter {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "CASE_SENSITIVE_SNI_DPI")
	}
	if sum.QUICBlocked {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "QUIC_UDP_BLACKHOLE")
	}
	if strings.Contains(strings.ToLower(p.DoT1111.Err), "does not look like a tls handshake") ||
		strings.Contains(strings.ToLower(p.DoTAdGuard.Err), "does not look like a tls handshake") {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "DOT_853_HTTP302_INJECTED")
	}
	if sum.DomainDoHBlocked && !sum.BareIPDoHWorks {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "ALL_ENCRYPTED_DNS_BLOCKED")
	}
	if sum.TCP53CleanFallback {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "TCP53_CLEAN_BYPASS")
	}
	if sum.FastlyStalledCount > 0 {
		sum.DPIFingerprint = append(sum.DPIFingerprint, "FASTLY_STALL_DETECTED")
	}

	if sum.SNIResetConfirmed {
		penalty += 20
	} else if sum.InlineHTTP302Injected || sum.AntiFragTrapDetected || httpBlockConfirmed {
		penalty += 20
	}
	if sum.AltPortsBlocked {
		penalty += 5
	}
	if sum.FastlyStalledCount > 0 {
		penalty += 10
	}
	if sum.CloudTotalCount > 0 && sum.CloudBlockedCount > 0 {
		penalty += 10
	}
	if penalty > 92 {
		penalty = 92
	}
	sum.HealthScore = 100 - penalty

	switch {
	case penalty >= 65:
		sum.CensorshipSeverity = "EXTREME"
	case penalty >= 40:
		sum.CensorshipSeverity = "HIGH"
	case penalty >= 15:
		sum.CensorshipSeverity = "MODERATE"
	default:
		sum.CensorshipSeverity = "LOW"
	}

	st := rep.Speedtest
	localRealLoss := st.LocalGateway.Target != "" &&
		((st.LocalGateway.LossPct >= 25 && st.LocalGateway.LossPct < 100) ||
			(st.LocalGateway.LossPct >= 25 && (st.DomesticTier.LossPct >= 15 || !st.DomesticTier.OK)))
	if localRealLoss {
		sum.RootCauseVerdict = "LOCAL_LINK_OR_SIGNAL_WEAK"
	} else if !st.DomesticTier.OK && st.DomesticTier.Sent > 0 && st.DomesticTier.LossPct >= 40 {
		sum.RootCauseVerdict = "DOMESTIC_BACKBONE_CONGESTED"
	} else if sum.DNSSpoofed || sum.SNIResetConfirmed || sum.InlineHTTP302Injected || sum.AntiFragTrapDetected || httpBlockConfirmed || sum.QUICBlocked || sum.FastlyStalledCount > 0 {
		sum.RootCauseVerdict = "ISP_CORE_FILTERING_CONFIRMED"
	} else if st.DownloadRatio >= 3.0 {
		sum.RootCauseVerdict = "INTERNATIONAL_THROTTLING_SEVERE"
	} else {
		sum.RootCauseVerdict = "CLEAN_UNFILTERED_CONNECTION"
	}

	if sum.QUICBlocked || sum.SNIResetConfirmed || sum.InlineHTTP302Injected || sum.AntiFragTrapDetected {
		sum.RecommendedProtocols = []string{"vless-reality-xhttp", "vless-reality-vision", "vless-ws-cdn", "trojan-tls"}
	}

	if sum.RootCauseVerdict == "ISP_CORE_FILTERING_CONFIRMED" {
		sum.HeadlineEN = "Active ISP Core Censorship Confirmed (Not Your Antenna or Modem)"
		sum.HeadlineFA = "فیلترینگ فعال در هسته اپراتور تایید شد (مشکل از آنتن یا مودم شما نیست)"
	} else if sum.RootCauseVerdict == "LOCAL_LINK_OR_SIGNAL_WEAK" {
		sum.HeadlineEN = "Local Wi-Fi / Signal Loss Detected Before ISP Core"
		sum.HeadlineFA = "افت بسته در ارتباط داخلی بین دستگاه و مودم/آنتن مشاهده شد"
	} else if sum.RootCauseVerdict == "INTERNATIONAL_THROTTLING_SEVERE" {
		sum.HeadlineEN = "Domestic Network Fast While International Capacity Is Throttled"
		sum.HeadlineFA = "شبکه داخلی پرسرعت و سالم است اما پهنای باند بین‌الملل به‌شدت محدود شده"
	} else {
		sum.HeadlineEN = "No Heavy DPI or DNS Forgery Detected on Active Path"
		sum.HeadlineFA = "فیلترینگ سنگین یا مسمومیت DNS در مسیر فعلی مشاهده نشد"
	}

	if st.Domestic.OK || st.International.OK {
		domLabelEN := nonEmpty(rep.RegionLabelEN, "Domestic")
		domLabelFA := nonEmpty(rep.RegionLabelFA, "داخل کشور")
		domStreamsEN := fmt.Sprintf("%.2f Mbps", st.Domestic.DownloadMbps)
		domStreamsFA := fmt.Sprintf("%.2f Mbps", st.Domestic.DownloadMbps)
		if st.Domestic.SingleStreamMbps > 0 && st.Domestic.MultiStreamMbps > 0 {
			n := st.Domestic.MultiStreamCount
			if n <= 0 {
				n = 4
			}
			domStreamsEN = fmt.Sprintf("%.2f Mbps (1-conn %.2f / %d-conn %.2f)", st.Domestic.DownloadMbps, st.Domestic.SingleStreamMbps, n, st.Domestic.MultiStreamMbps)
			domStreamsFA = fmt.Sprintf("%.2f Mbps (تک‌کانکشن %.2f / %dکانکشن %.2f)", st.Domestic.DownloadMbps, st.Domestic.SingleStreamMbps, n, st.Domestic.MultiStreamMbps)
		}
		extStreamsEN := fmt.Sprintf("%.2f Mbps", st.International.DownloadMbps)
		extStreamsFA := fmt.Sprintf("%.2f Mbps", st.International.DownloadMbps)
		if st.International.SingleStreamMbps > 0 && st.International.MultiStreamMbps > 0 {
			n := st.International.MultiStreamCount
			if n <= 0 {
				n = 4
			}
			extStreamsEN = fmt.Sprintf("%.2f Mbps (1-conn %.2f / %d-conn %.2f)", st.International.DownloadMbps, st.International.SingleStreamMbps, n, st.International.MultiStreamMbps)
			extStreamsFA = fmt.Sprintf("%.2f Mbps (تک‌کانکشن %.2f / %dکانکشن %.2f)", st.International.DownloadMbps, st.International.SingleStreamMbps, n, st.International.MultiStreamMbps)
		}
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf(
			"Speed Comparison: Domestic (%s) %s achieved %s (p50 %.1f ms) vs International %s %s (p50 %.1f ms).",
			domLabelEN, st.Domestic.Provider, domStreamsEN, st.DomesticTier.MedianMs,
			st.International.Provider, extStreamsEN, st.ForeignTier.MedianMs,
		))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf(
			"مقایسه سرعت واقعی: دانلود داخل کشور (%s · %s) برابر %s با پینگ %.1f ms در برابر مسیر بین‌الملل (%s) برابر %s و پینگ %.1f ms.",
			domLabelFA, st.Domestic.Provider, domStreamsFA, st.DomesticTier.MedianMs,
			st.International.Provider, extStreamsFA, st.ForeignTier.MedianMs,
		))
	}
	if st.International.SingleStreamMbps > 0 && st.International.MultiStreamMbps > 0 {
		sum.IntlSingleStreamRatio = round2(st.International.SingleStreamMbps / st.International.MultiStreamMbps)
	}
	if sum.DNSSpoofed {
		if sum.BareIPDoHWorks {
			sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Plaintext DNS (ports 53 & 5353) returned spoofed sinkhole/SafeSearch IPs. Use bare-IP DoH %s.", sum.RecommendedDNS))
			sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("درخواست‌های DNS عادی (پورت‌های 53 و 5353) با آی‌پی جعلی مسموم می‌شوند؛ از DoH مبتنی بر IP خالص (%s) استفاده کنید.", sum.RecommendedDNS))
		} else {
			sum.FindingsEN = append(sum.FindingsEN, "Plaintext DNS (ports 53 & 5353) returned spoofed IPs and no bare-IP DoH endpoint responded; route DNS inside an encrypted tunnel.")
			sum.FindingsFA = append(sum.FindingsFA, "درخواست‌های DNS عادی (پورت‌های 53 و 5353) مسموم می‌شوند و هیچ DoH آی‌پی خالصی پاسخ نداد؛ DNS را داخل تانل رمزنگاری‌شده هدایت کنید.")
		}
	}
	if sum.Cloudflare1111H1Broken {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Cloudflare bare-IP DoH (1.1.1.1) failed over HTTP/1.1 while HTTP/2 succeeded; prefer %s for HTTP/1.1 clients.", sum.RecommendedDNS))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("سرویس DoH آی‌پی خالص Cloudflare (1.1.1.1) روی HTTP/1.1 شکست خورد اما روی HTTP/2 سالم است؛ برای کلاینت‌های HTTP/1.1 از %s استفاده کنید.", sum.RecommendedDNS))
	} else if !p.DoHIP1111.OK && sum.BareIPDoHWorks && sum.RecommendedDNS != "https://1.1.1.1/dns-query" {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Cloudflare bare-IP DoH (1.1.1.1) failed while alternative bare-IP DoH %s succeeded.", sum.RecommendedDNS))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("سرویس DoH آی‌پی خالص Cloudflare (1.1.1.1) پاسخ نداد اما گزینه جایگزین %s سالم است.", sum.RecommendedDNS))
	}
	if sum.IntlSingleStreamRatio > 0 && sum.IntlSingleStreamRatio < 0.70 && st.International.MultiStreamMbps >= 10 {
		pct := int(sum.IntlSingleStreamRatio * 100)
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Single-stream international download throttling detected: 1-conn %.2f Mbps vs multi-conn %.2f Mbps (%d%% of capacity).", st.International.SingleStreamMbps, st.International.MultiStreamMbps, pct))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("محدودیت سرعت تک‌کانکشن بین‌الملل شناسایی شد: تک‌کانکشن %.2f Mbps در برابر چندکانکشن %.2f Mbps (%d%% ظرفیت).", st.International.SingleStreamMbps, st.International.MultiStreamMbps, pct))
	}
	if sum.TCP53CleanFallback {
		srvList := strings.Join(cleanTCP53Servers, ", ")
		if srvList == "" {
			srvList = "1.1.1.1"
		}
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("DNS over TCP/53 (%s) returned clean unspoofed answers while UDP/53 was forged; pair tunnel DNS with TCP/53 bootstrap.", srvList))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("در حالی که UDP/53 مسموم شده، پرس‌وجوی TCP/53 (%s) پاسخ واقعی برمی‌گرداند؛ بهترین پشتیبان بوت‌استرپ است.", srvList))
	}
	if sum.AltPortsBlocked {
		sum.FindingsEN = append(sum.FindingsEN, "Standard TCP/443 is open while alternate HTTPS/VPN ports (8443/2083/51820) are blocked; run tunnels on TCP port 443.")
		sum.FindingsFA = append(sum.FindingsFA, "پورت استاندارد TCP/443 باز است اما پورت‌های جایگزین (8443/2083/51820) مسدود هستند؛ تانل خود را فقط روی پورت TCP 443 تنظیم کنید.")
	}
	if sum.QUICBlocked {
		sum.FindingsEN = append(sum.FindingsEN, "QUIC / DoQ UDP ports (443 & 853) dropped 100% while TCP/443 remained open; prefer TCP Reality (Vision/XHTTP) over UDP/Hysteria2.")
		sum.FindingsFA = append(sum.FindingsFA, "ترافیک QUIC و DoQ روی UDP (پورت‌های 443 و 853) مسدود است در حالی که TCP/443 باز است؛ پروتکل‌های مبتنی بر TCP Reality ارجحیت دارند.")
	}
	if sum.AntiFragTrapDetected {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Anti-Fragmentation RST trap detected on Cloudflare/CDN: standard rec_split_2/5 fails with forged RST, whereas %s (%s) bypasses it cleanly.", sum.BestEvasionMethod, sum.RecommendedFragment))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("تله ضدفرگمنت روی CDN کلودفلر شناسایی شد: فرگمنت مرسوم (rec_split_2/5) با TCP RST قطع می‌شود، اما برش ریز زیر ۵ بایت (%s / %s) به‌طور کامل عبور می‌کند.", sum.RecommendedFragment, sum.BestEvasionMethod))
	}
	if sum.CaseSensitiveSNIFilter {
		sum.FindingsEN = append(sum.FindingsEN, "Case-sensitive SNI inspection detected: mixed-case SNI (sni_upper_mixed) bypassed inline HTTP 302 interception.")
		sum.FindingsFA = append(sum.FindingsFA, "حساسیت فیلتر DPI به حروف بزرگ/کوچک تایید شد: تغییر الگوی حروف SNI بدون نیاز به فرگمنت از تزریق HTTP 302 عبور کرد.")
	}
	if sum.InlineHTTP302Injected {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Middlebox injected fake HTTP 302 redirects directly inside TLS/443 streams; %s bypasses interception.", sum.BestEvasionMethod))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("سامانه DPI به‌جای ریست ساده، ریدایرکت جعلی HTTP 302 را مستقیماً داخل سوکت TLS پورت 443 تزریق می‌کند؛ روش %s از آن عبور می‌کند.", sum.BestEvasionMethod))
	}
	if sum.SNIResetConfirmed {
		if synTrapConfirmed {
			if sum.BestEvasionMethod != "none_needed" {
				sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Dual-server synthetic 404 trap confirmed mid-path SNI interception; %s bypasses interception.", sum.BestEvasionMethod))
				sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("آزمون دو-سروری SNI مصنوعی تزریق میان‌راه را تایید کرد؛ روش %s برای دور زدن موثر است.", sum.BestEvasionMethod))
			} else {
				sum.FindingsEN = append(sum.FindingsEN, "Dual-server synthetic 404 trap confirmed mid-path SNI interception.")
				sum.FindingsFA = append(sum.FindingsFA, "آزمون دو-سروری SNI مصنوعی تزریق میان‌راه را تایید کرد.")
			}
		} else {
			if sum.BestEvasionMethod != "none_needed" {
				sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("Active mid-path TCP RST injection confirmed on TLS SNI probes; %s bypasses interception.", sum.BestEvasionMethod))
				sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("تزریق فعال TCP RST میان‌راه روی پروب‌های TLS SNI تایید شد؛ روش %s برای دور زدن موثر است.", sum.BestEvasionMethod))
			} else {
				sum.FindingsEN = append(sum.FindingsEN, "Active mid-path TCP RST injection confirmed on TLS SNI probes.")
				sum.FindingsFA = append(sum.FindingsFA, "تزریق فعال TCP RST میان‌راه روی پروب‌های TLS SNI تایید شد.")
			}
		}
	}
	if sum.FastlyStalledCount > 0 {
		healthyEN := sum.FastlyHealthyPOP
		healthyFA := sum.FastlyHealthyPOP
		if healthyEN == "" {
			healthyEN = "none (all tested POPs stalled)"
			healthyFA = "هیچ‌کدام (همه نودهای آزموده‌شده قفل شدند)"
		}
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("%d Fastly POP(s) stalled mid-download (5.5 KB, ~41 KB, 128 KB or 256-512 KB thresholds, breaking apt/pip); healthy POP: %s.", sum.FastlyStalledCount, healthyEN))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("%d سرور Fastly روی دانلود کامل (حد 5.5 KB، ~41 KB، 128 KB یا 256-512 KB) قفل می‌شوند که باعث خطای apt و pip است؛ نود سالم: %s.", sum.FastlyStalledCount, healthyFA))
	}
	if sum.CloudBlockedCount > 0 {
		sum.FindingsEN = append(sum.FindingsEN, fmt.Sprintf("%d of %d cloud providers unreachable directly (e.g. Linode/DO/OVH blackholed); enable CDN fallback when hosting on affected ASNs.", sum.CloudBlockedCount, sum.CloudTotalCount))
		sum.FindingsFA = append(sum.FindingsFA, fmt.Sprintf("%d از %d دیتاسنتر ابری مسدود یا دچار تایم‌اوت هستند؛ برای سرورهای آسیب‌دیده حتماً از CDN یا رنج سالم استفاده کنید.", sum.CloudBlockedCount, sum.CloudTotalCount))
	}

	buildAggressivePlaybook(&sum, rep, d, cleanTCP53Servers)
	return sum
}

func isConfirmedHTTPBlockSig(sig string) bool {
	return strings.HasPrefix(sig, "ISP_HTTP_BLOCKPAGE") || sig == "TCP_RST_ON_HTTP"
}

func isActiveDPIOutcome(outcome string) bool {
	return outcome == "TCP_RST_INJECTED" || strings.HasPrefix(outcome, "RAW_HTTP_")
}

func buildAggressivePlaybook(sum *DiagnosisSummary, rep *Report, d map[string]TLSResult, cleanTCP53 []string) {
	if sum.RootCauseVerdict == "CLEAN_UNFILTERED_CONNECTION" {
		sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "Path is clean; direct WireGuard, Hysteria2, and standard TLS require no aggressive splitting.")
		sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "مسیر فعلی بدون فیلترینگ است؛ پروتکل‌های مستقیم بدون فرگمنت قابل استفاده هستند.")
		return
	}
	if d != nil && d["x_clean_sni_reality"].OK {
		sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "Primary Transport: Use VLESS + Reality (XHTTP or Vision) on TCP/443 with a clean, unblocked SNI — verified 100% passable here without fragmentation traps.")
		sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "اولویت اول (پروتکل مقاوم): VLESS + Reality (XHTTP یا Vision) روی TCP/443 با SNI سالم؛ بدون درگیر شدن با تله فرگمنت مستقیماً عبور می‌کند.")
	}
	if sum.AntiFragTrapDetected {
		sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "Countering Anti-Frag Trap: Classic record-level splits (rec_split_2/5, tlshello,10-30) trigger forged TCP RST on Cloudflare IPs here. Switch fragment parameters to sub-5B TLS record-header split (tlshello,1-5,5-15), 2-byte TCP pacing, or 10-record micro-fragmentation.")
		sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "دورزدن تله ضدفرگمنت (حیاتی): برخلاف تنظیمات قدیمی، فرگمنت معمولی (10-30 / rec_split_2) روی کلودفلر این اپراتور پکت RST می‌خورد! از برش زیر ۵ بایت هدر TLS (tlshello,1-5,5-15) یا میکرورکورد ۱۰تایی (rec_split_10) و split_2b استفاده کنید.")
	} else if sum.BestEvasionMethod != "none_needed" && len(sum.WorkingEvasions) > 0 {
		sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, fmt.Sprintf("Verified Bypass Order: Prefer %s (%s) over raw TLS whenever routing through CDN TLS tunnels.", sum.BestEvasionMethod, sum.RecommendedFragment))
		sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, fmt.Sprintf("روش فرگمنت تاییدشده برای تانل CDN: تنظیم %s (%s) بر پایه آزمایش واقعی این خط.", sum.RecommendedFragment, sum.BestEvasionMethod))
	}
	if sum.CaseSensitiveSNIFilter {
		sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "DPI Parser Weakness (Mixed-Case SNI): The active inline HTTP 302 inspector matches SNI case-sensitively and lets mixed-case hostnames pass.")
		sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "نقطه ضعف پارسر DPI: سامانه تزریق HTTP 302 به حروف بزرگ و کوچک SNI حساس است (تست sni_upper_mixed بدون فرگمنت عبور کرد).")
	}
	if sum.DNSSpoofed {
		if sum.BareIPDoHWorks {
			sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, fmt.Sprintf("DNS Survival: Use working bare-IP DoH (%s) + tunnel DNS; avoid plaintext UDP/53 and domain DoH.", sum.RecommendedDNS))
			sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, fmt.Sprintf("بقا در لایه DNS: از DoH مبتنی بر آی‌پی (%s) یا DNS داخل تانل استفاده کنید و سراغ UDP/53 نروید.", sum.RecommendedDNS))
		} else if sum.TCP53CleanFallback {
			srv := strings.Join(cleanTCP53, ", ")
			sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, fmt.Sprintf("DNS Survival: All DoH/DoT/QUIC probes failed directly; force all client DNS inside the encrypted tunnel, and use TCP/53 (%s) only for initial endpoint resolution.", srv))
			sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, fmt.Sprintf("بقا در لایه DNS: چون DoH و DoT مستقیم مسدودند، تمام DNS کاربر را داخل تانل ببرید و برای Resolve اولیه سرور فقط از TCP/53 روی (%s) کمک بگیرید.", srv))
		} else {
			sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "DNS Survival: Both UDP/53 and TCP/53 are hijacked and direct DoH/DoT failed — resolve endpoints inside the tunnel or via hard-coded server IPs.")
			sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "بقا در لایه DNS: هم UDP/53 و هم TCP/53 و DoH مسدود یا مسموم هستند — آدرس سرور را با IP مستقیم وارد کرده و DNS را کاملاً داخل تانل ببندید.")
		}
	}
	if sum.QUICBlocked {
		sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "Transport Selection: QUIC/UDP 443 and DoQ/853 are blackholed; avoid Hysteria2/TUIC/HTTP3 direct modes unless wrapped inside TCP Reality.")
		sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "انتخاب پروتکل انتقال: ترافیک UDP/QUIC روی 443 و 853 کامل دراپ می‌شود؛ از Hysteria2 و TUIC مستقیم دوری کرده و روی TCP/443 بمانید.")
	}
	if sum.FastlyStalledCount > 0 {
		if sum.FastlyHealthyPOP != "" {
			sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, fmt.Sprintf("Package Manager Rescue (apt/pip/GitHub): Pin healthy Fastly POP %s in /etc/hosts or proxy package managers.", sum.FastlyHealthyPOP))
			sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, fmt.Sprintf("نجات apt/pip و مخازن: فقط نود سالم %s بدون قفل دانلود شد؛ آی‌پی‌های مرده Fastly را با پین یا پروکسی دور بزنید.", sum.FastlyHealthyPOP))
		} else {
			sum.AggressivePlaybookEN = append(sum.AggressivePlaybookEN, "Package Manager Rescue: All tested Fastly POPs stalled; route apt, pip, and releases through the tunnel proxy.")
			sum.AggressivePlaybookFA = append(sum.AggressivePlaybookFA, "نجات apt/pip: تمام نودهای آزموده‌شده Fastly قفل شدند؛ دانلود بسته‌ها را از طریق پروکسی تانل هدایت کنید.")
		}
	}
}
