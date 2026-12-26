package filternetdiag

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/v7lthronyx1/filternet/pkg/filternet"
)

func RunScan(ctx context.Context, regionID string, mode ScanMode, vpnActive bool, onProgress func(ProgressEvent)) (*ScanOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	regionJSON, normRegion, err := LoadRegionJSON(regionID)
	if err != nil {
		return nil, err
	}

	var timeout time.Duration
	opts := filternet.Options{
		Lang:             "en",
		Region:           normRegion,
		RegionConfigJSON: regionJSON,
		RedactIP:         true,
	}

	switch mode {
	case ModePreflight:
		timeout = 9 * time.Second
		opts.Quick = true
		opts.SkipSpeedtest = true
	case ModeFull:
		timeout = 75 * time.Second
		opts.Quick = false
		opts.SkipSpeedtest = false
		opts.SpeedtestDuration = 4 * time.Second
	default:
		mode = ModeQuick
		timeout = 35 * time.Second
		opts.Quick = true
		opts.SkipSpeedtest = true
	}

	if deadline, hasDeadline := ctx.Deadline(); !hasDeadline || time.Until(deadline) > timeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	if onProgress != nil {
		opts.OnProgress = func(p filternet.Progress) {
			onProgress(ProgressEvent{
				Phase:     p.Stage,
				Completed: p.Percent,
				Total:     100,
				Message:   p.Detail,
				Running:   p.Percent < 100,
			})
		}
	}

	start := time.Now()
	rep, err := filternet.Run(ctx, opts)
	if err != nil {
		return nil, err
	}
	if rep == nil {
		return nil, fmt.Errorf("filternet returned an empty report")
	}

	fp := ComputeNetworkFingerprint()
	summary := ParseReport(rep, normRegion, fp, mode == ModePreflight || mode == ModeQuick, false, vpnActive)
	summary.DurationMs = time.Since(start).Milliseconds()
	rec := Recommend(summary)

	return &ScanOutcome{
		Summary:        summary,
		Recommendation: rec,
		Report:         rep,
	}, nil
}

func ParseReport(rep *filternet.Report, regionID, fingerprint string, isPartial, cached, vpnActive bool) ParsedSummary {
	if rep == nil {
		return ParsedSummary{
			Version:            filternet.Version,
			Region:             NormalizeRegionID(regionID),
			Severity:           "LOW",
			Verdict:            "CLEAN_UNFILTERED_CONNECTION",
			IsClean:            true,
			NetworkFingerprint: fingerprint,
			IsPartial:          isPartial,
			Cached:             cached,
			VPNActiveWarning:   vpnActive,
		}
	}
	s := rep.Summary
	ver := rep.Version
	if ver == "" {
		ver = filternet.Version
	}
	reg := rep.Region
	if reg == "" {
		reg = NormalizeRegionID(regionID)
	}
	sev := strings.ToUpper(strings.TrimSpace(s.CensorshipSeverity))
	switch sev {
	case "EXTREME", "HIGH", "MODERATE", "LOW":
	default:
		sev = "LOW"
	}

	var workingDoT []string
	if rep.Protocols.DoT1111.TLSOK {
		workingDoT = append(workingDoT, "tls://1.1.1.1:853")
	}
	if rep.Protocols.DoTAdGuard.TLSOK {
		workingDoT = append(workingDoT, "tls://94.140.14.14:853")
	}

	workingDoH := append([]string{}, s.WorkingBareIPDoH...)
	workingEvasions := append([]string{}, s.WorkingEvasions...)
	blockedEvasions := append([]string{}, s.BlockedEvasions...)
	flags := append([]string{}, s.DPIFingerprint...)
	findingsEN := append([]string{}, s.FindingsEN...)
	findingsFA := append([]string{}, s.FindingsFA...)

	cfCode := rep.HTTPSStatus.HTTPCode
	cfReachable := rep.HTTPSStatus.OK || (cfCode >= 200 && cfCode < 400)

	isClean := s.RootCauseVerdict == "CLEAN_UNFILTERED_CONNECTION" ||
		(sev == "LOW" && !s.SNIResetConfirmed && !s.InlineHTTP302Injected && !s.AntiFragTrapDetected && !s.DNSSpoofed && !s.QUICBlocked)

	domMbps := rep.Speedtest.Domestic.DownloadMbps
	forMbps := rep.Speedtest.International.DownloadMbps
	hasSpeed := rep.Speedtest.Domestic.OK || rep.Speedtest.International.OK || domMbps > 0 || forMbps > 0

	scannedAt := rep.GeneratedAtUTC
	if scannedAt == "" {
		scannedAt = time.Now().UTC().Format(time.RFC3339)
	}

	allEncryptedDNSBlocked := s.DomainDoHBlocked && !s.BareIPDoHWorks && s.DoTBlocked

	return ParsedSummary{
		Version:              ver,
		Region:               reg,
		Score:                s.HealthScore,
		Severity:             sev,
		Verdict:              s.RootCauseVerdict,
		Evasion:              s.BestEvasionMethod,
		HeadlineEN:           s.HeadlineEN,
		HeadlineFA:           s.HeadlineFA,
		FindingsEN:           nonNilStrings(findingsEN),
		FindingsFA:           nonNilStrings(findingsFA),
		Flags:                nonNilStrings(flags),
		IsClean:              isClean,
		SNIReset:             s.SNIResetConfirmed,
		InlineHTTP302:        s.InlineHTTP302Injected,
		AntiFragTrap:         s.AntiFragTrapDetected,
		CaseSensitiveSNI:     s.CaseSensitiveSNIFilter,
		HTTPSRRStripped:      s.HTTPSRRStripped,
		QUICBlocked:          s.QUICBlocked,
		DoTBlocked:           s.DoTBlocked,
		DomainDoHBlocked:     s.DomainDoHBlocked,
		BareIPDoHWorks:       s.BareIPDoHWorks,
		DNSPoisoned:          s.DNSSpoofed,
		AltPortsBlocked:      s.AltPortsBlocked,
		AllEncryptedDNSBlock: allEncryptedDNSBlocked,
		CloudflareReachable:  cfReachable,
		CloudflareHTTPCode:   cfCode,
		FastlyStalledCount:   s.FastlyStalledCount,
		CloudBlockedCount:    s.CloudBlockedCount,
		CloudTotalCount:      s.CloudTotalCount,
		WorkingDoH:           nonNilStrings(workingDoH),
		WorkingDoT:           nonNilStrings(workingDoT),
		WorkingEvasions:      nonNilStrings(workingEvasions),
		BlockedEvasions:      nonNilStrings(blockedEvasions),
		RecommendedDNS:       s.RecommendedDNS,
		RecommendedFragment:  s.RecommendedFragment,
		SpeedDomesticMbps:    domMbps,
		SpeedForeignMbps:     forMbps,
		SpeedRatio:           rep.Speedtest.DownloadRatio,
		HasSpeed:             hasSpeed,
		ScannedAt:            scannedAt,
		IsPartial:            isPartial,
		Cached:               cached,
		NetworkFingerprint:   fingerprint,
		VPNActiveWarning:     vpnActive,
	}
}

func RenderHTMLReport(rep *filternet.Report) ([]byte, error) {
	return filternet.RenderHTMLBytes(rep)
}

func FormatSummaryText(s ParsedSummary, rec Recommendation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FilterNet v%s | region=%s | score=%d/100 | severity=%s | verdict=%s\n",
		s.Version, s.Region, s.Score, s.Severity, s.Verdict)
	fmt.Fprintf(&b, "evasion=%s | flags=%s\n", s.Evasion, strings.Join(s.Flags, ", "))
	fmt.Fprintf(&b, "dns_poisoned=%t | sni_reset=%t | http302=%t | anti_frag_trap=%t | ech_stripped=%t | quic_blocked=%t\n",
		s.DNSPoisoned, s.SNIReset, s.InlineHTTP302, s.AntiFragTrap, s.HTTPSRRStripped, s.QUICBlocked)
	if len(s.WorkingDoH) > 0 {
		fmt.Fprintf(&b, "working_doh=%s\n", strings.Join(s.WorkingDoH, ", "))
	}
	if len(s.WorkingDoT) > 0 {
		fmt.Fprintf(&b, "working_dot=%s\n", strings.Join(s.WorkingDoT, ", "))
	}
	if s.HasSpeed {
		fmt.Fprintf(&b, "speed_domestic=%.2fMbps | speed_foreign=%.2fMbps | ratio=%.2fx\n",
			s.SpeedDomesticMbps, s.SpeedForeignMbps, s.SpeedRatio)
	}
	if len(rec.ReasonsEN) > 0 {
		fmt.Fprintf(&b, "recommendations:\n")
		for _, r := range rec.ReasonsEN {
			fmt.Fprintf(&b, "  - %s\n", r)
		}
	}
	fmt.Fprintf(&b, "credit: %s (%s)\n", filternet.AppName, filternet.RepoURL)
	return b.String()
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
