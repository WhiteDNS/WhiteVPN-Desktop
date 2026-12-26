package filternet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"math"
	"sort"
	"strings"
)

type htmlRow struct {
	Key    string
	ValA   string
	ValB   string
	Status string
	OK     bool
}

type htmlViewData struct {
	Report       *Report
	InitialLang  string
	InitialDir   string
	VerdictClass string
	ScoreColor   string
	SpeedSVG     template.HTML
	DNSRows      []htmlRow
	ProtoRows    []htmlRow
	DPIRows      []htmlRow
	FastlyRows   []htmlRow
	CloudRows    []htmlRow
	RawJSON           string
	IRSamplesN        int
	EXTSamplesN       int
	HasCloud          bool
	SignedLatencyDiff string
	DomesticLabelEN   string
	DomesticLabelFA   string
}

func RenderHTMLBytes(rep *Report) ([]byte, error) {
	if rep == nil {
		return nil, fmt.Errorf("nil report")
	}
	vd := buildHTMLViewData(rep)
	tpl, err := template.New("report").Parse(forensicReportHTMLTemplate)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, vd); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildHTMLViewData(rep *Report) htmlViewData {
	lang := rep.Lang
	if lang != "en" {
		lang = "fa"
	}
	dir := "rtl"
	if lang == "en" {
		dir = "ltr"
	}
	vClass := "warn"
	if rep.Summary.CensorshipSeverity == "EXTREME" || rep.Summary.CensorshipSeverity == "HIGH" {
		vClass = "danger"
	} else if rep.Summary.CensorshipSeverity == "LOW" {
		vClass = "good"
	}
	sCol := "#0F766E"
	if rep.Summary.HealthScore < 50 {
		sCol = "#D9381E"
	} else if rep.Summary.HealthScore < 80 {
		sCol = "#B45309"
	}

	var dnsKeys []string
	for k := range rep.DNS {
		dnsKeys = append(dnsKeys, k)
	}
	sort.Strings(dnsKeys)
	dnsRows := make([]htmlRow, 0, len(dnsKeys))
	for _, k := range dnsKeys {
		r := rep.DNS[k]
		ok := strings.HasPrefix(r.Verdict, "OK")
		dnsRows = append(dnsRows, htmlRow{
			Key:    k,
			ValA:   fmt.Sprintf("%s:%d/%s", r.Server, r.Port, strings.ToUpper(r.Proto)),
			ValB:   fmt.Sprintf("%.1f ms", r.RTTMs),
			Status: r.Verdict,
			OK:     ok,
		})
	}

	p := rep.Protocols
	protoRows := []htmlRow{
		{Key: "PortQuiz TCP (443 / 853 / 51820)", ValA: p.PortQuizIP, ValB: fmt.Sprintf("%.0f / %.0f / %.0f ms", p.PortQuiz443.RTTMs, p.PortQuiz853.RTTMs, p.PortQuiz51820.RTTMs), Status: fmt.Sprintf("%t / %t / %t", p.PortQuiz443.OK, p.PortQuiz853.OK, p.PortQuiz51820.OK), OK: p.PortQuiz443.OK && p.PortQuiz853.OK && p.PortQuiz51820.OK},
		{Key: "PortQuiz Alt HTTPS (2083 / 8443)", ValA: p.PortQuizIP, ValB: fmt.Sprintf("%.0f / %.0f ms", p.PortQuiz2083.RTTMs, p.PortQuiz8443.RTTMs), Status: boolPairLabel(p.PortQuiz2083.OK, p.PortQuiz8443.OK), OK: p.PortQuiz2083.OK && p.PortQuiz8443.OK},
		{Key: "DoT TLS 853 (1.1.1.1 / AdGuard)", ValA: "TCP/853", ValB: fmt.Sprintf("%.0f / %.0f ms", p.DoT1111.RTTMs, p.DoTAdGuard.RTTMs), Status: boolPairLabel(p.DoT1111.TLSOK, p.DoTAdGuard.TLSOK), OK: p.DoT1111.TLSOK || p.DoTAdGuard.TLSOK},
		{Key: "DoQ UDP 853 (AdGuard QUIC)", ValA: "94.140.14.14:853", ValB: fmt.Sprintf("%.0f ms (%d B)", p.DoQAdGuard853.RTTMs, p.DoQAdGuard853.Bytes), Status: passOrBlocked(p.DoQAdGuard853.OK, p.DoQAdGuard853.Err), OK: p.DoQAdGuard853.OK},
		{Key: "HTTP/3 QUIC UDP 443 (Cloudflare)", ValA: "104.16.132.229:443", ValB: fmt.Sprintf("%.0f ms (%d B)", p.QUICCF443.RTTMs, p.QUICCF443.Bytes), Status: passOrBlocked(p.QUICCF443.OK, p.QUICCF443.Err), OK: p.QUICCF443.OK},
		{Key: "Bare-IP DoH 1.1.1.1 (H1 / H2)", ValA: "HTTPS/443", ValB: fmt.Sprintf("HTTP %d / %d", p.DoHIP1111.HTTPCode, p.DoHIP1111H2.HTTPCode), Status: boolPairLabel(p.DoHIP1111.OK, p.DoHIP1111H2.OK), OK: p.DoHIP1111.OK || p.DoHIP1111H2.OK},
		{Key: "Bare-IP DoH Alt (8.8.8.8 / 9.9.9.9 H2 / AdGuard)", ValA: "RFC 8484", ValB: fmt.Sprintf("%d / %d / %d", p.DoHIP8888.HTTPCode, p.DoHIP9999.HTTPCode, p.DoHIPAdGuard.HTTPCode), Status: fmt.Sprintf("%t / %t / %t", p.DoHIP8888.OK, p.DoHIP9999.OK, p.DoHIPAdGuard.OK), OK: p.DoHIP8888.OK || p.DoHIP9999.OK || p.DoHIPAdGuard.OK},
		{Key: "Domain DoH (cloudflare-dns.com / dns.google)", ValA: "HTTPS SNI", ValB: fmt.Sprintf("HTTP %d / %d", p.DoHDomainCF.HTTPCode, p.DoHDomainGoogle.HTTPCode), Status: boolPairLabel(p.DoHDomainCF.OK, p.DoHDomainGoogle.OK), OK: p.DoHDomainCF.OK || p.DoHDomainGoogle.OK},
		{Key: "NTP Time Sync (Google / Cloudflare)", ValA: "UDP/123", ValB: fmt.Sprintf("%.0f / %.0f ms", p.NTPGoogle.RTTMs, p.NTPCloudflare.RTTMs), Status: boolPairLabel(p.NTPGoogle.OK, p.NTPCloudflare.OK), OK: p.NTPGoogle.OK && p.NTPCloudflare.OK},
	}

	dpiOrder := []string{
		"synthetic_hetzner_404", "synthetic_vultr_404", "synthetic_hetzner_ctrl",
		"x_normal", "x_ech_grease", "cf_clean_rec_split_2",
		"x_split_5b", "x_rec_hdr_split", "x_split_2b", "x_rec_split_10",
		"x_sni_mixed_case", "x_pad_before_sni", "x_clean_sni_reality",
		"x_rec_split_2", "x_rec_split_5",
		"do_spaces_normal", "do_spaces_split_2b", "do_spaces_rec_split_2",
		"do_spaces_rec_hdr_split", "do_spaces_sni_mixed", "cloudflare_tls",
	}
	var dpiRows []htmlRow
	for _, k := range dpiOrder {
		if r, ok := rep.DPI[k]; ok {
			dpiRows = append(dpiRows, htmlRow{
				Key:    k,
				ValA:   fmt.Sprintf("TCP %.1f ms", r.TCPMs),
				ValB:   fmt.Sprintf("TLS %.1f ms", r.TLSMs),
				Status: r.Outcome,
				OK:     r.OK,
			})
		}
	}
	if rep.HTTPBlock.BlockSig != "" || rep.HTTPBlock.Status != 0 {
		httpBlocked := isConfirmedHTTPBlockSig(rep.HTTPBlock.BlockSig)
		statusText := nonEmpty(rep.HTTPBlock.BlockSig, "CLEAN")
		if rep.HTTPBlock.BlockSig != "" && !httpBlocked {
			statusText = rep.HTTPBlock.BlockSig + " (ORIGIN)"
		}
		dpiRows = append(dpiRows, htmlRow{
			Key:    "http_80_blockpage_check",
			ValA:   "TCP/80",
			ValB:   fmt.Sprintf("HTTP %d", rep.HTTPBlock.Status),
			Status: statusText,
			OK:     !httpBlocked,
		})
	}
	dpiRows = append(dpiRows, htmlRow{
		Key:    "cloudflare_https_origin",
		ValA:   "104.16.132.229:443",
		ValB:   fmt.Sprintf("%.0f ms", rep.HTTPSStatus.ElapsedMs),
		Status: fmt.Sprintf("HTTP %d", rep.HTTPSStatus.HTTPCode),
		OK:     rep.HTTPSStatus.OK,
	})

	fastlyOrder := []string{
		"151.101.18.132_4k", "151.101.18.132_20k", "146.75.118.132_20k", "151.101.130.132_20k",
		"151.101.18.132_full", "151.101.130.132_full", "151.101.66.132_full", "146.75.118.132_full",
		"151.101.2.132_full", "151.101.194.132_full",
	}
	var fastlyRows []htmlRow
	for _, k := range fastlyOrder {
		if fr, ok := rep.Fastly[k]; ok {
			fastlyRows = append(fastlyRows, htmlRow{
				Key:    k,
				ValA:   fmt.Sprintf("%d B", fr.Bytes),
				ValB:   fmt.Sprintf("%.2f Mbps", fr.Mbps),
				Status: fmt.Sprintf("rc=%d (%s)", fr.RC, fr.StallStage),
				OK:     !fr.Stalled,
			})
		}
	}

	var cloudKeys []string
	for k := range rep.Cloud {
		cloudKeys = append(cloudKeys, k)
	}
	sort.Strings(cloudKeys)
	cloudRows := make([]htmlRow, 0, len(cloudKeys))
	for _, k := range cloudKeys {
		cr := rep.Cloud[k]
		rtt := cr.TLSMs
		if rtt == 0 {
			rtt = cr.TCPMs
		}
		cloudRows = append(cloudRows, htmlRow{
			Key:    k,
			ValA:   "TCP/443",
			ValB:   fmt.Sprintf("%.1f ms", rtt),
			Status: cr.Outcome,
			OK:     cr.OK,
		})
	}

	diffStr := fmt.Sprintf("%.1f ms", rep.Speedtest.LatencyDiffMs)
	if rep.Speedtest.LatencyDiffMs >= 0 {
		diffStr = "+" + diffStr
	}
	rawBytes, _ := json.MarshalIndent(rep, "", "  ")
	return htmlViewData{
		Report:            rep,
		InitialLang:       lang,
		InitialDir:        dir,
		VerdictClass:      vClass,
		ScoreColor:        sCol,
		SpeedSVG:          template.HTML(buildSpeedSVG(rep.Speedtest.Domestic.SamplesMbps, rep.Speedtest.International.SamplesMbps)),
		DNSRows:           dnsRows,
		ProtoRows:         protoRows,
		DPIRows:           dpiRows,
		FastlyRows:        fastlyRows,
		CloudRows:         cloudRows,
		RawJSON:           string(rawBytes),
		IRSamplesN:        len(rep.Speedtest.Domestic.SamplesMbps),
		EXTSamplesN:       len(rep.Speedtest.International.SamplesMbps),
		HasCloud:          len(cloudRows) > 0,
		SignedLatencyDiff: diffStr,
		DomesticLabelEN:   nonEmpty(rep.RegionLabelEN, "Domestic"),
		DomesticLabelFA:   nonEmpty(rep.RegionLabelFA, "داخل کشور"),
	}
}

func boolPairLabel(a, b bool) string {
	return fmt.Sprintf("%t / %t", a, b)
}

func passOrBlocked(ok bool, errMsg string) string {
	if ok {
		return "OK"
	}
	if errMsg == "" {
		return "BLOCKED / TIMEOUT"
	}
	if len(errMsg) > 48 {
		return errMsg[:48] + "..."
	}
	return errMsg
}

func nonEmpty(v, fb string) string {
	if v != "" {
		return v
	}
	return fb
}

func buildSpeedSVG(ir, ext []float64) string {
	const w, h = 620.0, 178.0
	const padL, padR, padT, padB = 46.0, 16.0, 14.0, 24.0
	plotW := w - padL - padR
	plotH := h - padT - padB

	maxVal := 10.0
	for _, v := range ir {
		if v > maxVal {
			maxVal = v
		}
	}
	for _, v := range ext {
		if v > maxVal {
			maxVal = v
		}
	}
	maxVal = math.Ceil(maxVal*1.15/5.0) * 5.0
	if maxVal < 5.0 {
		maxVal = 5.0
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf(`<svg viewBox="0 0 %.0f %.0f" class="spd-svg" role="img" aria-label="Domestic vs International throughput curve">`, w, h))
	for step := 0; step <= 4; step++ {
		frac := float64(step) / 4.0
		y := padT + plotH*(1.0-frac)
		val := maxVal * frac
		b.WriteString(fmt.Sprintf(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#E2DED4" stroke-width="1"/>`, padL, y, w-padR, y))
		b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" text-anchor="end" fill="#5A5F6B" font-size="10" font-family="monospace">%.0f</text>`, padL-6, y+3.5, val))
	}

	drawSeries := func(vals []float64, stroke, fill string, dashed bool) {
		if len(vals) == 0 {
			return
		}
		pts := make([]string, 0, len(vals))
		area := make([]string, 0, len(vals)+2)
		n := len(vals)
		for i, v := range vals {
			x := padL
			if n > 1 {
				x = padL + (float64(i)/float64(n-1))*plotW
			} else {
				x = padL + plotW*0.5
			}
			y := padT + plotH*(1.0-(v/maxVal))
			pt := fmt.Sprintf("%.1f,%.1f", x, y)
			pts = append(pts, pt)
			area = append(area, pt)
		}
		if fill != "" && len(vals) > 1 {
			area = append([]string{fmt.Sprintf("%.1f,%.1f", padL, padT+plotH)}, area...)
			area = append(area, fmt.Sprintf("%.1f,%.1f", padL+plotW, padT+plotH))
			b.WriteString(fmt.Sprintf(`<polygon points="%s" fill="%s" opacity="0.14"/>`, strings.Join(area, " "), html.EscapeString(fill)))
		}
		dashAttr := ""
		if dashed {
			dashAttr = ` stroke-dasharray="6,4"`
		}
		if len(vals) == 1 {
			x := padL + plotW*0.5
			y := padT + plotH*(1.0-(vals[0]/maxVal))
			b.WriteString(fmt.Sprintf(`<circle cx="%.1f" cy="%.1f" r="4" fill="%s"/>`, x, y, stroke))
		} else {
			b.WriteString(fmt.Sprintf(`<polyline fill="none" stroke="%s" stroke-width="2.6"%s points="%s"/>`, stroke, dashAttr, strings.Join(pts, " ")))
		}
	}

	drawSeries(ir, "#0F766E", "#0F766E", false)
	drawSeries(ext, "#E84C1E", "#E84C1E", true)

	b.WriteString(fmt.Sprintf(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#111214" stroke-width="1.4"/>`, padL, padT+plotH, w-padR, padT+plotH))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" fill="#5A5F6B" font-size="10" font-family="monospace">0s</text>`, padL, h-6))
	b.WriteString(fmt.Sprintf(`<text x="%.1f" y="%.1f" text-anchor="end" fill="#5A5F6B" font-size="10" font-family="monospace">Mbps / End</text>`, w-padR, h-6))
	b.WriteString(`</svg>`)
	return b.String()
}

const forensicReportHTMLTemplate = `<!DOCTYPE html>
<html lang="{{.InitialLang}}" dir="{{.InitialDir}}" id="doc-root">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.Report.App}} v{{.Report.Version}} Forensic Report — {{.Report.ReportID}}</title>
<style>
:root {
  --bg: #F4F0E8;
  --card: #FFFFFF;
  --ink: #111317;
  --muted: #525763;
  --line: #111317;
  --subtle: #E2DDD2;
  --orange: #E84C1E;
  --teal: #0F766E;
  --blue: #1652C5;
  --amber: #B45309;
  --dark: #15181E;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 20px;
  background: var(--bg);
  color: var(--ink);
  font-family: "Vazirmatn FD", "Vazirmatn", -apple-system, BlinkMacSystemFont, "Segoe UI", Tahoma, Arial, sans-serif;
  line-height: 1.55;
}
.mono {
  font-family: ui-monospace, "JetBrains Mono", "Cascadia Code", Consolas, monospace;
  direction: ltr;
  unicode-bidi: isolate;
}
.nowrap {
  white-space: nowrap;
  direction: ltr;
  unicode-bidi: isolate;
}
.wrap {
  max-width: 1120px;
  margin: 0 auto;
}
.header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  border-bottom: 3px solid var(--line);
  padding-bottom: 14px;
  margin-bottom: 18px;
}
.brand-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.badge {
  display: inline-block;
  padding: 2px 7px;
  font-size: 11px;
  font-weight: 800;
  border: 2px solid var(--line);
  text-transform: uppercase;
  white-space: nowrap;
  direction: ltr;
  unicode-bidi: isolate;
}
.badge-orange { background: var(--orange); color: #FFF; }
.badge-dark { background: var(--ink); color: #F4F0E8; }
.badge-blue { background: var(--blue); color: #FFF; }
.badge-ok { background: #DCFCE7; color: #065F46; border-color: #065F46; }
.badge-bad { background: #FEE2E2; color: #991B1B; border-color: #991B1B; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.btn {
  background: var(--card);
  color: var(--ink);
  border: 2px solid var(--line);
  box-shadow: 3px 3px 0 var(--line);
  padding: 6px 12px;
  font-weight: 800;
  font-size: 13px;
  cursor: pointer;
  font-family: inherit;
}
.btn:active {
  transform: translate(1px, 1px);
  box-shadow: 2px 2px 0 var(--line);
}
.btn-accent {
  background: var(--orange);
  color: #FFF;
}
.hero-card {
  background: var(--card);
  border: 2px solid var(--line);
  box-shadow: 6px 6px 0 var(--line);
  padding: 18px 20px;
  margin-bottom: 18px;
}
.hero-card.danger { border-top: 8px solid var(--orange); }
.hero-card.warn { border-top: 8px solid var(--amber); }
.hero-card.good { border-top: 8px solid var(--teal); }
.hero-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
}
.hero-title {
  margin: 6px 0;
  font-size: 24px;
  font-weight: 900;
  line-height: 1.3;
}
.score-box {
  min-width: 132px;
  text-align: center;
  border: 2px solid var(--line);
  padding: 10px 14px;
  background: var(--bg);
}
.score-val {
  font-size: 32px;
  font-weight: 900;
  line-height: 1.05;
}
.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 14px;
  margin-bottom: 18px;
}
.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 16px;
  margin-bottom: 18px;
}
.grid-3 > *, .grid-2 > * {
  min-width: 0;
}
.card {
  background: var(--card);
  border: 2px solid var(--line);
  box-shadow: 4px 4px 0 var(--line);
  padding: 15px 16px;
  margin-bottom: 18px;
}
.card-title {
  font-size: 16px;
  font-weight: 900;
  margin: 0 0 10px 0;
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 2px solid var(--subtle);
  padding-bottom: 6px;
}
.metric-big {
  font-size: 28px;
  font-weight: 900;
  line-height: 1.15;
}
.muted {
  color: var(--muted);
  font-size: 13px;
}
.findings-list {
  margin: 10px 0 0 0;
  padding-inline-start: 20px;
}
.findings-list li {
  margin-bottom: 5px;
  font-size: 14px;
}
.spd-box-ir {
  border-inline-start: 6px solid var(--teal);
}
.spd-box-ext {
  border-inline-start: 6px solid var(--orange);
}
.spd-svg {
  width: 100%;
  max-height: 195px;
  display: block;
}
.legend {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 13px;
  font-weight: 700;
  margin-top: 6px;
}
.dot {
  display: inline-block;
  width: 12px;
  height: 12px;
  vertical-align: middle;
  margin-inline-end: 5px;
}
.advisor {
  background: var(--dark);
  color: #F4F0E8;
  border: 2px solid var(--line);
  box-shadow: 5px 5px 0 var(--orange);
  padding: 16px 18px;
  margin-bottom: 18px;
}
.pill-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 8px;
}
.pill {
  background: #222630;
  border: 1px solid #4B5263;
  color: #FF8A65;
  padding: 4px 10px;
  font-size: 13px;
  font-weight: 700;
}
.pill-ok {
  background: #064E3B;
  border: 1px solid #10B981;
  color: #A7F3D0;
  padding: 4px 10px;
  font-size: 12.5px;
  font-weight: 700;
}
.pill-bad {
  background: #7F1D1D;
  border: 1px solid #EF4444;
  color: #FECACA;
  padding: 4px 10px;
  font-size: 12.5px;
  font-weight: 700;
}
.pill-tag {
  background: #1E293B;
  border: 1px solid #F59E0B;
  color: #FDE68A;
  padding: 3px 9px;
  font-size: 11.5px;
  font-weight: 800;
}
.playbook-card {
  background: #111827;
  color: #F8FAFC;
  border: 2px solid var(--line);
  box-shadow: 5px 5px 0 #10B981;
  padding: 16px 18px;
  margin-bottom: 18px;
}
.playbook-list {
  margin: 10px 0 0 0;
  padding-inline-start: 20px;
  font-size: 13.5px;
  line-height: 1.75;
}
.tbl-wrap {
  overflow-x: auto;
  max-width: 100%;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 11.5px;
}
th, td {
  border-bottom: 1px solid var(--subtle);
  padding: 5px 6px;
  text-align: start;
}
td:first-child {
  word-break: break-word;
}
td .badge {
  white-space: normal;
  text-align: center;
  line-height: 1.25;
}
th {
  font-weight: 800;
  background: var(--bg);
}
.footer {
  border-top: 2px solid var(--line);
  padding-top: 12px;
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-size: 12.5px;
  color: var(--muted);
}
@media (max-width: 780px) {
  body { padding: 12px; }
  .grid-3, .grid-2 { grid-template-columns: 1fr; }
}
@media print {
  body { background: #FFF; padding: 0; }
  .toolbar { display: none; }
  .card, .hero-card, .advisor { box-shadow: none; break-inside: avoid; }
}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="brand-row">
      <span class="badge badge-orange mono">{{.Report.Brand}} / {{.Report.App}} v{{.Report.Version}}</span>
      <span class="badge badge-dark mono">{{.Report.ReportID}}</span>
      <span class="badge badge-blue mono">{{.Report.OS}}/{{.Report.Arch}}</span>
      {{if .Report.OperatorLabel}}<span class="badge mono">{{.Report.OperatorLabel}}</span>{{end}}
      {{if .Report.Region}}<span class="badge mono">REGION: {{.Report.Region}}</span>{{end}}
    </div>
    <div class="toolbar">
      <button class="btn" onclick="toggleLang()" data-fa="تغییر زبان (English)" data-en="Switch Language (فارسی)"></button>
      <button class="btn btn-accent" onclick="window.print()" data-fa="چاپ / ذخیره PDF" data-en="Print / Save PDF"></button>
      <button class="btn" onclick="copyJSON()" id="copy-btn" data-fa="کپی گزارش JSON" data-en="Copy JSON"></button>
    </div>
  </div>

  <div class="hero-card {{.VerdictClass}}">
    <div class="hero-top">
      <div style="flex:1;min-width:260px;">
        <div class="mono" style="font-size:12px;font-weight:800;color:var(--muted);">
          <span data-fa="نتیجه تشخیص کارشناسی شبکه" data-en="FORENSIC NETWORK VERDICT"></span> · {{.Report.Summary.RootCauseVerdict}}
        </div>
        <h1 class="hero-title">
          <span class="t-fa">{{.Report.Summary.HeadlineFA}}</span>
          <span class="t-en" style="display:none;">{{.Report.Summary.HeadlineEN}}</span>
        </h1>
        <div class="muted mono">
          UTC: {{.Report.GeneratedAtUTC}} · Source: {{.Report.SourceIP}}{{if .Report.Interface}} ({{.Report.Interface}}){{end}} · Redact={{.Report.Redacted}}
        </div>
      </div>
      <div class="score-box">
        <div class="muted" style="font-weight:800;" data-fa="امتیاز سلامت" data-en="HEALTH SCORE"></div>
        <div class="score-val mono" style="color:{{.ScoreColor}};">{{.Report.Summary.HealthScore}}/100</div>
        <div class="mono" style="font-size:12px;font-weight:800;margin-top:4px;">{{.Report.Summary.CensorshipSeverity}}</div>
      </div>
    </div>
    <ul class="findings-list t-fa">
      {{range .Report.Summary.FindingsFA}}<li>{{.}}</li>{{end}}
    </ul>
    <ul class="findings-list t-en" style="display:none;">
      {{range .Report.Summary.FindingsEN}}<li>{{.}}</li>{{end}}
    </ul>
  </div>

  <div class="grid-3">
    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="لایه ۱: مودم / آنتن و گیت‌وی" data-en="Tier 1: Local Modem &amp; Gateway"></span>
        {{if .Report.Speedtest.LocalGateway.OK}}<span class="badge badge-ok">OK</span>{{else}}<span class="badge badge-bad">ISSUE</span>{{end}}
      </div>
      <div class="metric-big mono">{{printf "%.1f" .Report.Speedtest.LocalGateway.LossPct}}% loss</div>
      <div class="muted mono" style="margin-top:4px;">
        {{.Report.Speedtest.LocalGateway.Target}} · p50={{printf "%.1f" .Report.Speedtest.LocalGateway.MedianMs}} ms · jitter={{printf "%.1f" .Report.Speedtest.LocalGateway.JitterMs}} ms
      </div>
    </div>
    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="لایه ۲: شبکه داخلی ({{.DomesticLabelFA}})" data-en="Tier 2: Domestic Core ({{.DomesticLabelEN}})"></span>
        {{if .Report.Speedtest.DomesticTier.OK}}<span class="badge badge-ok">OK</span>{{else}}<span class="badge badge-bad">DROP</span>{{end}}
      </div>
      <div class="metric-big mono" style="color:var(--teal);">{{printf "%.1f" .Report.Speedtest.DomesticTier.MedianMs}} ms</div>
      <div class="muted mono" style="margin-top:4px;">
        loss={{printf "%.1f" .Report.Speedtest.DomesticTier.LossPct}}% · jitter={{printf "%.1f" .Report.Speedtest.DomesticTier.JitterMs}} ms · {{.Report.Speedtest.Domestic.Host}}
      </div>
    </div>
    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="لایه ۳: مسیر بین‌الملل و فیلترینگ" data-en="Tier 3: Foreign Route &amp; DPI"></span>
        {{if .Report.Speedtest.ForeignTier.OK}}<span class="badge badge-ok">REACHABLE</span>{{else}}<span class="badge badge-bad">BLOCKED</span>{{end}}
      </div>
      <div class="metric-big mono" style="color:var(--orange);">{{printf "%.1f" .Report.Speedtest.ForeignTier.MedianMs}} ms</div>
      <div class="muted mono" style="margin-top:4px;">
        loss={{printf "%.1f" .Report.Speedtest.ForeignTier.LossPct}}% · QUIC={{if .Report.Summary.QUICBlocked}}DROP{{else}}OK{{end}} · DPI={{if .Report.Summary.InlineHTTP302Injected}}HTTP302{{else if .Report.Summary.SNIResetConfirmed}}RST{{else}}CLEAN{{end}}
      </div>
    </div>
  </div>

  <div class="card">
    <div class="card-title">
      <span data-fa="مقایسه اسپیدتست داخل کشور در برابر بین‌الملل" data-en="Domestic vs International Speedtest Comparison"></span>
      <span class="badge badge-dark mono">RATIO {{printf "%.2f" .Report.Speedtest.DownloadRatio}}x</span>
    </div>
    <div class="grid-2" style="margin-bottom:12px;">
      <div class="card spd-box-ir" style="margin-bottom:0;box-shadow:none;background:#FAFAF7;">
        <div style="font-weight:900;color:var(--teal);" data-fa="سرعت داخل کشور ({{.DomesticLabelFA}})" data-en="Domestic Speed ({{.DomesticLabelEN}})"></div>
        <div class="metric-big mono" style="margin:6px 0;color:var(--teal);">
          {{printf "%.2f" .Report.Speedtest.Domestic.DownloadMbps}} Mbps ↓{{if .Report.Speedtest.Domestic.UploadSupported}} · {{printf "%.2f" .Report.Speedtest.Domestic.UploadMbps}} Mbps ↑{{end}}
        </div>
        <div class="muted mono">
          Provider: {{.Report.Speedtest.Domestic.Provider}} ({{.Report.Speedtest.Domestic.TargetIP}})<br>
          {{if gt .Report.Speedtest.Domestic.SingleStreamMbps 0.0}}1-Conn: {{printf "%.2f" .Report.Speedtest.Domestic.SingleStreamMbps}} Mbps · {{.Report.Speedtest.Domestic.MultiStreamCount}}-Conn: {{printf "%.2f" .Report.Speedtest.Domestic.MultiStreamMbps}} Mbps<br>{{end}}
          TTFB: {{printf "%.0f" .Report.Speedtest.Domestic.TTFBMs}} ms · Bytes: {{.Report.Speedtest.Domestic.BytesDown}} · Latency: {{printf "%.1f" .Report.Speedtest.DomesticTier.MedianMs}} ms
        </div>
      </div>
      <div class="card spd-box-ext" style="margin-bottom:0;box-shadow:none;background:#FAFAF7;">
        <div style="font-weight:900;color:var(--orange);" data-fa="سرعت خارج از کشور (بین‌الملل)" data-en="International Speed (Global)"></div>
        <div class="metric-big mono" style="margin:6px 0;color:var(--orange);">
          {{printf "%.2f" .Report.Speedtest.International.DownloadMbps}} Mbps ↓{{if .Report.Speedtest.International.UploadSupported}} · {{printf "%.2f" .Report.Speedtest.International.UploadMbps}} Mbps ↑{{end}}
        </div>
        <div class="muted mono">
          Provider: {{.Report.Speedtest.International.Provider}} ({{.Report.Speedtest.International.TargetIP}})<br>
          {{if gt .Report.Speedtest.International.SingleStreamMbps 0.0}}1-Conn: {{printf "%.2f" .Report.Speedtest.International.SingleStreamMbps}} Mbps · {{.Report.Speedtest.International.MultiStreamCount}}-Conn: {{printf "%.2f" .Report.Speedtest.International.MultiStreamMbps}} Mbps<br>{{end}}
          TTFB: {{printf "%.0f" .Report.Speedtest.International.TTFBMs}} ms · Latency Diff: {{.SignedLatencyDiff}} · Gap: {{printf "%.1f" .Report.Speedtest.BandwidthGapPct}}%
        </div>
      </div>
    </div>
    <div>
      {{.SpeedSVG}}
      <div class="legend">
        <span><span class="dot" style="background:var(--teal);"></span><span data-fa="نمودار سرعت لحظه‌ای داخل کشور ({{.IRSamplesN}} نمونه)" data-en="Domestic Curve ({{.IRSamplesN}} samples)"></span></span>
        <span><span class="dot" style="background:var(--orange);"></span><span data-fa="نمودار سرعت لحظه‌ای بین‌الملل ({{.EXTSamplesN}} نمونه)" data-en="International Curve ({{.EXTSamplesN}} samples)"></span></span>
      </div>
    </div>
  </div>

  <div class="advisor">
    <div style="font-size:16px;font-weight:900;color:#FF784F;" data-fa="تنظیمات پیشنهادی عبور از فیلترینگ برای Hiddify / Xray" data-en="Recommended Circumvention Stack for Hiddify / Xray"></div>
    <div class="mono" style="font-size:13px;margin-top:6px;">
      DNS: {{.Report.Summary.RecommendedDNS}} · Fragment: {{.Report.Summary.RecommendedFragment}} · Best Evasion: {{.Report.Summary.BestEvasionMethod}}
    </div>
    <div class="pill-row">
      {{range .Report.Summary.RecommendedProtocols}}<span class="pill mono">{{.}}</span>{{end}}
    </div>
  </div>

  {{if or .Report.Summary.DPIFingerprint .Report.Summary.AggressivePlaybookFA}}
  <div class="playbook-card">
    <div style="font-size:16px;font-weight:900;color:#34D399;" data-fa="تحلیل تهاجمی و راهنمای آموزشی دورزدن فیلترینگ (بر پایه تست زنده همین خط)" data-en="Aggressive Anti-DPI Fingerprinting &amp; Circumvention Playbook"></div>
    {{if .Report.Summary.DPIFingerprint}}
    <div class="pill-row">
      {{range .Report.Summary.DPIFingerprint}}<span class="pill-tag mono">{{.}}</span>{{end}}
    </div>
    {{end}}
    {{if or .Report.Summary.WorkingEvasions .Report.Summary.BlockedEvasions}}
    <div class="pill-row" style="margin-top:10px;">
      {{range .Report.Summary.WorkingEvasions}}<span class="pill-ok mono">PASS: {{.}}</span>{{end}}
      {{range .Report.Summary.BlockedEvasions}}<span class="pill-bad mono">BLOCKED: {{.}}</span>{{end}}
    </div>
    {{end}}
    <ol class="playbook-list t-fa">
      {{range .Report.Summary.AggressivePlaybookFA}}<li>{{.}}</li>{{end}}
    </ol>
    <ol class="playbook-list t-en" style="display:none;">
      {{range .Report.Summary.AggressivePlaybookEN}}<li>{{.}}</li>{{end}}
    </ol>
    <pre class="mono" style="background:#0B0F19;border:1px solid #334155;color:#A7F3D0;padding:10px 12px;margin:12px 0 0 0;font-size:12px;overflow-x:auto;">Fragment: {{.Report.Summary.RecommendedFragment}}
DNS: {{.Report.Summary.RecommendedDNS}}{{if .Report.Summary.CleanTCP53Servers}} (TCP/53 Bootstrap: {{range $i, $s := .Report.Summary.CleanTCP53Servers}}{{if $i}}, {{end}}{{$s}}{{end}}){{end}}
Stack: {{range $i, $p := .Report.Summary.RecommendedProtocols}}{{if $i}} | {{end}}{{$p}}{{end}}</pre>
  </div>
  {{end}}

  <div class="grid-2">
    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="۱. دستکاری DNS (پورت‌های 53، 5353 و HTTPS RR)" data-en="1. DNS Hijacking &amp; HTTPS RR Stripping"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th data-fa="تست" data-en="Probe"></th><th data-fa="سرور" data-en="Resolver"></th><th data-fa="تأخیر" data-en="RTT"></th><th data-fa="نتیجه" data-en="Verdict"></th></tr></thead>
          <tbody>
          {{range .DNSRows}}
          <tr><td class="mono">{{.Key}}</td><td class="mono">{{.ValA}}</td><td class="mono nowrap">{{.ValB}}</td><td><span class="badge {{if .OK}}badge-ok{{else}}badge-bad{{end}} mono">{{.Status}}</span></td></tr>
          {{end}}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="۲. تست پورت‌ها، DoT، DoQ، HTTP/3 QUIC و NTP" data-en="2. Ports, Encrypted DNS, QUIC/DoQ &amp; NTP"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th data-fa="پروتکل" data-en="Protocol"></th><th data-fa="مسیر" data-en="Endpoint"></th><th data-fa="زمان" data-en="Metrics"></th><th data-fa="وضعیت" data-en="Status"></th></tr></thead>
          <tbody>
          {{range .ProtoRows}}
          <tr><td class="mono">{{.Key}}</td><td class="mono">{{.ValA}}</td><td class="mono nowrap">{{.ValB}}</td><td><span class="badge {{if .OK}}badge-ok{{else}}badge-bad{{end}} mono">{{.Status}}</span></td></tr>
          {{end}}
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="grid-2" style="margin-top:18px;">
    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="۳. اثبات DPI روی SNI مصنوعی و بایپس فرگمنت" data-en="3. Synthetic SNI DPI &amp; TLS Split Matrix"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th data-fa="آزمون" data-en="Check"></th><th data-fa="TCP" data-en="TCP"></th><th data-fa="TLS" data-en="TLS"></th><th data-fa="خروجی" data-en="Outcome"></th></tr></thead>
          <tbody>
          {{range .DPIRows}}
          <tr><td class="mono">{{.Key}}</td><td class="mono">{{.ValA}}</td><td class="mono nowrap">{{.ValB}}</td><td><span class="badge {{if .OK}}badge-ok{{else}}badge-bad{{end}} mono">{{.Status}}</span></td></tr>
          {{end}}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card" style="margin-bottom:0;">
      <div class="card-title">
        <span data-fa="۴. تست کامل دانلود Fastly (۶ نود · 512KB)" data-en="4. Fastly Mirror Full-GET Stall Matrix (6 POPs · 512KB)"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th data-fa="نود" data-en="Node"></th><th data-fa="حجم" data-en="Bytes"></th><th data-fa="سرعت" data-en="Speed"></th><th data-fa="وضعیت" data-en="Stage"></th></tr></thead>
          <tbody>
          {{range .FastlyRows}}
          <tr><td class="mono">{{.Key}}</td><td class="mono">{{.ValA}}</td><td class="mono nowrap">{{.ValB}}</td><td><span class="badge {{if .OK}}badge-ok{{else}}badge-bad{{end}} mono">{{.Status}}</span></td></tr>
          {{end}}
          </tbody>
        </table>
      </div>

      {{if .HasCloud}}
      <div class="card-title" style="margin-top:16px;">
        <span data-fa="۵. دسترسی‌پذیری سرورهای ابری (Cloud/VPS)" data-en="5. Cloud &amp; VPS Reachability"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th data-fa="ارائه‌دهنده" data-en="Provider"></th><th data-fa="پورت" data-en="Port"></th><th data-fa="تأخیر" data-en="RTT"></th><th data-fa="وضعیت" data-en="Status"></th></tr></thead>
          <tbody>
          {{range .CloudRows}}
          <tr><td class="mono">{{.Key}}</td><td class="mono">{{.ValA}}</td><td class="mono nowrap">{{.ValB}}</td><td><span class="badge {{if .OK}}badge-ok{{else}}badge-bad{{end}} mono">{{.Status}}</span></td></tr>
          {{end}}
          </tbody>
        </table>
      </div>
      {{end}}
    </div>
  </div>

  <div class="footer">
    <div>Powered by <b>{{.Report.App}} v{{.Report.Version}}</b> — Created by <b>{{.Report.Author}} ({{.Report.Brand}})</b> · <a href="{{.Report.RepoURL}}" style="color:var(--blue);font-weight:700;">{{.Report.RepoURL}}</a></div>
    <div class="mono">SHA-256: {{.Report.SHA256Digest}}</div>
  </div>
</div>

<textarea id="raw-json" style="display:none;">{{.RawJSON}}</textarea>
<script>
let curLang = "{{.InitialLang}}";
function applyLang(lang) {
  curLang = lang === "en" ? "en" : "fa";
  const root = document.getElementById("doc-root");
  root.lang = curLang;
  root.dir = curLang === "fa" ? "rtl" : "ltr";
  document.querySelectorAll("[data-fa]").forEach(el => {
    el.textContent = el.getAttribute("data-" + curLang);
  });
  document.querySelectorAll(".t-fa").forEach(el => {
    el.style.display = curLang === "fa" ? "" : "none";
  });
  document.querySelectorAll(".t-en").forEach(el => {
    el.style.display = curLang === "en" ? "" : "none";
  });
}
function toggleLang() {
  applyLang(curLang === "fa" ? "en" : "fa");
}
function copyJSON() {
  const txt = document.getElementById("raw-json").value;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(() => {
      const b = document.getElementById("copy-btn");
      const old = b.textContent;
      b.textContent = curLang === "fa" ? "کپی شد!" : "Copied!";
      setTimeout(() => { b.textContent = old; }, 1500);
    });
  }
}
applyLang(curLang);
</script>
</body>
</html>
`
