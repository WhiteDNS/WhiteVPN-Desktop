package filternet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	AppName = "FilterNet"
	Brand   = "V7lthronyx"
	Author  = "Aiden Azad"
	Version = "2.5.1"
	RepoURL = "https://github.com/v7lthronyx1/filternet"
)

type Progress struct {
	Stage   string `json:"stage"`
	Percent int    `json:"percent"`
	Detail  string `json:"detail"`
}

type Options struct {
	OutputHTMLPath    string
	OutputJSONPath    string
	WriteHTML         bool
	Lang              string
	Region            string
	RegionConfigURL   string
	RegionConfigJSON  []byte
	CacheDir          string
	InterfaceName     string
	SourceIP          string
	RedactIP          bool
	Quick             bool
	SkipSpeedtest     bool
	SpeedtestDuration time.Duration
	OperatorLabel     string
	SocketProtector   func(fd uintptr) error
	CustomDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	OnProgress        func(Progress)
}

type Report struct {
	App                string                  `json:"app"`
	Brand              string                  `json:"brand"`
	Author             string                  `json:"author"`
	Version            string                  `json:"version"`
	RepoURL            string                  `json:"repo_url"`
	ReportID           string                  `json:"report_id"`
	GeneratedAtUTC     string                  `json:"generated_at_utc"`
	OS                 string                  `json:"os"`
	Arch               string                  `json:"arch"`
	Interface          string                  `json:"interface,omitempty"`
	SourceIP           string                  `json:"source_ip"`
	OperatorLabel      string                  `json:"operator_label,omitempty"`
	Region             string                  `json:"region"`
	RegionLabelEN      string                  `json:"region_label_en,omitempty"`
	RegionLabelFA      string                  `json:"region_label_fa,omitempty"`
	RegionConfigSource string                  `json:"region_config_source,omitempty"`
	Lang               string                  `json:"lang"`
	Redacted       bool                    `json:"redacted"`
	HTMLPath       string                  `json:"html_path,omitempty"`
	DNS            map[string]DNSResult    `json:"dns"`
	Protocols      ProtocolSuite           `json:"protocols"`
	DPI            map[string]TLSResult    `json:"dpi"`
	HTTPBlock      HTTPBlockResult         `json:"http_blockpage"`
	HTTPSStatus    HTTPFetchResult         `json:"cloudflare_https"`
	Fastly         map[string]FastlyResult `json:"fastly"`
	Cloud          map[string]TLSResult    `json:"cloud,omitempty"`
	Speedtest      SpeedtestReport         `json:"speedtest"`
	Summary        DiagnosisSummary        `json:"summary"`
	SHA256Digest   string                  `json:"sha256_digest"`
}

func emitProgress(opts Options, stage string, pct int, detail string) {
	if opts.OnProgress != nil {
		opts.OnProgress(Progress{
			Stage:   stage,
			Percent: pct,
			Detail:  detail,
		})
	}
}

func Run(ctx context.Context, opts Options) (*Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lang := opts.Lang
	if lang != "en" && lang != "fa" {
		lang = "fa"
	}
	stDur := opts.SpeedtestDuration
	if stDur <= 0 {
		if opts.Quick {
			stDur = 2500 * time.Millisecond
		} else {
			stDur = 4 * time.Second
		}
	}

	pn, err := NewProbeNet(opts.InterfaceName, opts.SourceIP, opts.SocketProtector, opts.CustomDialContext)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	rawSourceIP := ""
	srcDisplay := "default"
	if pn.SourceIP != nil {
		rawSourceIP = pn.SourceIP.String()
		srcDisplay = rawSourceIP
		if opts.RedactIP {
			srcDisplay = RedactIP(srcDisplay)
		}
	}

	emitProgress(opts, "region", 5, "Resolving regional probe and speedtest configuration")
	rc, rcSrc := LoadRegionConfig(ctx, pn, opts)

	rep := &Report{
		App:                AppName,
		Brand:              Brand,
		Author:             Author,
		Version:            Version,
		RepoURL:            RepoURL,
		ReportID:           fmt.Sprintf("FN-%d", now.Unix()),
		GeneratedAtUTC:     now.Format(time.RFC3339),
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		Interface:          pn.InterfaceName,
		SourceIP:           srcDisplay,
		OperatorLabel:      opts.OperatorLabel,
		Region:             rc.Region,
		RegionLabelEN:      rc.LabelEN,
		RegionLabelFA:      rc.LabelFA,
		RegionConfigSource: rcSrc,
		Lang:               lang,
		Redacted:           opts.RedactIP,
	}

	emitProgress(opts, "probes", 12, "Running DNS and encrypted transport diagnostics")

	var wg1 sync.WaitGroup
	wg1.Add(2)
	go func() {
		defer wg1.Done()
		rep.DNS = RunDNSChecks(ctx, pn, rc.ExtraDNSProbes...)
	}()
	go func() {
		defer wg1.Done()
		rep.Protocols = RunProtocolChecks(ctx, pn)
	}()
	wg1.Wait()

	emitProgress(opts, "dpi", 30, "Running deep DPI fingerprinting and aggressive evasion matrix")
	dpiMap, httpBlk, cfHTTPS := RunDPIChecksWithRegion(ctx, pn, rc)
	rep.DPI = dpiMap
	rep.HTTPBlock = httpBlk
	rep.HTTPSStatus = cfHTTPS

	emitProgress(opts, "cloud", 46, "Testing Fastly POP stall thresholds and cloud reachability")
	if !opts.Quick {
		rep.Cloud = RunCloudChecks(ctx, pn)
	}
	rep.Fastly = RunFastlyChecks(ctx, pn)

	emitProgress(opts, "speedtest", 62, "Benchmarking Domestic vs International latency and throughput")

	if !opts.SkipSpeedtest {
		rep.Speedtest = RunSpeedtestComparisonWithRegion(ctx, pn, rc, stDur, opts.RedactIP)
	}

	emitProgress(opts, "analyze", 85, "Computing root-cause verdict and Hiddify circumvention stack")
	if opts.RedactIP {
		redactSensitiveReportFields(rep, rawSourceIP)
	}
	rep.Summary = BuildDiagnosisSummary(rep)

	canonicalBytes, _ := json.Marshal(rep)
	sum := sha256.Sum256(canonicalBytes)
	rep.SHA256Digest = hex.EncodeToString(sum[:])

	if opts.OutputJSONPath != "" {
		if jErr := writeAtomicFile(opts.OutputJSONPath, canonicalBytes); jErr != nil {
			return rep, fmt.Errorf("write json report: %w", jErr)
		}
	}

	if opts.WriteHTML || opts.OutputHTMLPath != "" {
		outHTML, hErr := RenderHTMLFile(rep, opts.OutputHTMLPath)
		if hErr != nil {
			return rep, fmt.Errorf("write html report: %w", hErr)
		}
		rep.HTMLPath = outHTML
	}

	emitProgress(opts, "done", 100, "Forensic diagnostics and HTML report complete")
	return rep, nil
}

func RunToHTML(ctx context.Context, opts Options) (string, error) {
	opts.WriteHTML = true
	if opts.OutputHTMLPath == "" {
		opts.OutputHTMLPath = filepath.Join(os.TempDir(), fmt.Sprintf("filternet-report-%d.html", time.Now().Unix()))
	}
	rep, err := Run(ctx, opts)
	if err != nil {
		return "", err
	}
	return rep.HTMLPath, nil
}

func RenderHTMLFile(rep *Report, outputPath string) (string, error) {
	if outputPath == "" {
		outputPath = filepath.Join(os.TempDir(), fmt.Sprintf("filternet-report-%d.html", time.Now().Unix()))
	}
	absPath, err := filepath.Abs(outputPath)
	if err != nil {
		absPath = outputPath
	}
	data, err := RenderHTMLBytes(rep)
	if err != nil {
		return "", err
	}
	if err := writeAtomicFile(absPath, data); err != nil {
		return "", err
	}
	return absPath, nil
}

func writeAtomicFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func redactSensitiveReportFields(rep *Report, rawSourceIP string) {
	if rep == nil {
		return
	}
	scrub := func(s string) string {
		if s == "" || rawSourceIP == "" {
			return s
		}
		parsed := net.ParseIP(rawSourceIP)
		if parsed != nil && !parsed.IsLoopback() && strings.Contains(s, rawSourceIP) {
			return strings.ReplaceAll(s, rawSourceIP, RedactIP(rawSourceIP))
		}
		return s
	}
	for k, r := range rep.DNS {
		if strings.HasPrefix(k, "local_stub_") && r.Server != "" {
			r.Server = RedactIP(r.Server)
		}
		r.Err = scrub(r.Err)
		for i, ip := range r.IPs {
			r.IPs[i] = scrub(ip)
		}
		rep.DNS[k] = r
	}
	rep.Protocols.PortQuiz443.Err = scrub(rep.Protocols.PortQuiz443.Err)
	rep.Protocols.PortQuiz853.Err = scrub(rep.Protocols.PortQuiz853.Err)
	rep.Protocols.PortQuiz2083.Err = scrub(rep.Protocols.PortQuiz2083.Err)
	rep.Protocols.PortQuiz8443.Err = scrub(rep.Protocols.PortQuiz8443.Err)
	rep.Protocols.PortQuiz51820.Err = scrub(rep.Protocols.PortQuiz51820.Err)
	rep.Protocols.DoT1111.Err = scrub(rep.Protocols.DoT1111.Err)
	rep.Protocols.DoTAdGuard.Err = scrub(rep.Protocols.DoTAdGuard.Err)
	rep.Protocols.DoQAdGuard853.Err = scrub(rep.Protocols.DoQAdGuard853.Err)
	rep.Protocols.QUICCF443.Err = scrub(rep.Protocols.QUICCF443.Err)
	rep.Protocols.DoHIP1111.Err = scrub(rep.Protocols.DoHIP1111.Err)
	rep.Protocols.DoHIP1111H2.Err = scrub(rep.Protocols.DoHIP1111H2.Err)
	rep.Protocols.DoHIP8888.Err = scrub(rep.Protocols.DoHIP8888.Err)
	rep.Protocols.DoHIP9999.Err = scrub(rep.Protocols.DoHIP9999.Err)
	rep.Protocols.DoHIPAdGuard.Err = scrub(rep.Protocols.DoHIPAdGuard.Err)
	rep.Protocols.DoHDomainCF.Err = scrub(rep.Protocols.DoHDomainCF.Err)
	rep.Protocols.DoHDomainGoogle.Err = scrub(rep.Protocols.DoHDomainGoogle.Err)
	rep.Protocols.NTPGoogle.Err = scrub(rep.Protocols.NTPGoogle.Err)
	rep.Protocols.NTPCloudflare.Err = scrub(rep.Protocols.NTPCloudflare.Err)
	for k, r := range rep.DPI {
		r.Error = scrub(r.Error)
		rep.DPI[k] = r
	}
	rep.HTTPBlock.Error = scrub(rep.HTTPBlock.Error)
	rep.HTTPSStatus.Err = scrub(rep.HTTPSStatus.Err)
	for k, r := range rep.Fastly {
		r.Err = scrub(r.Err)
		rep.Fastly[k] = r
	}
	for k, r := range rep.Cloud {
		r.Error = scrub(r.Error)
		rep.Cloud[k] = r
	}
	rep.Speedtest.LocalGateway.Target = scrub(rep.Speedtest.LocalGateway.Target)
	rep.Speedtest.LocalGateway.Err = scrub(rep.Speedtest.LocalGateway.Err)
	rep.Speedtest.DomesticTier.Err = scrub(rep.Speedtest.DomesticTier.Err)
	rep.Speedtest.ForeignTier.Err = scrub(rep.Speedtest.ForeignTier.Err)
	rep.Speedtest.Domestic.Err = scrub(rep.Speedtest.Domestic.Err)
	rep.Speedtest.International.Err = scrub(rep.Speedtest.International.Err)
}
