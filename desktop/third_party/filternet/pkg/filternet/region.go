package filternet

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultRegionBaseURL = "https://raw.githubusercontent.com/v7lthronyx1/filternet/main/regions/%s.json"
	MirrorRegionBaseURL  = "https://cdn.jsdelivr.net/gh/v7lthronyx1/filternet@main/regions/%s.json"
	regionCacheTTL       = 24 * time.Hour
)

type SpeedEndpoint struct {
	Provider string `json:"provider"`
	Host     string `json:"host"`
	Fallback string `json:"fallback"`
	Path     string `json:"path"`
	Port     int    `json:"port"`
	UseTLS   bool   `json:"use_tls"`
}

type DNSProbeSpec struct {
	Key    string `json:"key"`
	Server string `json:"server"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Domain string `json:"domain"`
	QType  uint16 `json:"qtype"`
}

type RegionConfig struct {
	Region                string          `json:"region"`
	LabelEN               string          `json:"label_en"`
	LabelFA               string          `json:"label_fa"`
	DomesticTierLabel     string          `json:"domestic_tier_label"`
	DomesticTierHost      string          `json:"domestic_tier_host"`
	DomesticTierFallback  string          `json:"domestic_tier_fallback"`
	DomesticTierPort      int             `json:"domestic_tier_port"`
	DomesticDownload      []SpeedEndpoint `json:"domestic_download"`
	DomesticUpload        []SpeedEndpoint `json:"domestic_upload"`
	InternationalDownload []SpeedEndpoint `json:"international_download"`
	InternationalUpload   []SpeedEndpoint `json:"international_upload"`
	ExtraDNSProbes        []DNSProbeSpec  `json:"extra_dns_probes"`
	HTTPBlockSignatures   []string        `json:"http_block_signatures"`
	SinkholePrefixes      []string        `json:"sinkhole_prefixes"`
	Fallback              bool            `json:"fallback,omitempty"`
}

func NormalizeRegion(region string) string {
	s := strings.ToLower(strings.TrimSpace(region))
	if s == "" || len(s) > 16 {
		return "global"
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	out := b.String()
	switch out {
	case "", "other", "default", "auto", "none", "world", "all":
		return "global"
	default:
		return out
	}
}

func DefaultGlobalRegionConfig() *RegionConfig {
	globalDL := []SpeedEndpoint{
		{Provider: "Cloudflare Global Speedtest", Host: "speed.cloudflare.com", Fallback: "162.159.140.220", Path: "/__down?bytes=10000000", Port: 443, UseTLS: true},
		{Provider: "Vultr Amsterdam", Host: "ams-nl-ping.vultr.com", Fallback: "108.61.198.102", Path: "/vultr.com.100MB.bin", Port: 443, UseTLS: true},
		{Provider: "Hetzner FSN1", Host: "fsn1-speed.hetzner.com", Fallback: "78.46.170.2", Path: "/100MB.bin", Port: 443, UseTLS: true},
	}
	globalUL := []SpeedEndpoint{
		{Provider: "Cloudflare Upload", Host: "speed.cloudflare.com", Fallback: "162.159.140.220", Path: "/__up", Port: 443, UseTLS: true},
	}
	return &RegionConfig{
		Region:               "global",
		LabelEN:              "Global",
		LabelFA:              "جهانی",
		DomesticTierLabel:    "Regional Edge (Cloudflare)",
		DomesticTierHost:     "1.1.1.1",
		DomesticTierFallback: "1.1.1.1",
		DomesticTierPort:     443,
		DomesticDownload: []SpeedEndpoint{
			globalDL[0],
			globalDL[2],
		},
		DomesticUpload:        append([]SpeedEndpoint(nil), globalUL...),
		InternationalDownload: globalDL,
		InternationalUpload:   globalUL,
		HTTPBlockSignatures:   []string{"nsv1", "nsv2", "mainpolicy", "blockpage"},
		SinkholePrefixes:      []string{"10.10.34."},
	}
}

func ParseRegionConfig(data []byte) (*RegionConfig, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty region config")
	}
	var rc RegionConfig
	if err := json.Unmarshal(data, &rc); err != nil {
		return nil, err
	}
	if rc.Region == "" {
		rc.Region = "global"
	} else {
		rc.Region = NormalizeRegion(rc.Region)
	}
	if len(rc.DomesticDownload) == 0 && len(rc.InternationalDownload) == 0 && rc.DomesticTierHost == "" {
		return nil, fmt.Errorf("invalid region config: no endpoints defined")
	}
	def := DefaultGlobalRegionConfig()
	if rc.LabelEN == "" {
		rc.LabelEN = strings.ToUpper(rc.Region)
	}
	if rc.LabelFA == "" {
		rc.LabelFA = rc.LabelEN
	}
	if rc.DomesticTierLabel == "" {
		rc.DomesticTierLabel = "Domestic (" + rc.LabelEN + ")"
	}
	if rc.DomesticTierHost == "" {
		rc.DomesticTierHost = def.DomesticTierHost
		rc.DomesticTierFallback = def.DomesticTierFallback
	}
	if rc.DomesticTierPort <= 0 {
		rc.DomesticTierPort = 443
	}
	if len(rc.DomesticDownload) == 0 {
		rc.DomesticDownload = append([]SpeedEndpoint(nil), def.DomesticDownload...)
	}
	if len(rc.InternationalDownload) == 0 {
		rc.InternationalDownload = append([]SpeedEndpoint(nil), def.InternationalDownload...)
	}
	if len(rc.InternationalUpload) == 0 {
		rc.InternationalUpload = append([]SpeedEndpoint(nil), def.InternationalUpload...)
	}
	if len(rc.HTTPBlockSignatures) == 0 {
		rc.HTTPBlockSignatures = append([]string(nil), def.HTTPBlockSignatures...)
	}
	if len(rc.SinkholePrefixes) == 0 {
		rc.SinkholePrefixes = append([]string(nil), def.SinkholePrefixes...)
	}
	return &rc, nil
}

func buildFallbackGlobal(cacheDir, region string) (*RegionConfig, []byte) {
	var base *RegionConfig
	globalCache := filepath.Join(cacheDir, "global.json")
	if info, err := os.Stat(globalCache); err == nil && time.Since(info.ModTime()) <= regionCacheTTL {
		if raw, rErr := os.ReadFile(globalCache); rErr == nil {
			if parsed, pErr := ParseRegionConfig(raw); pErr == nil && !parsed.Fallback {
				base = parsed
			}
		}
	}
	if base == nil {
		base = DefaultGlobalRegionConfig()
	}
	if region != "" && region != "global" {
		base.Region = region
	}
	base.Fallback = true
	raw, _ := json.Marshal(base)
	return base, raw
}

func LoadRegionConfig(ctx context.Context, pn *ProbeNet, opts Options) (*RegionConfig, string) {
	if len(opts.RegionConfigJSON) > 0 {
		if rc, err := ParseRegionConfig(opts.RegionConfigJSON); err == nil {
			return rc, "inline_json"
		}
	}

	region := NormalizeRegion(opts.Region)
	cacheDir := strings.TrimSpace(opts.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "filternet-regions")
	}
	cacheFile := filepath.Join(cacheDir, region+".json")

	if info, err := os.Stat(cacheFile); err == nil && time.Since(info.ModTime()) <= regionCacheTTL {
		if raw, rErr := os.ReadFile(cacheFile); rErr == nil {
			if rc, pErr := ParseRegionConfig(raw); pErr == nil {
				if rc.Fallback {
					return rc, "fallback_global_cache"
				}
				return rc, "cache"
			}
		}
	}

	if customURL := strings.TrimSpace(opts.RegionConfigURL); customURL != "" {
		targetURL := customURL
		if strings.Contains(customURL, "%s") {
			targetURL = fmt.Sprintf(customURL, region)
		}
		rc, raw, notFound, err := fetchRegionConfigURL(ctx, pn, targetURL)
		if err == nil {
			_ = writeAtomicFile(cacheFile, raw)
			return rc, "custom_url"
		}
		if notFound {
			fb, fbRaw := buildFallbackGlobal(cacheDir, region)
			_ = writeAtomicFile(cacheFile, fbRaw)
			return fb, "fallback_global"
		}
	}

	remoteSources := []struct {
		name string
		url  string
	}{
		{"github", fmt.Sprintf(DefaultRegionBaseURL, region)},
		{"jsdelivr", fmt.Sprintf(MirrorRegionBaseURL, region)},
	}
	for _, rs := range remoteSources {
		rc, raw, notFound, err := fetchRegionConfigURL(ctx, pn, rs.url)
		if err == nil {
			_ = writeAtomicFile(cacheFile, raw)
			return rc, rs.name
		}
		if notFound {
			fb, fbRaw := buildFallbackGlobal(cacheDir, region)
			_ = writeAtomicFile(cacheFile, fbRaw)
			return fb, "fallback_global"
		}
	}

	if raw, rErr := os.ReadFile(cacheFile); rErr == nil {
		if rc, pErr := ParseRegionConfig(raw); pErr == nil {
			return rc, "stale_cache"
		}
	}

	def := DefaultGlobalRegionConfig()
	if region != "global" {
		def.Region = region
	}
	return def, "builtin_global"
}

func fetchRegionConfigURL(ctx context.Context, pn *ProbeNet, rawURL string) (*RegionConfig, []byte, bool, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil, nil, false, fmt.Errorf("invalid region URL")
	}
	useTLS := strings.EqualFold(u.Scheme, "https")
	port := 80
	if useTLS {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		if parsedPort, pErr := strconv.Atoi(pStr); pErr == nil && parsedPort > 0 {
			port = parsedPort
		}
	}
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	host := u.Hostname()
	pinnedIP := ""
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		pinnedIP = ip.To4().String()
	} else {
		pinnedIP = resolveHostCleanIP(ctx, pn, host, "")
	}
	if pinnedIP == "" {
		return nil, nil, false, fmt.Errorf("resolve region host failed")
	}
	r := pn.FetchHTTPPinned(
		ctx,
		pinnedIP,
		host,
		reqPath,
		port,
		useTLS,
		false,
		http.MethodGet,
		nil,
		map[string]string{"Accept": "application/json"},
		65536,
		5*time.Second,
	)
	if r.OK && r.HTTPCode == http.StatusNotFound {
		return nil, nil, true, fmt.Errorf("fetch region config HTTP 404")
	}
	if !r.OK || r.HTTPCode != http.StatusOK || len(r.BodyPreview) == 0 {
		return nil, nil, false, fmt.Errorf("fetch region config HTTP %d: %s", r.HTTPCode, r.Err)
	}
	rc, err := ParseRegionConfig(r.BodyPreview)
	if err != nil {
		return nil, nil, false, err
	}
	return rc, r.BodyPreview, false, nil
}
