package filternet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNoCommentsInGoCode(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, sub := range []string{"pkg", "cmd"} {
		dir := filepath.Join(root, sub)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			if len(f.Comments) > 0 {
				t.Errorf("file %s contains %d Go comments (forbidden)", path, len(f.Comments))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", sub, err)
		}
	}
}

func TestNoSanctionedDomainsInGoCode(t *testing.T) {
	root := filepath.Join("..", "..")
	forbidden := []string{
		strings.Join([]string{"", "ir\""}, "."),
		strings.Join([]string{"", "ir/"}, "."),
		strings.Join([]string{"", "ir "}, "."),
		strings.Join([]string{"", "ir)"}, "."),
		"arvan" + "cloud",
		"iran" + "server",
		"peyvan" + "dha",
		"mci." + "ir",
		"ir.archive." + "ubuntu",
	}
	for _, sub := range []string{"pkg", "cmd"} {
		dir := filepath.Join(root, sub)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			low := strings.ToLower(string(raw))
			for _, pat := range forbidden {
				if strings.Contains(low, pat) {
					t.Errorf("file %s contains forbidden literal %q", path, pat)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", sub, err)
		}
	}
}

func TestMetadataAndBranding(t *testing.T) {
	if AppName != "FilterNet" {
		t.Fatalf("unexpected AppName: %s", AppName)
	}
	if Brand != "V7lthronyx" {
		t.Fatalf("unexpected Brand: %s", Brand)
	}
	if Author != "Aiden Azad" {
		t.Fatalf("unexpected Author: %s", Author)
	}
	if Version != "2.5.1" {
		t.Fatalf("unexpected Version: %s", Version)
	}
	if RepoURL != "https://github.com/v7lthronyx1/filternet" {
		t.Fatalf("unexpected RepoURL: %s", RepoURL)
	}
}

func TestRedactIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"203.0.113.45", "203.0.x.x"},
		{"127.0.0.1", "127.0.0.1"},
		{"2001:db8:85a3::8a2e:370:7334", "2001:db8:xxxx::xxxx"},
		{"not-an-ip", "not-an-ip"},
		{"", ""},
	}
	for _, tc := range cases {
		got := RedactIP(tc.in)
		if got != tc.want {
			t.Errorf("RedactIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func buildSyntheticDNSResponse(domain string, qtype uint16, ip4 string, httpsRR bool) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x4242)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
	binary.BigEndian.PutUint16(hdr[4:6], 1)

	qname := EncodeDNSName(domain)
	qtail := make([]byte, 4)
	binary.BigEndian.PutUint16(qtail[0:2], qtype)
	binary.BigEndian.PutUint16(qtail[2:4], 1)

	var ans []byte
	var ancount uint16
	if ip4 != "" {
		parsed := net.ParseIP(ip4).To4()
		rr := make([]byte, 16)
		binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
		binary.BigEndian.PutUint16(rr[2:4], 1)
		binary.BigEndian.PutUint16(rr[4:6], 1)
		binary.BigEndian.PutUint32(rr[6:10], 60)
		binary.BigEndian.PutUint16(rr[10:12], 4)
		copy(rr[12:16], parsed)
		ans = append(ans, rr...)
		ancount++
	}
	if httpsRR {
		rdata := []byte{0x00, 0x01, 0x00}
		rr := make([]byte, 12+len(rdata))
		binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
		binary.BigEndian.PutUint16(rr[2:4], 65)
		binary.BigEndian.PutUint16(rr[4:6], 1)
		binary.BigEndian.PutUint32(rr[6:10], 60)
		binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
		copy(rr[12:], rdata)
		ans = append(ans, rr...)
		ancount++
	}
	binary.BigEndian.PutUint16(hdr[6:8], ancount)

	out := make([]byte, 0, len(hdr)+len(qname)+len(qtail)+len(ans))
	out = append(out, hdr...)
	out = append(out, qname...)
	out = append(out, qtail...)
	out = append(out, ans...)
	return out
}

func TestDNSWireAndVerdicts(t *testing.T) {
	qname := EncodeDNSName("x.com")
	wantName := []byte{1, 'x', 3, 'c', 'o', 'm', 0}
	if string(qname) != string(wantName) {
		t.Fatalf("EncodeDNSName mismatch: %x vs %x", qname, wantName)
	}
	pkt := BuildDNSQuery("x.com", 65, 0xABCD)
	if binary.BigEndian.Uint16(pkt[0:2]) != 0xABCD {
		t.Fatalf("txid mismatch")
	}
	if binary.BigEndian.Uint16(pkt[len(pkt)-4:len(pkt)-2]) != 65 {
		t.Fatalf("qtype mismatch")
	}

	sink := ParseDNSReply(buildSyntheticDNSResponse("x.com", 1, "10.10.34.36", false))
	sink.QType = 1
	if v := ClassifyDNSVerdict(sink); !strings.HasPrefix(v, "SINKHOLE") {
		t.Fatalf("expected SINKHOLE, got %s", v)
	}

	ss := ParseDNSReply(buildSyntheticDNSResponse("google.com", 1, "216.239.38.120", false))
	ss.QType = 1
	if v := ClassifyDNSVerdict(ss); !strings.HasPrefix(v, "FORCED_SAFESEARCH") {
		t.Fatalf("expected FORCED_SAFESEARCH, got %s", v)
	}

	priv := ParseDNSReply(buildSyntheticDNSResponse("example.com", 1, "192.168.1.50", false))
	priv.QType = 1
	if v := ClassifyDNSVerdict(priv); !strings.HasPrefix(v, "PRIVATE_HIJACK") {
		t.Fatalf("expected PRIVATE_HIJACK, got %s", v)
	}

	okRes := ParseDNSReply(buildSyntheticDNSResponse("x.com", 1, "104.244.42.129", false))
	okRes.QType = 1
	if v := ClassifyDNSVerdict(okRes); v != "OK (104.244.42.129)" {
		t.Fatalf("expected clean OK, got %s", v)
	}

	stripped := ParseDNSReply(buildSyntheticDNSResponse("cloudflare.com", 65, "", false))
	stripped.QType = 65
	if v := ClassifyDNSVerdict(stripped); v != "STRIPPED (HTTPS_RR=0)" {
		t.Fatalf("expected STRIPPED, got %s", v)
	}

	withRR := ParseDNSReply(buildSyntheticDNSResponse("cloudflare.com", 65, "", true))
	withRR.QType = 65
	if v := ClassifyDNSVerdict(withRR); v != "OK (HTTPS_RR=1)" {
		t.Fatalf("expected HTTPS_RR=1, got %s", v)
	}
}

func TestRFC9001QUICInitialVectors(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	salt, _ := hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	mac := hmac.New(sha256.New, salt)
	mac.Write(dcid)
	initialSecret := mac.Sum(nil)
	if hex.EncodeToString(initialSecret) != "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44" {
		t.Fatalf("initial_secret mismatch: %x", initialSecret)
	}

	clientSecret := HKDFExpandLabel(initialSecret, "client in", 32)
	if hex.EncodeToString(clientSecret) != "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea" {
		t.Fatalf("client_secret mismatch: %x", clientSecret)
	}

	key := HKDFExpandLabel(clientSecret, "quic key", 16)
	if hex.EncodeToString(key) != "1f369613dd76d5467730efcbe3b1a22d" {
		t.Fatalf("quic key mismatch: %x", key)
	}

	iv := HKDFExpandLabel(clientSecret, "quic iv", 12)
	if hex.EncodeToString(iv) != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("quic iv mismatch: %x", iv)
	}

	hp := HKDFExpandLabel(clientSecret, "quic hp", 16)
	if hex.EncodeToString(hp) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatalf("quic hp mismatch: %x", hp)
	}

	pkt := BuildQUICInitialPacket("www.google.com", "h3")
	if len(pkt) < 1200 {
		t.Fatalf("QUIC Initial packet shorter than 1200 bytes: %d", len(pkt))
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != 1 {
		t.Fatalf("QUIC version field mismatch: %x", pkt[1:5])
	}
}

func TestTLSClientHelloAndClassifier(t *testing.T) {
	hs := BuildClientHello("x.com", false, 0, true, nil, nil, false)
	if len(hs) < 100 || hs[0] != 0x01 || hs[4] != 0x03 || hs[5] != 0x03 {
		t.Fatalf("unexpected ClientHello header bytes")
	}
	if !strings.Contains(string(hs), "x.com") || !strings.Contains(string(hs), "h2") {
		t.Fatalf("ClientHello missing SNI or ALPN")
	}

	cases := []struct {
		raw  []byte
		want string
	}{
		{nil, "EOF_CLOSE"},
		{[]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02}, "TLS_SERVER_HELLO"},
		{[]byte{0x15, 0x03, 0x03, 0x00, 0x02, 2, 50}, "TLS_ALERT_2_50"},
		{[]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"), "RAW_HTTP_HTTP/1.1 403 Forbidden"},
	}
	for _, tc := range cases {
		if got := ClassifyTLSBytes(tc.raw); got != tc.want {
			t.Errorf("ClassifyTLSBytes(%x) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestOfflineSpeedtestVerdictAndHTMLGeneration(t *testing.T) {
	blob := make([]byte, 1024*1024)
	for i := range blob {
		blob[i] = byte(i & 0xFF)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__up" && r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("parse server addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	pn, err := NewProbeNet("", "127.0.0.1", nil, nil)
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}

	ctx := context.Background()
	dl := RunMultiStreamDownload(ctx, pn, "DOMESTIC", SpeedEndpoint{
		Provider: "MockDomestic",
		Host:     "127.0.0.1",
		Fallback: "127.0.0.1",
		Path:     "/blob",
		Port:     port,
		UseTLS:   false,
	}, 450*time.Millisecond, false)

	if !dl.OK || dl.BytesDown <= 0 || dl.DownloadMbps <= 0 {
		t.Fatalf("offline RunMultiStreamDownload failed: %+v", dl)
	}

	upMbps, upBytes, upOK := MeasureHTTPUpload(ctx, pn, SpeedEndpoint{
		Provider: "MockUp",
		Host:     "127.0.0.1",
		Fallback: "127.0.0.1",
		Path:     "/__up",
		Port:     port,
		UseTLS:   false,
	}, "127.0.0.1", 512*1024, 2*time.Second)

	if !upOK || upBytes <= 0 || upMbps <= 0 {
		t.Fatalf("offline MeasureHTTPUpload failed: ok=%v bytes=%d mbps=%.2f", upOK, upBytes, upMbps)
	}

	rep := &Report{
		App:            AppName,
		Brand:          Brand,
		Author:         Author,
		Version:        Version,
		RepoURL:        RepoURL,
		ReportID:       "fn-test-001",
		GeneratedAtUTC: "2026-12-14T10:00:00Z",
		OS:             "linux",
		Arch:           "amd64",
		Interface:      "eth0",
		SourceIP:       "198.51.x.x",
		Lang:           "fa",
		Redacted:       true,
		DNS: map[string]DNSResult{
			"isp_x":        {OK: true, Server: "198.51.100.1", Port: 53, Proto: "UDP", Domain: "x.com", QType: 1, Verdict: "SINKHOLE (10.10.34.36)", RTTMs: 14.2},
			"tcp53_1111_x": {OK: true, Server: "1.1.1.1", Port: 53, Proto: "TCP", Domain: "x.com", QType: 1, Verdict: "OK (104.244.42.129)", RTTMs: 41.0},
			"cf_httpsrr":   {OK: true, Server: "1.1.1.1", Port: 53, Proto: "UDP", Domain: "cloudflare.com", QType: 65, Verdict: "STRIPPED (HTTPS_RR=0)", RTTMs: 28.5},
		},
		Protocols: ProtocolSuite{
			PortQuiz443:     PortCheckResult{OK: true, RTTMs: 52.1},
			PortQuiz2083:    PortCheckResult{OK: false, Err: "TIMEOUT"},
			PortQuiz8443:    PortCheckResult{OK: false, Err: "TIMEOUT"},
			PortQuiz51820:   PortCheckResult{OK: false, Err: "TIMEOUT"},
			DoT1111:         DoTCheckResult{TCP: true, TLSOK: false, Err: "timeout"},
			DoTAdGuard:      DoTCheckResult{TCP: false, TLSOK: false, Err: "timeout"},
			QUICCF443:       QUICCheckResult{OK: false, Err: "timeout"},
			DoQAdGuard853:   QUICCheckResult{OK: false, Err: "timeout"},
			DoHDomainCF:     DoHCheckResult{OK: false, Err: "timeout"},
			DoHDomainGoogle: DoHCheckResult{OK: false, Err: "timeout"},
			DoHIP1111:       DoHCheckResult{OK: true, HTTPCode: 200, RTTMs: 74.0},
		},
		DPI: map[string]TLSResult{
			"synthetic_hetzner_404":  {OK: false, Outcome: "TCP_TIMEOUT"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_normal":               {OK: false, Outcome: "RAW_HTTP_HTTP/1.1 302 found"},
			"x_rec_split_2":          {OK: true, Outcome: "TLS_SERVER_HELLO", TCPMs: 41.2, TLSMs: 95.3},
		},
		Fastly: map[string]FastlyResult{
			"151.101.130.132_full": {RC: 28, HTTPCode: 200, Bytes: 41000, Mbps: 0.04, Stalled: true, StallStage: "41KB_stall"},
			"146.75.118.132_full":  {RC: 0, HTTPCode: 200, Bytes: 125000, Mbps: 18.5, Stalled: false, StallStage: "ok"},
		},
		Cloud: map[string]TLSResult{
			"hetzner_443":    {OK: false, Outcome: "TCP_TIMEOUT"},
			"cloudflare_443": {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
		Speedtest: SpeedtestReport{
			LocalGateway:    LatencyTier{OK: true, MedianMs: 1.8, JitterMs: 0.4, LossPct: 0.0, Sent: 6, Received: 6},
			DomesticTier:    LatencyTier{OK: true, MedianMs: 18.4, JitterMs: 1.9, LossPct: 0.0, Sent: 6, Received: 6},
			ForeignTier:     LatencyTier{OK: true, MedianMs: 112.0, JitterMs: 18.3, LossPct: 16.7, Sent: 6, Received: 5},
			Domestic:        SpeedtestSide{OK: true, Provider: "MockDomestic", TargetIP: "185.255.x.x", DownloadMbps: 85.4, SingleStreamMbps: 48.2, MultiStreamMbps: 85.4, MultiStreamCount: 4, UploadMbps: 19.2, UploadSupported: true, TTFBMs: 26.0, SamplesMbps: []float64{62.0, 84.1, 88.9, 85.4}},
			International:   SpeedtestSide{OK: true, Provider: "Cloudflare", TargetIP: "162.159.x.x", DownloadMbps: 3.1, SingleStreamMbps: 1.4, MultiStreamMbps: 3.1, MultiStreamCount: 4, UploadMbps: 0.8, UploadSupported: true, TTFBMs: 145.0, SamplesMbps: []float64{4.1, 3.0, 2.8, 3.1}},
			DownloadRatio:   27.55,
			BandwidthGapPct: 96.37,
		},
	}

	rep.Summary = BuildDiagnosisSummary(rep)
	if !rep.Summary.DNSSpoofed || !rep.Summary.SNIResetConfirmed || !rep.Summary.InlineHTTP302Injected || !rep.Summary.TCP53CleanFallback || !rep.Summary.AltPortsBlocked || rep.Summary.BestEvasionMethod != "tls_record_fragment" {
		t.Fatalf("unexpected Summary diagnosis: %+v", rep.Summary)
	}
	split2bRep := &Report{
		DPI: map[string]TLSResult{
			"x_normal":      {OK: false, Outcome: "RAW_HTTP_HTTP/1.1 302 found"},
			"x_split_2b":    {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_rec_split_2": {OK: false, Outcome: "TCP_RST_INJECTED"},
		},
	}
	split2bSum := BuildDiagnosisSummary(split2bRep)
	if !split2bSum.InlineHTTP302Injected || split2bSum.BestEvasionMethod != "tcp_split_2b" || split2bSum.RecommendedFragment != "tlshello,2-10,1-3" {
		t.Fatalf("expected tcp_split_2b evasion priority, got %+v", split2bSum)
	}

	mciV6Rep := &Report{
		DNS: map[string]DNSResult{
			"udp53_8844_x": {OK: true, Verdict: "SINKHOLE (10.10.34.36)"},
		},
		Protocols: ProtocolSuite{
			DoHIP1111:    DoHCheckResult{OK: false, Err: "TIMEOUT"},
			DoHIP1111H2:  DoHCheckResult{OK: true, HTTPCode: 200},
			DoHIP9999:    DoHCheckResult{OK: true, HTTPCode: 200},
			DoHIP8888:    DoHCheckResult{OK: true, HTTPCode: 200},
			DoHIPAdGuard: DoHCheckResult{OK: true, HTTPCode: 200},
		},
		Fastly: map[string]FastlyResult{
			"151.101.18.132_full":  {RC: 28, Bytes: 0, Stalled: true, StallStage: "zero_bytes"},
			"151.101.130.132_full": {RC: 28, Bytes: 0, Stalled: true, StallStage: "zero_bytes"},
			"151.101.66.132_full":  {RC: 28, Bytes: 6337, Stalled: true, StallStage: "early_5kb"},
			"146.75.118.132_full":  {RC: 28, Bytes: 245618, Stalled: true, StallStage: "mid_128kb"},
			"151.101.2.132_full":   {RC: 28, Bytes: 111039, Stalled: true, StallStage: "mid_41kb"},
			"151.101.194.132_full": {RC: 28, Bytes: 321457, Stalled: true, StallStage: "mid_256kb"},
		},
		Speedtest: SpeedtestReport{
			International: SpeedtestSide{OK: true, SingleStreamMbps: 27.13, MultiStreamMbps: 57.61, MultiStreamCount: 4},
		},
	}
	v6Sum := BuildDiagnosisSummary(mciV6Rep)
	if !v6Sum.FastlyAllStalled || v6Sum.FastlyStalledCount != 6 || v6Sum.FastlyHealthyPOP != "" {
		t.Fatalf("expected FastlyAllStalled=true and count=6, got %+v", v6Sum)
	}
	if !v6Sum.Cloudflare1111H1Broken || v6Sum.RecommendedDNS != "https://9.9.9.9/dns-query" || !v6Sum.BareIPDoHWorks {
		t.Fatalf("expected dynamic Quad9 fallback and H1 warning, got %+v", v6Sum)
	}
	if v6Sum.IntlSingleStreamRatio <= 0 || v6Sum.IntlSingleStreamRatio >= 0.70 {
		t.Fatalf("expected IntlSingleStreamRatio < 0.70, got %.2f", v6Sum.IntlSingleStreamRatio)
	}
	joinedEN := strings.Join(v6Sum.FindingsEN, "\n")
	if strings.Contains(joinedEN, "healthy POP: .") || !strings.Contains(joinedEN, "none (all tested POPs stalled)") || !strings.Contains(joinedEN, "9.9.9.9") || !strings.Contains(joinedEN, "Single-stream international") {
		t.Fatalf("unexpected v6 FindingsEN: %s", joinedEN)
	}
	joinedFA := strings.Join(v6Sum.FindingsFA, "\n")
	if strings.Contains(joinedFA, "نود سالم: .") || !strings.Contains(joinedFA, "هیچ‌کدام") || !strings.Contains(joinedFA, "9.9.9.9") {
		t.Fatalf("unexpected v6 FindingsFA: %s", joinedFA)
	}
	if rep.Summary.HealthScore >= 70 {
		t.Fatalf("expected degraded HealthScore, got %d", rep.Summary.HealthScore)
	}

	tmpDir := t.TempDir()
	for _, lang := range []string{"fa", "en"} {
		rep.Lang = lang
		outFile := filepath.Join(tmpDir, "report-"+lang+".html")
		written, renderErr := RenderHTMLFile(rep, outFile)
		if renderErr != nil {
			t.Fatalf("RenderHTMLFile(%s): %v", lang, renderErr)
		}
		raw, readErr := os.ReadFile(written)
		if readErr != nil {
			t.Fatalf("read rendered html: %v", readErr)
		}
		htmlStr := string(raw)
		for _, needle := range []string{AppName, Brand, Author, "<svg", "85.4", "3.1", "fn-test-001"} {
			if !strings.Contains(htmlStr, needle) {
				t.Errorf("HTML (%s) missing %q", lang, needle)
			}
		}
		if strings.Contains(htmlStr, "<!--") || strings.Contains(htmlStr, "/*") {
			t.Errorf("HTML (%s) contains comment marker", lang)
		}
	}
}

type mockTimeoutErr struct{}

func (mockTimeoutErr) Error() string   { return "i/o timeout" }
func (mockTimeoutErr) Timeout() bool   { return true }
func (mockTimeoutErr) Temporary() bool { return true }

func TestErrorCompactionAndRedaction(t *testing.T) {
	opTimeout := &net.OpError{
		Op:     "read",
		Net:    "udp",
		Source: &net.UDPAddr{IP: net.ParseIP("192.0.2.55"), Port: 48712},
		Addr:   &net.UDPAddr{IP: net.ParseIP("94.140.14.14"), Port: 853},
		Err:    mockTimeoutErr{},
	}
	if got := CompactNetErr(opTimeout); got != "TIMEOUT" {
		t.Fatalf("expected TIMEOUT, got %q", got)
	}
	opOther := &net.OpError{
		Op:     "read",
		Net:    "udp",
		Source: &net.UDPAddr{IP: net.ParseIP("192.0.2.55"), Port: 48712},
		Addr:   &net.UDPAddr{IP: net.ParseIP("94.140.14.14"), Port: 853},
		Err:    errors.New("network is unreachable"),
	}
	gotOther := CompactNetErr(opOther)
	if strings.Contains(gotOther, "192.0.2.55") {
		t.Fatalf("CompactNetErr leaked local IP: %q", gotOther)
	}
	if gotOther != "network is unreachable" {
		t.Fatalf("unexpected inner error: %q", gotOther)
	}

	rep := &Report{
		DNS: map[string]DNSResult{
			"local_stub_x": {Server: "10.255.255.1", Err: "from 192.0.2.55 failed"},
			"udp53_1111_x": {Server: "1.1.1.1"},
		},
		Protocols: ProtocolSuite{
			DoQAdGuard853: QUICCheckResult{Err: "dial 192.0.2.55:1234 failed"},
		},
	}
	redactSensitiveReportFields(rep, "192.0.2.55")
	if rep.DNS["local_stub_x"].Server != "10.255.x.x" {
		t.Fatalf("expected local_stub_x masked, got %q", rep.DNS["local_stub_x"].Server)
	}
	if strings.Contains(rep.DNS["local_stub_x"].Err, "192.0.2.55") || strings.Contains(rep.Protocols.DoQAdGuard853.Err, "192.0.2.55") {
		t.Fatalf("raw source IP was not scrubbed from errors: %+v %+v", rep.DNS["local_stub_x"], rep.Protocols.DoQAdGuard853)
	}
	if rep.DNS["udp53_1111_x"].Server != "1.1.1.1" {
		t.Fatalf("public probe server should remain untouched: %q", rep.DNS["udp53_1111_x"].Server)
	}
}

func TestRegionConfigFilesValid(t *testing.T) {
	regDir := filepath.Join("..", "..", "regions")
	for _, code := range []string{"ir", "cn", "ru", "tr", "af", "id", "br", "global"} {
		raw, err := os.ReadFile(filepath.Join(regDir, code+".json"))
		if err != nil {
			t.Fatalf("read %s.json: %v", code, err)
		}
		rc, pErr := ParseRegionConfig(raw)
		if pErr != nil {
			t.Fatalf("parse %s.json: %v", code, pErr)
		}
		if rc.Region != code {
			t.Fatalf("expected region %q, got %q", code, rc.Region)
		}
		if rc.LabelEN == "" || rc.LabelFA == "" || rc.DomesticTierHost == "" {
			t.Fatalf("missing required metadata in %s.json", code)
		}
		if len(rc.DomesticDownload) == 0 || len(rc.InternationalDownload) == 0 || len(rc.InternationalUpload) == 0 {
			t.Fatalf("missing download/upload endpoints in %s.json", code)
		}
	}
}

func TestLoadRegionConfigFromServerCacheAndFallback(t *testing.T) {
	sampleJSON := []byte(`{"region":"xx","label_en":"Test Region","label_fa":"منطقه تست","domestic_tier_host":"127.0.0.1","domestic_download":[{"provider":"TestMirror","host":"127.0.0.1","fallback":"127.0.0.1","path":"/blob","port":80,"use_tls":false}]}`)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/xx.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(sampleJSON)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	pn, err := NewProbeNet("", "127.0.0.1", nil, nil)
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}
	cacheDir := t.TempDir()
	ctx := context.Background()

	rcInline, srcInline := LoadRegionConfig(ctx, pn, Options{RegionConfigJSON: sampleJSON, CacheDir: cacheDir})
	if srcInline != "inline_json" || rcInline.Region != "xx" {
		t.Fatalf("expected inline_json for xx, got %q / %q", srcInline, rcInline.Region)
	}

	rcURL, srcURL := LoadRegionConfig(ctx, pn, Options{
		Region:          "xx",
		RegionConfigURL: srv.URL + "/%s.json",
		CacheDir:        cacheDir,
	})
	if srcURL != "custom_url" || rcURL.LabelEN != "Test Region" || hits.Load() != 1 {
		t.Fatalf("unexpected custom_url load: src=%q label=%q hits=%d", srcURL, rcURL.LabelEN, hits.Load())
	}

	rcCache, srcCache := LoadRegionConfig(ctx, pn, Options{
		Region:   "xx",
		CacheDir: cacheDir,
	})
	if srcCache != "cache" || rcCache.LabelEN != "Test Region" {
		t.Fatalf("expected cache hit for xx, got %q / %q", srcCache, rcCache.LabelEN)
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	rcFallback, srcFallback := LoadRegionConfig(cancelCtx, pn, Options{
		Region:   "zz",
		CacheDir: t.TempDir(),
	})
	if srcFallback != "builtin_global" || rcFallback.Region != "zz" || len(rcFallback.InternationalDownload) == 0 {
		t.Fatalf("unexpected builtin_global fallback: src=%q rc=%+v", srcFallback, rcFallback)
	}
}

func TestSingleMultiDownloadAndAdaptiveUpload(t *testing.T) {
	blob := make([]byte, 2*1024*1024)
	for i := range blob {
		blob[i] = byte(i & 0xFF)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__up" && r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "/blob", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("parse server addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	pn, err := NewProbeNet("", "127.0.0.1", nil, nil)
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}

	ctx := context.Background()
	dl, winEP, _ := measureSideDownload(ctx, pn, "domestic", []SpeedEndpoint{
		{Provider: "RedirectMirror", Host: "127.0.0.1", Fallback: "127.0.0.1", Path: "/redir", Port: port, UseTLS: false},
	}, 900*time.Millisecond, false)
	if !dl.OK || winEP.Provider != "RedirectMirror" || dl.SingleStreamMbps <= 0 || dl.MultiStreamMbps <= 0 || dl.MultiStreamCount != 4 {
		t.Fatalf("measureSideDownload single+multi failed: %+v", dl)
	}

	bestUp, singleUp, multiUp, upBytes, upOK := MeasureAdaptiveUpload(ctx, pn, []SpeedEndpoint{
		{Provider: "MockAdaptiveUp", Host: "127.0.0.1", Fallback: "127.0.0.1", Path: "/__up", Port: port, UseTLS: false},
	}, 3*time.Second)
	if !upOK || bestUp <= 0 || singleUp <= 0 || multiUp <= 0 || upBytes <= 0 {
		t.Fatalf("MeasureAdaptiveUpload failed: ok=%v best=%.2f single=%.2f multi=%.2f bytes=%d", upOK, bestUp, singleUp, multiUp, upBytes)
	}
}

func TestUnknownRegion404FastFallbackAndCache(t *testing.T) {
	for _, alias := range []string{"", "other", "OTHER", "auto", "default", "none", "world", "all"} {
		if got := NormalizeRegion(alias); got != "global" {
			t.Fatalf("NormalizeRegion(%q) = %q, want global", alias, got)
		}
	}
	if got := NormalizeRegion(" TR "); got != "tr" {
		t.Fatalf("NormalizeRegion(\" TR \") = %q, want tr", got)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	pn, err := NewProbeNet("", "127.0.0.1", nil, nil)
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}
	cacheDir := t.TempDir()
	ctx := context.Background()

	rc1, src1 := LoadRegionConfig(ctx, pn, Options{
		Region:          "zz",
		RegionConfigURL: srv.URL + "/%s.json",
		CacheDir:        cacheDir,
	})
	if src1 != "fallback_global" || !rc1.Fallback || rc1.Region != "zz" || len(rc1.InternationalDownload) == 0 || hits.Load() != 1 {
		t.Fatalf("unexpected first 404 fallback: src=%q fallback=%v region=%q hits=%d", src1, rc1.Fallback, rc1.Region, hits.Load())
	}

	rc2, src2 := LoadRegionConfig(ctx, pn, Options{
		Region:          "zz",
		RegionConfigURL: srv.URL + "/%s.json",
		CacheDir:        cacheDir,
	})
	if src2 != "fallback_global_cache" || !rc2.Fallback || rc2.Region != "zz" || hits.Load() != 1 {
		t.Fatalf("expected cached fallback without extra HTTP hit: src=%q fallback=%v region=%q hits=%d", src2, rc2.Fallback, rc2.Region, hits.Load())
	}
}

func TestAggressiveDPIModesAndPlaybook(t *testing.T) {
	hsPad := BuildClientHelloAdvanced("x.com", false, 3500, 0, false, nil, nil, false)
	if idx := strings.Index(string(hsPad), "x.com"); idx < 3500 {
		t.Fatalf("expected padBeforeSNI to push SNI past 3500 bytes, got idx=%d", idx)
	}
	if got := mixedCaseSNI("x.com"); got != "X.CoM" {
		t.Fatalf("mixedCaseSNI(\"x.com\") = %q, want X.CoM", got)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		for i := 0; i < 6; i++ {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			var acc []byte
			buf := make([]byte, 8192)
			for {
				wait := 2 * time.Second
				if len(acc) >= 40 && (bytes.Contains(acc, []byte("x.com")) || bytes.Contains(acc, []byte("X.CoM")) || bytes.Contains(acc, []byte("cloudflare.com"))) {
					wait = 80 * time.Millisecond
				}
				_ = c.SetReadDeadline(time.Now().Add(wait))
				n, rErr := c.Read(buf)
				if n > 0 {
					acc = append(acc, buf[:n]...)
				}
				if rErr != nil {
					break
				}
			}
			if len(acc) > 0 {
				_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})
			}
			_ = c.Close()
		}
	}()

	pn, err := NewProbeNet("", "127.0.0.1", nil, nil)
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}
	ctx := context.Background()
	for _, mode := range []string{"split_5b", "rec_hdr_split", "rec_split_10", "sni_upper_mixed", "pad_before_sni", "clean_sni_reality"} {
		res := RawTLSProbe(ctx, pn, "127.0.0.1", "x.com", mode, port, 3*time.Second)
		if !res.OK || res.Outcome != "TLS_SERVER_HELLO" {
			t.Fatalf("RawTLSProbe mode %q failed against mock TLS: %+v", mode, res)
		}
	}
	<-doneCh

	rep := &Report{
		App:     AppName,
		Brand:   Brand,
		Author:  Author,
		Version: Version,
		RepoURL: RepoURL,
		Lang:    "fa",
		DNS: map[string]DNSResult{
			"udp53_8844_x": {OK: true, IPs: []string{"10.10.34.35"}, Verdict: "SINKHOLE (10.10.34.35)"},
			"tcp53_1111_x": {OK: true, IPs: []string{"172.66.0.227"}, Verdict: "OK (172.66.0.227)"},
			"tcp53_8888_x": {OK: true, IPs: []string{"172.66.0.227"}, Verdict: "OK (172.66.0.227)"},
		},
		Protocols: ProtocolSuite{
			PortQuiz443:   PortCheckResult{OK: true},
			PortQuiz2083:  PortCheckResult{OK: true},
			PortQuiz8443:  PortCheckResult{OK: true},
			PortQuiz51820: PortCheckResult{OK: true},
		},
		DPI: map[string]TLSResult{
			"cloudflare_tls":        {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"cf_clean_rec_split_2":  {OK: false, Outcome: "TCP_RST_INJECTED"},
			"x_normal":              {OK: false, Outcome: "RAW_HTTP_HTTP/1.1 302 found"},
			"x_rec_split_2":         {OK: false, Outcome: "TCP_RST_INJECTED"},
			"x_split_5b":            {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_rec_hdr_split":       {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_rec_split_10":        {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_sni_mixed_case":      {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_clean_sni_reality":   {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"do_spaces_normal":      {OK: false, Outcome: "RAW_HTTP_HTTP/1.1 302 found"},
			"do_spaces_sni_mixed":   {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_hetzner_404": {OK: false, Outcome: "RAW_HTTP_HTTP/1.1 302 found"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
		HTTPBlock: HTTPBlockResult{OK: true, Status: 302, BlockSig: "ISP_HTTP_BLOCKPAGE_ZMN"},
	}
	sum := BuildDiagnosisSummary(rep)
	rep.Summary = sum
	if !sum.AntiFragTrapDetected || !sum.CaseSensitiveSNIFilter || sum.RecommendedFragment != "tlshello,1-5,5-15" {
		t.Fatalf("unexpected aggressive summary flags: %+v", sum)
	}
	if len(sum.AggressivePlaybookFA) == 0 || len(sum.AggressivePlaybookEN) == 0 || len(sum.DPIFingerprint) == 0 {
		t.Fatalf("expected non-empty playbook and fingerprint: %+v", sum)
	}
	htmlBytes, err := RenderHTMLBytes(rep)
	if err != nil {
		t.Fatalf("RenderHTMLBytes: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "ANTI_FRAG_RST_TRAP_ON_CDN") || !strings.Contains(htmlStr, "CASE_SENSITIVE_SNI_DPI") {
		t.Fatalf("expected aggressive fingerprint badges in rendered HTML")
	}

	cleanVPNRep := &Report{
		DNS: map[string]DNSResult{
			"local_stub_https_rr": {OK: true, Verdict: "OK (HTTPS_RR=1)"},
			"udp53_8844_https_rr": {OK: true, Verdict: "STRIPPED (HTTPS_RR=0)"},
			"udp53_8844_x":        {OK: true, IPs: []string{"172.66.0.227"}, Verdict: "OK (172.66.0.227)"},
		},
		Protocols: ProtocolSuite{
			PortQuiz443:     PortCheckResult{OK: true},
			PortQuiz2083:    PortCheckResult{OK: true},
			PortQuiz8443:    PortCheckResult{OK: true},
			PortQuiz51820:   PortCheckResult{OK: true},
			DoTAdGuard:      DoTCheckResult{TCP: true, TLSOK: true},
			DoQAdGuard853:   QUICCheckResult{OK: true, Bytes: 136},
			QUICCF443:       QUICCheckResult{OK: true, Bytes: 1200},
			DoHIP1111:       DoHCheckResult{OK: true, HTTPCode: 200},
			DoHDomainCF:     DoHCheckResult{OK: true, HTTPCode: 200},
		},
		DPI: map[string]TLSResult{
			"synthetic_hetzner_404":  {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_vultr_404":    {OK: false, Outcome: "TLS_TIMEOUT"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_normal":               {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"do_spaces_normal":       {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
	}
	cleanSum := BuildDiagnosisSummary(cleanVPNRep)
	if cleanSum.RootCauseVerdict != "CLEAN_UNFILTERED_CONNECTION" || cleanSum.HealthScore != 100 || cleanSum.SNIResetConfirmed || cleanSum.HTTPSRRStripped {
		t.Fatalf("expected clean verdict without false positive on clean VPN, got: %+v", cleanSum)
	}
}

func TestOpenNetworkHTTP403AndAntiFragConsistency(t *testing.T) {
	http403Clean := &Report{
		App:     AppName,
		Brand:   Brand,
		Author:  Author,
		Version: Version,
		RepoURL: RepoURL,
		Lang:    "en",
		Protocols: ProtocolSuite{
			PortQuiz443:   PortCheckResult{OK: true},
			PortQuiz2083:  PortCheckResult{OK: true},
			PortQuiz8443:  PortCheckResult{OK: true},
			PortQuiz51820: PortCheckResult{OK: true},
			DoTAdGuard:    DoTCheckResult{TCP: true, TLSOK: true},
			DoQAdGuard853: QUICCheckResult{OK: true, Bytes: 136},
			QUICCF443:     QUICCheckResult{OK: true, Bytes: 1200},
			DoHIP1111:     DoHCheckResult{OK: true, HTTPCode: 200},
			DoHDomainCF:   DoHCheckResult{OK: true, HTTPCode: 200},
		},
		DPI: map[string]TLSResult{
			"synthetic_hetzner_404":  {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_vultr_404":    {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_normal":               {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
		HTTPBlock: HTTPBlockResult{OK: true, Status: 403, BlockSig: "HTTP_403"},
	}
	http403Sum := BuildDiagnosisSummary(http403Clean)
	http403Clean.Summary = http403Sum
	if http403Sum.RootCauseVerdict != "CLEAN_UNFILTERED_CONNECTION" || http403Sum.HealthScore != 100 || len(http403Sum.DPIFingerprint) != 0 {
		t.Fatalf("plain HTTP 403 triggered false filtering verdict: %+v", http403Sum)
	}
	html403, err := RenderHTMLBytes(http403Clean)
	if err != nil {
		t.Fatalf("RenderHTMLBytes(http403Clean): %v", err)
	}
	if !strings.Contains(string(html403), "HTTP_403 (ORIGIN)") {
		t.Fatalf("expected non-ISP HTTP_403 origin status label in HTML")
	}

	ispBlockRep := &Report{
		Protocols: ProtocolSuite{
			PortQuiz443:   PortCheckResult{OK: true},
			PortQuiz2083:  PortCheckResult{OK: true},
			PortQuiz8443:  PortCheckResult{OK: true},
			PortQuiz51820: PortCheckResult{OK: true},
			DoTAdGuard:    DoTCheckResult{TCP: true, TLSOK: true},
			DoQAdGuard853: QUICCheckResult{OK: true, Bytes: 136},
			QUICCF443:     QUICCheckResult{OK: true, Bytes: 1200},
			DoHIP1111:     DoHCheckResult{OK: true, HTTPCode: 200},
			DoHDomainCF:   DoHCheckResult{OK: true, HTTPCode: 200},
		},
		HTTPBlock: HTTPBlockResult{OK: true, Status: 302, BlockSig: "ISP_HTTP_BLOCKPAGE_ZMN"},
	}
	ispBlockSum := BuildDiagnosisSummary(ispBlockRep)
	if ispBlockSum.RootCauseVerdict != "ISP_CORE_FILTERING_CONFIRMED" || ispBlockSum.HealthScore != 80 {
		t.Fatalf("expected ISP_CORE_FILTERING_CONFIRMED with health 80 on ZMN blockpage, got: %+v", ispBlockSum)
	}
	foundZMN := false
	for _, fp := range ispBlockSum.DPIFingerprint {
		if fp == "ISP_HTTP_BLOCKPAGE_ZMN" {
			foundZMN = true
			break
		}
	}
	if !foundZMN {
		t.Fatalf("expected ISP_HTTP_BLOCKPAGE_ZMN in DPIFingerprint, got: %+v", ispBlockSum.DPIFingerprint)
	}

	antiFragWorkingX := &Report{
		Protocols: ProtocolSuite{
			PortQuiz443:   PortCheckResult{OK: true},
			PortQuiz2083:  PortCheckResult{OK: true},
			PortQuiz8443:  PortCheckResult{OK: true},
			PortQuiz51820: PortCheckResult{OK: true},
			DoTAdGuard:    DoTCheckResult{TCP: true, TLSOK: true},
			DoQAdGuard853: QUICCheckResult{OK: true, Bytes: 136},
			QUICCF443:     QUICCheckResult{OK: true, Bytes: 1200},
			DoHIP1111:     DoHCheckResult{OK: true, HTTPCode: 200},
			DoHDomainCF:   DoHCheckResult{OK: true, HTTPCode: 200},
		},
		DPI: map[string]TLSResult{
			"cloudflare_tls":         {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"cf_clean_rec_split_2":   {OK: false, Outcome: "TCP_RST_INJECTED"},
			"x_normal":               {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_split_5b":             {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_hetzner_404":  {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_vultr_404":    {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
	}
	afSum := BuildDiagnosisSummary(antiFragWorkingX)
	if !afSum.AntiFragTrapDetected || afSum.SNIResetConfirmed || afSum.BestEvasionMethod != "tls_header_micro_split" || afSum.RecommendedFragment != "tlshello,1-5,5-15" {
		t.Fatalf("unexpected anti-frag summary with working x_normal: %+v", afSum)
	}
	afFindings := strings.Join(afSum.FindingsEN, "\n")
	if strings.Contains(afFindings, "none_needed") || strings.Contains(afFindings, "Dual-server synthetic 404 trap") {
		t.Fatalf("contradictory finding text produced: %s", afFindings)
	}

	sniResetOnly := &Report{
		Protocols: ProtocolSuite{
			PortQuiz443:   PortCheckResult{OK: true},
			PortQuiz2083:  PortCheckResult{OK: true},
			PortQuiz8443:  PortCheckResult{OK: true},
			PortQuiz51820: PortCheckResult{OK: true},
		},
		DPI: map[string]TLSResult{
			"x_normal":               {OK: false, Outcome: "TCP_RST_INJECTED"},
			"x_split_5b":             {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_hetzner_404":  {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_vultr_404":    {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
	}
	sniSum := BuildDiagnosisSummary(sniResetOnly)
	if !sniSum.SNIResetConfirmed {
		t.Fatalf("expected SNIResetConfirmed on x_normal TCP_RST_INJECTED")
	}
	sniFindings := strings.Join(sniSum.FindingsEN, "\n")
	if !strings.Contains(sniFindings, "Active mid-path TCP RST injection") || strings.Contains(sniFindings, "Dual-server synthetic 404 trap") {
		t.Fatalf("unexpected SNI reset finding text when synthetic probes passed: %s", sniFindings)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	reqCh := make(chan string, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			reqCh <- ""
			return
		}
		defer c.Close()
		buf := make([]byte, 2048)
		n, _ := c.Read(buf)
		reqCh <- string(buf[:n])
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
	}()
	pn, err := NewProbeNet("", "127.0.0.1", nil, func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}
	dctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	httpRes := HTTPHostProbe(dctx, pn, "78.46.170.2", "probe-test-404.pages.dev", 2*time.Second)
	gotReq := <-reqCh
	if !httpRes.OK || httpRes.Status != 200 || httpRes.BlockSig != "" {
		t.Fatalf("unexpected HTTPHostProbe result: %+v", httpRes)
	}
	if !strings.Contains(gotReq, "User-Agent: FilterNet/") || strings.Contains(gotReq, "User-Agent: Mozilla/5.0\r\n") {
		t.Fatalf("unexpected User-Agent in HTTPHostProbe request: %q", gotReq)
	}

	transientDoTimeout := &Report{
		Protocols: ProtocolSuite{
			PortQuiz443:   PortCheckResult{OK: true},
			PortQuiz2083:  PortCheckResult{OK: true},
			PortQuiz8443:  PortCheckResult{OK: true},
			PortQuiz51820: PortCheckResult{OK: true},
			DoTAdGuard:    DoTCheckResult{TCP: true, TLSOK: true},
			DoQAdGuard853: QUICCheckResult{OK: true, Bytes: 136},
			QUICCF443:     QUICCheckResult{OK: true, Bytes: 1200},
			DoHIP1111:     DoHCheckResult{OK: true, HTTPCode: 200},
			DoHDomainCF:   DoHCheckResult{OK: true, HTTPCode: 200},
		},
		DPI: map[string]TLSResult{
			"synthetic_hetzner_404":  {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_vultr_404":    {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_normal":               {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"do_spaces_normal":       {OK: false, Outcome: "TCP_TIMEOUT"},
		},
	}
	doTimeoutSum := BuildDiagnosisSummary(transientDoTimeout)
	if doTimeoutSum.SNIResetConfirmed || doTimeoutSum.RootCauseVerdict != "CLEAN_UNFILTERED_CONNECTION" || doTimeoutSum.HealthScore != 100 {
		t.Fatalf("transient do_spaces TCP_TIMEOUT caused false filtering verdict: %+v", doTimeoutSum)
	}

	transientDoEOF := &Report{
		Protocols: transientDoTimeout.Protocols,
		DPI: map[string]TLSResult{
			"synthetic_hetzner_404":  {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_vultr_404":    {OK: false, Outcome: "EOF_CLOSE"},
			"synthetic_hetzner_ctrl": {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"x_normal":               {OK: true, Outcome: "TLS_SERVER_HELLO"},
			"do_spaces_normal":       {OK: false, Outcome: "EOF_CLOSE"},
			"do_spaces_sni_mixed":    {OK: true, Outcome: "TLS_SERVER_HELLO"},
		},
	}
	doEOFSum := BuildDiagnosisSummary(transientDoEOF)
	if doEOFSum.CaseSensitiveSNIFilter || doEOFSum.SNIResetConfirmed || doEOFSum.RootCauseVerdict != "CLEAN_UNFILTERED_CONNECTION" || doEOFSum.HealthScore != 100 || len(doEOFSum.DPIFingerprint) != 0 {
		t.Fatalf("transient do_spaces EOF_CLOSE caused false CaseSensitiveSNIFilter or unhealthy verdict: %+v", doEOFSum)
	}
}
