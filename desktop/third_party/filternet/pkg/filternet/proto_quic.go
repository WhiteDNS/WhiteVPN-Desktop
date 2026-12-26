package filternet

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type PortCheckResult struct {
	OK    bool    `json:"ok"`
	RTTMs float64 `json:"rtt_ms"`
	Err   string  `json:"err,omitempty"`
}

type DoTCheckResult struct {
	TCP   bool    `json:"tcp"`
	TLSOK bool    `json:"tls_ok"`
	RTTMs float64 `json:"rtt_ms"`
	Err   string  `json:"err,omitempty"`
}

type DoHCheckResult struct {
	OK       bool    `json:"ok"`
	HTTPCode int     `json:"http_code"`
	RTTMs    float64 `json:"rtt_ms"`
	Err      string  `json:"err,omitempty"`
}

type QUICCheckResult struct {
	OK    bool    `json:"ok"`
	Bytes int     `json:"bytes"`
	RTTMs float64 `json:"rtt_ms"`
	Err   string  `json:"err,omitempty"`
}

type NTPCheckResult struct {
	OK    bool    `json:"ok"`
	RTTMs float64 `json:"rtt_ms"`
	Err   string  `json:"err,omitempty"`
}

type ProtocolSuite struct {
	PortQuizIP      string          `json:"portquiz_ip"`
	PortQuiz443     PortCheckResult `json:"portquiz_443"`
	PortQuiz853     PortCheckResult `json:"portquiz_853"`
	PortQuiz2083    PortCheckResult `json:"portquiz_2083"`
	PortQuiz8443    PortCheckResult `json:"portquiz_8443"`
	PortQuiz51820   PortCheckResult `json:"portquiz_51820"`
	DoT1111         DoTCheckResult  `json:"dot_1111"`
	DoTAdGuard      DoTCheckResult  `json:"dot_adguard"`
	DoQAdGuard853   QUICCheckResult `json:"doq_adguard_853"`
	QUICCF443       QUICCheckResult `json:"quic_cf_443"`
	DoHIP1111       DoHCheckResult  `json:"doh_ip_1111"`
	DoHIP1111H2     DoHCheckResult  `json:"doh_ip_1111_h2,omitempty"`
	DoHIP8888       DoHCheckResult  `json:"doh_ip_8888,omitempty"`
	DoHIP9999       DoHCheckResult  `json:"doh_ip_9999,omitempty"`
	DoHIPAdGuard    DoHCheckResult  `json:"doh_ip_adguard,omitempty"`
	DoHDomainCF     DoHCheckResult  `json:"doh_domain_cf"`
	DoHDomainGoogle DoHCheckResult  `json:"doh_domain_google"`
	NTPGoogle       NTPCheckResult  `json:"ntp_google"`
	NTPCloudflare   NTPCheckResult  `json:"ntp_cloudflare"`
}

func ProbeTCPPort(ctx context.Context, pn *ProbeNet, ip string, port int, timeout time.Duration) PortCheckResult {
	conn, rtt, err := pn.DialTCP(ctx, ip, port, timeout, true)
	if err != nil {
		return PortCheckResult{OK: false, RTTMs: rtt, Err: CompactNetErr(err)}
	}
	_ = conn.Close()
	return PortCheckResult{OK: true, RTTMs: rtt}
}

func DoTHandshakeProbe(ctx context.Context, pn *ProbeNet, ip, sni string, timeout time.Duration) DoTCheckResult {
	res := DoTCheckResult{}
	t0 := time.Now()
	conn, _, err := pn.DialTCP(ctx, ip, 853, timeout, true)
	if err != nil {
		res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
		res.Err = CompactNetErr(err)
		return res
	}
	res.TCP = true
	tconn := tls.Client(conn, &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
	})
	_ = tconn.SetDeadline(time.Now().Add(timeout))
	hErr := tconn.HandshakeContext(ctx)
	res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
	_ = tconn.Close()
	if hErr != nil {
		res.Err = CompactNetErr(hErr)
		return res
	}
	res.TLSOK = true
	return res
}

func DoHProbe(ctx context.Context, pn *ProbeNet, ip, sni string, timeout time.Duration) DoHCheckResult {
	path := "/dns-query?name=x.com&type=A"
	if sni == "dns.google" || ip == "8.8.8.8" {
		path = "/resolve?name=x.com&type=A"
	}
	r := pn.FetchHTTPPinned(
		ctx,
		ip,
		sni,
		path,
		443,
		true,
		false,
		http.MethodGet,
		nil,
		map[string]string{"Accept": "application/dns-json"},
		16384,
		timeout,
	)
	return DoHCheckResult{
		OK:       r.OK && r.HTTPCode == 200,
		HTTPCode: r.HTTPCode,
		RTTMs:    r.ElapsedMs,
		Err:      r.Err,
	}
}

func DoHProbeWire(ctx context.Context, pn *ProbeNet, ip, sni string, allowHTTP2 bool, timeout time.Duration) DoHCheckResult {
	wire := BuildDNSQuery("x.com", 1, 0x1234)
	enc := base64.RawURLEncoding.EncodeToString(wire)
	path := "/dns-query?dns=" + enc
	var r HTTPFetchResult
	if allowHTTP2 {
		r = pn.FetchHTTPPinnedH2(ctx, ip, sni, path, 443, true, false, http.MethodGet, nil, map[string]string{"Accept": "application/dns-message"}, 4096, timeout)
	} else {
		r = pn.FetchHTTPPinned(ctx, ip, sni, path, 443, true, false, http.MethodGet, nil, map[string]string{"Accept": "application/dns-message"}, 4096, timeout)
	}
	ok := r.OK && r.HTTPCode == 200 && len(r.BodyPreview) >= 12
	return DoHCheckResult{
		OK:       ok,
		HTTPCode: r.HTTPCode,
		RTTMs:    r.ElapsedMs,
		Err:      r.Err,
	}
}

func ResolveDoHA(ctx context.Context, pn *ProbeNet, domain string) string {
	wire := BuildDNSQuery(domain, 1, 0x2468)
	enc := base64.RawURLEncoding.EncodeToString(wire)
	candidates := []struct {
		ip string
		h2 bool
	}{
		{"1.1.1.1", true},
		{"9.9.9.9", true},
		{"8.8.8.8", false},
		{"94.140.14.14", false},
	}
	for _, c := range candidates {
		var r HTTPFetchResult
		if c.h2 {
			r = pn.FetchHTTPPinnedH2(ctx, c.ip, c.ip, "/dns-query?dns="+enc, 443, true, false, http.MethodGet, nil, map[string]string{"Accept": "application/dns-message"}, 4096, 2200*time.Millisecond)
		} else {
			r = pn.FetchHTTPPinned(ctx, c.ip, c.ip, "/dns-query?dns="+enc, 443, true, false, http.MethodGet, nil, map[string]string{"Accept": "application/dns-message"}, 4096, 2200*time.Millisecond)
		}
		if r.HTTPCode == 200 && len(r.BodyPreview) >= 12 {
			parsed := ParseDNSReply(r.BodyPreview)
			for _, ipStr := range parsed.IPs {
				if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
					return p.To4().String()
				}
			}
		}
	}
	r := pn.FetchHTTPPinned(
		ctx,
		"1.1.1.1",
		"1.1.1.1",
		"/dns-query?name="+domain+"&type=A",
		443,
		true,
		false,
		http.MethodGet,
		nil,
		map[string]string{"Accept": "application/dns-json"},
		16384,
		2200*time.Millisecond,
	)
	if r.HTTPCode != 200 || len(r.BodyPreview) == 0 {
		return ""
	}
	var payload struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(r.BodyPreview, &payload); err != nil {
		return ""
	}
	for _, ans := range payload.Answer {
		if ans.Type == 1 {
			cand := strings.TrimSpace(ans.Data)
			if parsed := net.ParseIP(cand); parsed != nil && parsed.To4() != nil {
				return parsed.To4().String()
			}
		}
	}
	return ""
}

func HKDFExpandLabel(secret []byte, label string, length int) []byte {
	fullLabel := append([]byte("tls13 "), []byte(label)...)
	info := make([]byte, 0, 4+len(fullLabel))
	info = append(info, byte(length>>8), byte(length), byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0x00)
	var out []byte
	var prev []byte
	for c := byte(1); len(out) < length; c++ {
		mac := hmac.New(sha256.New, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{c})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func BuildQUICInitialPacket(sni, alpn string) []byte {
	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	tpBytes := []byte{0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x05, 0x02, 0x44, 0x00, 0x06, 0x02, 0x44, 0x00, 0x08, 0x01, 0x04, 0x0F, byte(len(scid))}
	tpBytes = append(tpBytes, scid...)
	tpExt := make([]byte, 4+len(tpBytes))
	binary.BigEndian.PutUint16(tpExt[0:2], 0x0039)
	binary.BigEndian.PutUint16(tpExt[2:4], uint16(len(tpBytes)))
	copy(tpExt[4:], tpBytes)

	if alpn == "" {
		alpn = "h3"
	}
	chBody := BuildClientHello(sni, false, 0, false, []string{alpn}, tpExt, true)
	fLen := len(chBody)
	cryptoFrame := make([]byte, 4+fLen)
	cryptoFrame[0] = 0x06
	cryptoFrame[1] = 0x00
	cryptoFrame[2] = byte(0x40 | ((fLen >> 8) & 0x3F))
	cryptoFrame[3] = byte(fLen & 0xFF)
	copy(cryptoFrame[4:], chBody)

	headerLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + 4
	padNeeded := 1200 - (headerLen + len(cryptoFrame) + 16)
	if padNeeded < 0 {
		padNeeded = 0
	}
	payload := make([]byte, len(cryptoFrame)+padNeeded)
	copy(payload, cryptoFrame)

	pktLenField := len(payload) + 4 + 16
	hdr := make([]byte, 0, headerLen)
	hdr = append(hdr, 0xC3, 0x00, 0x00, 0x00, 0x01, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0x00)
	hdr = append(hdr, byte(0x40|((pktLenField>>8)&0x3F)), byte(pktLenField&0xFF))
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x00)

	salt := []byte{0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A}
	saltMac := hmac.New(sha256.New, salt)
	saltMac.Write(dcid)
	initialSecret := saltMac.Sum(nil)

	clientSecret := HKDFExpandLabel(initialSecret, "client in", 32)
	key := HKDFExpandLabel(clientSecret, "quic key", 16)
	iv := HKDFExpandLabel(clientSecret, "quic iv", 12)
	hpKey := HKDFExpandLabel(clientSecret, "quic hp", 16)

	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	enc := gcm.Seal(nil, iv, payload, hdr)

	hpBlk, _ := aes.NewCipher(hpKey)
	mask := make([]byte, 16)
	hpBlk.Encrypt(mask, enc[:16])

	hdrMasked := append([]byte(nil), hdr...)
	hdrMasked[0] ^= mask[0] & 0x0F
	for i := 0; i < 4; i++ {
		hdrMasked[len(hdrMasked)-4+i] ^= mask[1+i]
	}
	return append(hdrMasked, enc...)
}

func QUICUDPProbe(ctx context.Context, pn *ProbeNet, ip, sni, alpn string, port int, timeout time.Duration) QUICCheckResult {
	pkt := BuildQUICInitialPacket(sni, alpn)
	t0 := time.Now()
	conn, err := pn.DialUDP(ctx, ip, port, timeout, true)
	if err != nil {
		return QUICCheckResult{OK: false, RTTMs: round2(float64(time.Since(t0).Microseconds()) / 1000.0), Err: CompactNetErr(err)}
	}
	defer conn.Close()
	if _, err := conn.Write(pkt); err != nil {
		return QUICCheckResult{OK: false, RTTMs: round2(float64(time.Since(t0).Microseconds()) / 1000.0), Err: CompactNetErr(err)}
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	rtt := round2(float64(time.Since(t0).Microseconds()) / 1000.0)
	if err != nil {
		return QUICCheckResult{OK: false, Bytes: 0, RTTMs: rtt, Err: CompactNetErr(err)}
	}
	return QUICCheckResult{OK: n > 0, Bytes: n, RTTMs: rtt}
}

func NTPProbe(ctx context.Context, pn *ProbeNet, ip string, timeout time.Duration) NTPCheckResult {
	pkt := make([]byte, 48)
	pkt[0] = 0x1B
	t0 := time.Now()
	conn, err := pn.DialUDP(ctx, ip, 123, timeout, true)
	if err != nil {
		return NTPCheckResult{OK: false, RTTMs: round2(float64(time.Since(t0).Microseconds()) / 1000.0), Err: CompactNetErr(err)}
	}
	defer conn.Close()
	if _, err := conn.Write(pkt); err != nil {
		return NTPCheckResult{OK: false, RTTMs: round2(float64(time.Since(t0).Microseconds()) / 1000.0), Err: CompactNetErr(err)}
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	rtt := round2(float64(time.Since(t0).Microseconds()) / 1000.0)
	if err != nil {
		return NTPCheckResult{OK: false, RTTMs: rtt, Err: CompactNetErr(err)}
	}
	return NTPCheckResult{OK: n >= 48, RTTMs: rtt}
}

func RunProtocolChecks(ctx context.Context, pn *ProbeNet) ProtocolSuite {
	pqIP := ResolveDoHA(ctx, pn, "portquiz.net")
	if pqIP == "" {
		pqIP = "13.216.200.40"
	}
	suite := ProtocolSuite{PortQuizIP: pqIP}
	var wg sync.WaitGroup
	wg.Add(14)

	go func() {
		defer wg.Done()
		suite.PortQuiz443 = ProbeTCPPort(ctx, pn, pqIP, 443, 2500*time.Millisecond)
		suite.PortQuiz853 = ProbeTCPPort(ctx, pn, pqIP, 853, 2500*time.Millisecond)
		suite.PortQuiz2083 = ProbeTCPPort(ctx, pn, pqIP, 2083, 2500*time.Millisecond)
		suite.PortQuiz8443 = ProbeTCPPort(ctx, pn, pqIP, 8443, 2500*time.Millisecond)
		suite.PortQuiz51820 = ProbeTCPPort(ctx, pn, pqIP, 51820, 2500*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		suite.DoT1111 = DoTHandshakeProbe(ctx, pn, "1.1.1.1", "cloudflare-dns.com", 3*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoTAdGuard = DoTHandshakeProbe(ctx, pn, "94.140.14.14", "dns.adguard-dns.com", 3*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoQAdGuard853 = QUICUDPProbe(ctx, pn, "94.140.14.14", "dns.adguard-dns.com", "doq", 853, 2500*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		suite.QUICCF443 = QUICUDPProbe(ctx, pn, "104.16.132.229", "cloudflare.com", "h3", 443, 2500*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		suite.DoHIP1111 = DoHProbe(ctx, pn, "1.1.1.1", "1.1.1.1", 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoHIP1111H2 = DoHProbeWire(ctx, pn, "1.1.1.1", "1.1.1.1", true, 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoHIP8888 = DoHProbeWire(ctx, pn, "8.8.8.8", "8.8.8.8", false, 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoHIP9999 = DoHProbeWire(ctx, pn, "9.9.9.9", "9.9.9.9", true, 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoHIPAdGuard = DoHProbeWire(ctx, pn, "94.140.14.14", "94.140.14.14", false, 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoHDomainCF = DoHProbe(ctx, pn, "104.16.248.249", "cloudflare-dns.com", 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.DoHDomainGoogle = DoHProbe(ctx, pn, "8.8.8.8", "dns.google", 4*time.Second)
	}()
	go func() {
		defer wg.Done()
		suite.NTPGoogle = NTPProbe(ctx, pn, "216.239.35.4", 2200*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		suite.NTPCloudflare = NTPProbe(ctx, pn, "162.159.200.1", 2200*time.Millisecond)
	}()

	wg.Wait()
	return suite
}
