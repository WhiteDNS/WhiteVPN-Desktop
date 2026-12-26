package filternet

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type TLSResult struct {
	OK      bool    `json:"ok"`
	Outcome string  `json:"outcome"`
	TCPMs   float64 `json:"tcp_ms,omitempty"`
	TLSMs   float64 `json:"tls_ms,omitempty"`
	Error   string  `json:"error,omitempty"`
}

type HTTPBlockResult struct {
	OK       bool   `json:"ok"`
	Status   int    `json:"status,omitempty"`
	BlockSig string `json:"block_sig,omitempty"`
	Error    string `json:"error,omitempty"`
}

func appendU16Ext(dst []byte, extType uint16, payload []byte) []byte {
	dst = append(dst, byte(extType>>8), byte(extType), byte(len(payload)>>8), byte(len(payload)))
	return append(dst, payload...)
}

func BuildClientHello(sni string, tls12 bool, padTo int, greaseECH bool, alpnProtos []string, extraExts []byte, emptySession bool) []byte {
	return BuildClientHelloAdvanced(sni, tls12, 0, padTo, greaseECH, alpnProtos, extraExts, emptySession)
}

func BuildClientHelloAdvanced(sni string, tls12 bool, padBeforeSNI, padTo int, greaseECH bool, alpnProtos []string, extraExts []byte, emptySession bool) []byte {
	randBytes := make([]byte, 32)
	_, _ = rand.Read(randBytes)
	var sessID []byte
	if !emptySession {
		sessID = make([]byte, 32)
		_, _ = rand.Read(sessID)
	}
	ciphers := []byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2F, 0xC0, 0x2B, 0xC0, 0x30, 0xC0, 0x2C, 0xCC, 0xA9, 0xCC, 0xA8}

	var exts []byte
	if padBeforeSNI > 0 {
		exts = appendU16Ext(exts, 0x0015, make([]byte, padBeforeSNI))
	}
	sniBytes := []byte(sni)
	sniList := make([]byte, 0, 5+len(sniBytes))
	sniList = append(sniList, byte((len(sniBytes)+3)>>8), byte(len(sniBytes)+3), 0x00, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	sniList = append(sniList, sniBytes...)
	exts = appendU16Ext(exts, 0x0000, sniList)

	if len(alpnProtos) == 0 {
		alpnProtos = []string{"h2", "http/1.1"}
	}
	var alpnInner []byte
	for _, p := range alpnProtos {
		alpnInner = append(alpnInner, byte(len(p)))
		alpnInner = append(alpnInner, []byte(p)...)
	}
	alpnExt := append([]byte{byte(len(alpnInner) >> 8), byte(len(alpnInner))}, alpnInner...)
	exts = appendU16Ext(exts, 0x0010, alpnExt)

	sigAlgs := []byte{0x00, 0x0C, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01}
	exts = appendU16Ext(exts, 0x000D, sigAlgs)

	groups := []byte{0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18}
	exts = appendU16Ext(exts, 0x000A, groups)

	if !tls12 {
		exts = appendU16Ext(exts, 0x002B, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
		keyPub := make([]byte, 32)
		_, _ = rand.Read(keyPub)
		ks := make([]byte, 0, 38)
		ks = append(ks, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20)
		ks = append(ks, keyPub...)
		exts = appendU16Ext(exts, 0x0033, ks)
	}
	if len(extraExts) > 0 {
		exts = append(exts, extraExts...)
	}
	if greaseECH {
		ech := make([]byte, 168)
		_, _ = rand.Read(ech)
		exts = appendU16Ext(exts, 0xFE0D, ech)
	}
	if padTo > 0 {
		curLen := 2 + 32 + 1 + len(sessID) + 2 + len(ciphers) + 2 + 2 + len(exts) + 4
		if curLen < padTo {
			padLen := padTo - curLen
			exts = appendU16Ext(exts, 0x0015, make([]byte, padLen))
		}
	}

	body := make([]byte, 0, 128+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, randBytes...)
	body = append(body, byte(len(sessID)))
	body = append(body, sessID...)
	body = append(body, byte(len(ciphers)>>8), byte(len(ciphers)))
	body = append(body, ciphers...)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	out := make([]byte, 4+len(body))
	out[0] = 0x01
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func ClassifyTLSBytes(data []byte) string {
	if len(data) == 0 {
		return "EOF_CLOSE"
	}
	if data[0] == 0x16 && len(data) > 5 && data[5] == 0x02 {
		return "TLS_SERVER_HELLO"
	}
	if data[0] == 0x15 && len(data) >= 7 {
		return fmt.Sprintf("TLS_ALERT_%d_%d", data[5], data[6])
	}
	s := string(data)
	if strings.HasPrefix(s, "HTTP/") {
		firstLine := strings.SplitN(s, "\r\n", 2)[0]
		return "RAW_HTTP_" + firstLine
	}
	return fmt.Sprintf("OTHER_%x", data[:minInt(len(data), 12)])
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func wrapTLSRecord(hs []byte) []byte {
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func isConnReset(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "connection reset") || strings.Contains(low, "wsarecv")
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout")
}

func mixedCaseSNI(sni string) string {
	b := []byte(sni)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			if i%2 == 0 {
				b[i] = c - ('a' - 'A')
			}
		} else if c >= 'A' && c <= 'Z' {
			if i%2 == 1 {
				b[i] = c + ('a' - 'A')
			}
		}
	}
	return string(b)
}

func RawTLSProbe(ctx context.Context, pn *ProbeNet, ip, sni, mode string, port int, timeout time.Duration) TLSResult {
	res := TLSResult{}
	t0 := time.Now()
	conn, tcpMs, err := pn.DialTCP(ctx, ip, port, timeout, true)
	if err != nil {
		res.Error = CompactNetErr(err)
		if isTimeoutErr(err) {
			res.Outcome = "TCP_TIMEOUT"
		} else if isConnReset(err) {
			res.Outcome = "TCP_RST_INJECTED"
		} else {
			res.Outcome = "TCP_ERROR"
		}
		return res
	}
	defer conn.Close()
	res.TCPMs = tcpMs
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	effectiveSNI := sni
	padBeforeSNI := 0
	switch mode {
	case "pad_before_sni":
		padBeforeSNI = 3500
	case "sni_upper_mixed":
		effectiveSNI = mixedCaseSNI(sni)
	case "sni_trailing_dot":
		effectiveSNI = strings.TrimSuffix(sni, ".") + "."
	case "clean_sni_reality":
		effectiveSNI = "cloudflare.com"
	}
	hs := BuildClientHelloAdvanced(effectiveSNI, mode == "tls12", padBeforeSNI, 0, mode == "ech_grease", nil, nil, false)
	t1 := time.Now()
	var writeErr error

	switch mode {
	case "split_5b":
		rec := wrapTLSRecord(hs)
		if len(rec) > 5 {
			if _, wErr := conn.Write(rec[:5]); wErr != nil {
				writeErr = wErr
			} else {
				time.Sleep(15 * time.Millisecond)
				_, writeErr = conn.Write(rec[5:])
			}
		} else {
			_, writeErr = conn.Write(rec)
		}
	case "rec_hdr_split":
		rec := wrapTLSRecord(hs)
		idx := strings.Index(string(rec), effectiveSNI)
		cut := len(rec) / 2
		if idx > 5 {
			cut = idx + maxInt(1, len(effectiveSNI)/2)
		}
		if cut > len(rec) {
			cut = len(rec)
		}
		if len(rec) > 5 && cut > 5 {
			if _, wErr := conn.Write(rec[:2]); wErr != nil {
				writeErr = wErr
			} else {
				time.Sleep(15 * time.Millisecond)
				if _, wErr := conn.Write(rec[2:5]); wErr != nil {
					writeErr = wErr
				} else {
					time.Sleep(15 * time.Millisecond)
					if _, wErr := conn.Write(rec[5:cut]); wErr != nil {
						writeErr = wErr
					} else {
						time.Sleep(15 * time.Millisecond)
						_, writeErr = conn.Write(rec[cut:])
					}
				}
			}
		} else {
			_, writeErr = conn.Write(rec)
		}
	case "split_midsni":
		rec := wrapTLSRecord(hs)
		idx := strings.Index(string(rec), effectiveSNI)
		cut := len(rec) / 2
		if idx > 0 {
			cut = idx + maxInt(1, len(effectiveSNI)/2)
		}
		if _, wErr := conn.Write(rec[:cut]); wErr != nil {
			writeErr = wErr
		} else {
			time.Sleep(15 * time.Millisecond)
			_, writeErr = conn.Write(rec[cut:])
		}
	case "split_1b_sni":
		rec := wrapTLSRecord(hs)
		idx := strings.Index(string(rec), effectiveSNI)
		if idx > 0 && idx+len(effectiveSNI) < len(rec) {
			if _, wErr := conn.Write(rec[:idx]); wErr != nil {
				writeErr = wErr
			} else {
				time.Sleep(10 * time.Millisecond)
				for off := idx; off < idx+len(effectiveSNI); off++ {
					if _, wErr := conn.Write(rec[off : off+1]); wErr != nil {
						writeErr = wErr
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if writeErr == nil {
					_, writeErr = conn.Write(rec[idx+len(effectiveSNI):])
				}
			}
		} else {
			_, writeErr = conn.Write(rec)
		}
	case "split_2b":
		rec := wrapTLSRecord(hs)
		limit := minInt(80, len(rec))
		for off := 0; off < limit; off += 2 {
			end := minInt(off+2, limit)
			if _, wErr := conn.Write(rec[off:end]); wErr != nil {
				writeErr = wErr
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		if writeErr == nil && len(rec) > limit {
			_, writeErr = conn.Write(rec[limit:])
		}
	case "rec_split_2":
		idx := strings.Index(string(hs), effectiveSNI)
		cut := len(hs) / 2
		if idx > 0 {
			cut = idx + maxInt(1, len(effectiveSNI)/2)
		}
		if _, wErr := conn.Write(wrapTLSRecord(hs[:cut])); wErr != nil {
			writeErr = wErr
		} else {
			_, writeErr = conn.Write(wrapTLSRecord(hs[cut:]))
		}
	case "rec_split_5":
		chunk := maxInt(1, len(hs)/5)
		for off := 0; off < len(hs); off += chunk {
			end := minInt(off+chunk, len(hs))
			if _, wErr := conn.Write(wrapTLSRecord(hs[off:end])); wErr != nil {
				writeErr = wErr
				break
			}
		}
	case "rec_split_10":
		chunk := maxInt(1, len(hs)/10)
		for off := 0; off < len(hs); off += chunk {
			end := minInt(off+chunk, len(hs))
			if _, wErr := conn.Write(wrapTLSRecord(hs[off:end])); wErr != nil {
				writeErr = wErr
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	default:
		_, writeErr = conn.Write(wrapTLSRecord(hs))
	}

	if writeErr != nil {
		res.TLSMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
		res.Error = CompactNetErr(writeErr)
		if isConnReset(writeErr) {
			res.Outcome = "TCP_RST_INJECTED"
		} else if isTimeoutErr(writeErr) {
			res.Outcome = "TLS_TIMEOUT"
		} else {
			res.Outcome = "WRITE_ERR"
		}
		return res
	}

	buf := make([]byte, 4096)
	n, readErr := conn.Read(buf)
	res.TLSMs = round2(float64(time.Since(t1).Microseconds()) / 1000.0)
	if n > 0 {
		res.Outcome = ClassifyTLSBytes(buf[:n])
		res.OK = res.Outcome == "TLS_SERVER_HELLO"
		return res
	}
	if readErr != nil {
		res.Error = CompactNetErr(readErr)
		if isConnReset(readErr) {
			res.Outcome = "TCP_RST_INJECTED"
		} else if isTimeoutErr(readErr) {
			res.Outcome = "TLS_TIMEOUT"
		} else {
			res.Outcome = "EOF_CLOSE"
		}
		return res
	}
	res.Outcome = "EOF_CLOSE"
	return res
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func HTTPHostProbe(ctx context.Context, pn *ProbeNet, ip, host string, timeout time.Duration, extraBlockSigs ...string) HTTPBlockResult {
	res := HTTPBlockResult{}
	conn, _, err := pn.DialTCP(ctx, ip, 80, timeout, true)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: FilterNet/2.5.1\r\nConnection: close\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		if isConnReset(err) {
			res.BlockSig = "TCP_RST_ON_HTTP"
		}
		res.Error = err.Error()
		return res
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n == 0 && err != nil {
		if isConnReset(err) {
			res.BlockSig = "TCP_RST_ON_HTTP"
		}
		res.Error = err.Error()
		return res
	}
	raw := string(buf[:n])
	first := strings.SplitN(raw, "\r\n", 2)[0]
	parts := strings.SplitN(first, " ", 3)
	if len(parts) >= 2 {
		var sc int
		if _, scanErr := fmt.Sscanf(parts[1], "%d", &sc); scanErr == nil {
			res.Status = sc
			res.OK = true
		}
	}
	low := strings.ToLower(raw)
	if strings.Contains(low, "<title>zmn</title>") {
		res.BlockSig = "ISP_HTTP_BLOCKPAGE_ZMN"
	} else if strings.Contains(low, "nsv1") || (strings.Contains(low, "10.10.34.") && !strings.Contains(low, "nsv2")) {
		res.BlockSig = "ISP_HTTP_BLOCKPAGE_NSV1"
	} else if strings.Contains(low, "nsv2") || strings.Contains(low, "mainpolicy") {
		res.BlockSig = "ISP_HTTP_BLOCKPAGE_NSV2"
	} else {
		for _, sig := range extraBlockSigs {
			s := strings.ToLower(strings.TrimSpace(sig))
			if s != "" && strings.Contains(low, s) {
				res.BlockSig = "ISP_HTTP_BLOCKPAGE"
				break
			}
		}
		if res.BlockSig == "" && res.Status == 403 {
			res.BlockSig = "HTTP_403"
		}
	}
	return res
}

func RunDPIChecks(ctx context.Context, pn *ProbeNet) (map[string]TLSResult, HTTPBlockResult, HTTPFetchResult) {
	return RunDPIChecksWithRegion(ctx, pn, nil)
}

func RunDPIChecksWithRegion(ctx context.Context, pn *ProbeNet, rc *RegionConfig) (map[string]TLSResult, HTTPBlockResult, HTTPFetchResult) {
	type spec struct {
		key  string
		ip   string
		sni  string
		mode string
	}
	specs := []spec{
		{"synthetic_hetzner_404", "78.46.170.2", "probe-test-404.pages.dev", "normal"},
		{"x_normal", "104.16.132.229", "x.com", "normal"},
		{"do_spaces_normal", "5.101.109.44", "fra1.digitaloceanspaces.com", "normal"},
		{"synthetic_vultr_404", "108.61.210.117", "probe-test-404.pages.dev", "normal"},
		{"cloudflare_tls", "104.16.132.229", "cloudflare.com", "normal"},
		{"synthetic_hetzner_ctrl", "78.46.170.2", "fsn1-speed.hetzner.com", "normal"},
		{"cf_clean_rec_split_2", "104.16.132.229", "cloudflare.com", "rec_split_2"},
		{"do_spaces_split_2b", "5.101.109.44", "fra1.digitaloceanspaces.com", "split_2b"},
		{"x_split_5b", "104.16.132.229", "x.com", "split_5b"},
		{"x_rec_hdr_split", "104.16.132.229", "x.com", "rec_hdr_split"},
		{"do_spaces_rec_split_2", "5.101.109.44", "fra1.digitaloceanspaces.com", "rec_split_2"},
		{"x_split_2b", "104.16.132.229", "x.com", "split_2b"},
		{"x_rec_split_2", "104.16.132.229", "x.com", "rec_split_2"},
		{"do_spaces_rec_hdr_split", "5.101.109.44", "fra1.digitaloceanspaces.com", "rec_hdr_split"},
		{"x_rec_split_5", "104.16.132.229", "x.com", "rec_split_5"},
		{"x_rec_split_10", "104.16.132.229", "x.com", "rec_split_10"},
		{"do_spaces_sni_mixed", "5.101.109.44", "fra1.digitaloceanspaces.com", "sni_upper_mixed"},
		{"x_sni_mixed_case", "104.16.132.229", "x.com", "sni_upper_mixed"},
		{"x_pad_before_sni", "104.16.132.229", "x.com", "pad_before_sni"},
		{"x_clean_sni_reality", "104.16.132.229", "x.com", "clean_sni_reality"},
		{"x_ech_grease", "104.16.132.229", "x.com", "ech_grease"},
	}
	out := make(map[string]TLSResult, len(specs))
	var httpBlk HTTPBlockResult
	var cfHTTPS HTTPFetchResult
	sem := make(chan struct{}, 6)
	var retries atomic.Int32
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, s := range specs {
		wg.Add(1)
		go func(sc spec) {
			defer wg.Done()
			sem <- struct{}{}
			r := RawTLSProbe(ctx, pn, sc.ip, sc.sni, sc.mode, 443, 4*time.Second)
			if r.Outcome == "TLS_TIMEOUT" && r.TCPMs > 0 && r.TCPMs < 1500 && ctx.Err() == nil && retries.Add(1) <= 2 {
				r = RawTLSProbe(ctx, pn, sc.ip, sc.sni, sc.mode, 443, 3500*time.Millisecond)
			}
			<-sem
			mu.Lock()
			out[sc.key] = r
			mu.Unlock()
		}(s)
	}
	var sigs []string
	if rc != nil {
		sigs = rc.HTTPBlockSignatures
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		httpBlk = HTTPHostProbe(ctx, pn, "78.46.170.2", "probe-test-404.pages.dev", 4*time.Second, sigs...)
		if !httpBlk.OK && httpBlk.BlockSig == "" {
			alt := HTTPHostProbe(ctx, pn, "108.61.210.117", "x.com", 4*time.Second, sigs...)
			if alt.OK || alt.BlockSig != "" {
				httpBlk = alt
			}
		}
	}()
	go func() {
		defer wg.Done()
		cfHTTPS = pn.FetchHTTPPinned(ctx, "104.16.132.229", "cloudflare.com", "/", 443, true, false, http.MethodGet, nil, nil, 8192, 4500*time.Millisecond)
	}()

	wg.Wait()
	return out, httpBlk, cfHTTPS
}
