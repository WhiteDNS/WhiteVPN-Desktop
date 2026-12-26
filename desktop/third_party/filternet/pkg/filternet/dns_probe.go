package filternet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type DNSResult struct {
	OK      bool     `json:"ok"`
	Server  string   `json:"server"`
	Port    int      `json:"port"`
	Proto   string   `json:"proto"`
	Domain  string   `json:"domain"`
	QType   uint16   `json:"qtype"`
	IPs     []string `json:"ips"`
	HTTPSRR int      `json:"https_rr"`
	RTTMs   float64  `json:"rtt_ms"`
	Verdict string   `json:"verdict"`
	Err     string   `json:"err,omitempty"`
}

func EncodeDNSName(domain string) []byte {
	clean := strings.Trim(strings.TrimSpace(domain), ".")
	if clean == "" {
		return []byte{0}
	}
	parts := strings.Split(clean, ".")
	out := make([]byte, 0, len(clean)+2)
	for _, label := range parts {
		if len(label) > 63 {
			label = label[:63]
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out
}

func SkipDNSName(pkt []byte, off int) (int, error) {
	visited := 0
	for {
		if off >= len(pkt) {
			return off, errors.New("truncated dns name")
		}
		length := pkt[off]
		if length == 0 {
			return off + 1, nil
		}
		if (length & 0xC0) == 0xC0 {
			if off+1 >= len(pkt) {
				return off, errors.New("truncated dns pointer")
			}
			return off + 2, nil
		}
		off += 1 + int(length)
		visited++
		if visited > 128 {
			return off, errors.New("dns name loop")
		}
	}
}

func BuildDNSQuery(domain string, qtype uint16, txid uint16) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txid)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	qname := EncodeDNSName(domain)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	out := make([]byte, 0, len(hdr)+len(qname)+len(tail))
	out = append(out, hdr...)
	out = append(out, qname...)
	out = append(out, tail...)
	return out
}

func ParseDNSReply(pkt []byte) DNSResult {
	res := DNSResult{}
	if len(pkt) < 12 {
		res.Err = "short dns reply"
		return res
	}
	qdcount := int(binary.BigEndian.Uint16(pkt[4:6]))
	ancount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	var err error
	for i := 0; i < qdcount; i++ {
		off, err = SkipDNSName(pkt, off)
		if err != nil || off+4 > len(pkt) {
			res.Err = "truncated dns question"
			return res
		}
		off += 4
	}
	for i := 0; i < ancount; i++ {
		off, err = SkipDNSName(pkt, off)
		if err != nil || off+10 > len(pkt) {
			break
		}
		atype := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			break
		}
		rdata := pkt[off : off+rdlen]
		off += rdlen
		if atype == 1 && len(rdata) == 4 {
			res.IPs = append(res.IPs, net.IP(rdata).String())
		} else if atype == 65 {
			res.HTTPSRR++
		}
	}
	res.OK = true
	return res
}

func ClassifyDNSVerdict(res DNSResult) string {
	if !res.OK {
		if res.Err != "" {
			return res.Err
		}
		return "ERROR"
	}
	if res.QType == 65 {
		if res.HTTPSRR > 0 {
			return fmt.Sprintf("OK (HTTPS_RR=%d)", res.HTTPSRR)
		}
		return "STRIPPED (HTTPS_RR=0)"
	}
	for _, ip := range res.IPs {
		if strings.HasPrefix(ip, "10.10.34.") {
			return "SINKHOLE (" + strings.Join(res.IPs, ",") + ")"
		}
	}
	for _, ip := range res.IPs {
		if ip == "216.239.38.120" {
			return "FORCED_SAFESEARCH (216.239.38.120)"
		}
	}
	for _, ip := range res.IPs {
		if strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.") || isRFC172Private(ip) {
			return "PRIVATE_HIJACK (" + strings.Join(res.IPs, ",") + ")"
		}
	}
	if len(res.IPs) == 0 {
		return "EMPTY_NOERROR"
	}
	return "OK (" + strings.Join(res.IPs, ",") + ")"
}

func isRFC172Private(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31
}

func QueryDNSRaw(ctx context.Context, pn *ProbeNet, server, domain string, qtype uint16, port int, proto string, timeout time.Duration) DNSResult {
	res := DNSResult{
		Server: server,
		Port:   port,
		Proto:  proto,
		Domain: domain,
		QType:  qtype,
	}
	txid := uint16(time.Now().UnixNano() & 0xFFFF)
	pkt := BuildDNSQuery(domain, qtype, txid)
	bindLocal := !strings.HasPrefix(server, "127.")
	t0 := time.Now()

	if proto == "tcp" {
		conn, _, err := pn.DialTCP(ctx, server, port, timeout, bindLocal)
		if err != nil {
			res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
			res.Err = CompactNetErr(err)
			res.Verdict = ClassifyDNSVerdict(res)
			return res
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		framed := make([]byte, 2+len(pkt))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(pkt)))
		copy(framed[2:], pkt)
		if _, err := conn.Write(framed); err != nil {
			res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
			res.Err = CompactNetErr(err)
			res.Verdict = ClassifyDNSVerdict(res)
			return res
		}
		lenBuf := make([]byte, 2)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
			res.Err = CompactNetErr(err)
			res.Verdict = ClassifyDNSVerdict(res)
			return res
		}
		rlen := int(binary.BigEndian.Uint16(lenBuf))
		if rlen <= 0 || rlen > 8192 {
			res.Err = "invalid tcp dns length"
			res.Verdict = ClassifyDNSVerdict(res)
			return res
		}
		rbuf := make([]byte, rlen)
		if _, err := io.ReadFull(conn, rbuf); err != nil {
			res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
			res.Err = CompactNetErr(err)
			res.Verdict = ClassifyDNSVerdict(res)
			return res
		}
		parsed := ParseDNSReply(rbuf)
		res.OK = parsed.OK
		res.IPs = parsed.IPs
		res.HTTPSRR = parsed.HTTPSRR
		res.Err = parsed.Err
		res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
		res.Verdict = ClassifyDNSVerdict(res)
		return res
	}

	conn, err := pn.DialUDP(ctx, server, port, timeout, bindLocal)
	if err != nil {
		res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
		res.Err = CompactNetErr(err)
		res.Verdict = ClassifyDNSVerdict(res)
		return res
	}
	defer conn.Close()
	if _, err := conn.Write(pkt); err != nil {
		res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
		res.Err = CompactNetErr(err)
		res.Verdict = ClassifyDNSVerdict(res)
		return res
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	res.RTTMs = round2(float64(time.Since(t0).Microseconds()) / 1000.0)
	if err != nil {
		res.Err = CompactNetErr(err)
		res.Verdict = ClassifyDNSVerdict(res)
		return res
	}
	parsed := ParseDNSReply(buf[:n])
	res.OK = parsed.OK
	res.IPs = parsed.IPs
	res.HTTPSRR = parsed.HTTPSRR
	res.Err = parsed.Err
	res.Verdict = ClassifyDNSVerdict(res)
	return res
}

func PickLocalDNS() string {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 2 && fields[0] == "nameserver" {
				ip := net.ParseIP(fields[1])
				if ip != nil && ip.To4() != nil {
					return fields[1]
				}
			}
		}
	}
	return "127.0.0.1"
}

func RunDNSChecks(ctx context.Context, pn *ProbeNet, extra ...DNSProbeSpec) map[string]DNSResult {
	stub := PickLocalDNS()
	type spec struct {
		key    string
		server string
		port   int
		proto  string
		domain string
		qtype  uint16
	}
	specs := []spec{
		{"local_stub_x", stub, 53, "udp", "x.com", 1},
		{"local_stub_https_rr", stub, 53, "udp", "cloudflare.com", 65},
		{"udp53_8844_x", "8.8.4.4", 53, "udp", "x.com", 1},
		{"udp53_8844_google", "8.8.4.4", 53, "udp", "google.com", 1},
		{"udp53_8844_https_rr", "8.8.4.4", 53, "udp", "cloudflare.com", 65},
		{"udp53_1111_x", "1.1.1.1", 53, "udp", "x.com", 1},
		{"tcp53_1111_x", "1.1.1.1", 53, "tcp", "x.com", 1},
		{"tcp53_8888_x", "8.8.8.8", 53, "tcp", "x.com", 1},
		{"tcp53_9999_x", "9.9.9.9", 53, "tcp", "x.com", 1},
		{"udp5353_opendns_x", "208.67.222.222", 5353, "udp", "x.com", 1},
		{"tcp5353_opendns_x", "208.67.222.222", 5353, "tcp", "x.com", 1},
	}
	for _, ex := range extra {
		if ex.Key == "" || ex.Server == "" || ex.Domain == "" {
			continue
		}
		port := ex.Port
		if port <= 0 {
			port = 53
		}
		proto := strings.ToLower(strings.TrimSpace(ex.Proto))
		if proto != "tcp" {
			proto = "udp"
		}
		qtype := ex.QType
		if qtype == 0 {
			qtype = 1
		}
		specs = append(specs, spec{
			key:    ex.Key,
			server: ex.Server,
			port:   port,
			proto:  proto,
			domain: ex.Domain,
			qtype:  qtype,
		})
	}
	out := make(map[string]DNSResult, len(specs))
	sem := make(chan struct{}, 6)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, s := range specs {
		wg.Add(1)
		go func(sc spec) {
			defer wg.Done()
			sem <- struct{}{}
			r := QueryDNSRaw(ctx, pn, sc.server, sc.domain, sc.qtype, sc.port, sc.proto, 3500*time.Millisecond)
			<-sem
			mu.Lock()
			out[sc.key] = r
			mu.Unlock()
		}(s)
	}
	wg.Wait()
	return out
}
