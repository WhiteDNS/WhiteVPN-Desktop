package filternet

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type LatencyTier struct {
	Label     string    `json:"label"`
	Target    string    `json:"target"`
	SamplesMs []float64 `json:"samples_ms"`
	MedianMs  float64   `json:"median_ms"`
	JitterMs  float64   `json:"jitter_ms"`
	LossPct   float64   `json:"loss_pct"`
	Sent      int       `json:"sent"`
	Received  int       `json:"received"`
	OK        bool      `json:"ok"`
	Err       string    `json:"err,omitempty"`
}

type SpeedtestSide struct {
	Scope            string    `json:"scope"`
	Provider         string    `json:"provider"`
	Host             string    `json:"host"`
	TargetIP         string    `json:"target_ip"`
	OK               bool      `json:"ok"`
	DownloadMbps     float64   `json:"download_mbps"`
	SingleStreamMbps float64   `json:"single_stream_mbps"`
	MultiStreamMbps  float64   `json:"multi_stream_mbps"`
	MultiStreamCount int       `json:"multi_stream_count"`
	UploadMbps       float64   `json:"upload_mbps"`
	UploadSingleMbps float64   `json:"upload_single_mbps,omitempty"`
	UploadMultiMbps  float64   `json:"upload_multi_mbps,omitempty"`
	UploadSupported  bool      `json:"upload_supported"`
	TTFBMs           float64   `json:"ttfb_ms"`
	BytesDown        int64     `json:"bytes_down"`
	BytesUp          int64     `json:"bytes_up"`
	DurationSec      float64   `json:"duration_sec"`
	SamplesMbps      []float64 `json:"samples_mbps"`
	Err              string    `json:"err,omitempty"`
}

type SpeedtestReport struct {
	LocalGateway    LatencyTier   `json:"local_gateway"`
	DomesticTier    LatencyTier   `json:"domestic_tier"`
	ForeignTier     LatencyTier   `json:"foreign_tier"`
	Domestic        SpeedtestSide `json:"domestic"`
	International   SpeedtestSide `json:"international"`
	DownloadRatio   float64       `json:"download_ratio_ir_to_ext"`
	LatencyDiffMs   float64       `json:"latency_diff_ms"`
	BandwidthGapPct float64       `json:"bandwidth_gap_pct"`
}

func MeasureTCPBurst(ctx context.Context, pn *ProbeNet, label, ip string, port, count int, timeout time.Duration, acceptRefused bool) LatencyTier {
	tier := LatencyTier{
		Label:  label,
		Target: net.JoinHostPort(ip, strconv.Itoa(port)),
		Sent:   count,
	}
	if ip == "" || count <= 0 {
		tier.LossPct = 100.0
		tier.Err = "empty target"
		return tier
	}
	var samples []float64
	var lastErr string
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		conn, rtt, err := pn.DialTCP(ctx, ip, port, timeout, true)
		if err == nil {
			_ = conn.Close()
			samples = append(samples, rtt)
		} else if acceptRefused && rtt > 0 && rtt < 60 && !isTimeoutErr(err) {
			samples = append(samples, rtt)
		} else {
			lastErr = CompactNetErr(err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	tier.Received = len(samples)
	tier.SamplesMs = samples
	tier.LossPct = round2(100.0 * float64(count-len(samples)) / float64(count))
	if len(samples) == 0 {
		tier.Err = lastErr
		return tier
	}
	tier.OK = true
	tier.MedianMs = medianFloat64(samples)
	tier.JitterMs = stdevFloat64(samples)
	return tier
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	m := len(cp) / 2
	if len(cp)%2 == 1 {
		return round2(cp[m])
	}
	return round2((cp[m-1] + cp[m]) / 2.0)
}

func stdevFloat64(vals []float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	var sq float64
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return round2(math.Sqrt(sq / float64(len(vals)-1)))
}

func resolveHostCleanIP(ctx context.Context, pn *ProbeNet, host, fallback string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	if dohIP := ResolveDoHA(ctx, pn, host); dohIP != "" {
		return dohIP
	}
	rctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(rctx, "ip4", host)
	if err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				if fallback != "" && (v4.String() == "10.10.34.36" || v4.String() == "10.10.34.34" || v4.String() == "10.10.34.35") {
					return fallback
				}
				return v4.String()
			}
		}
	}
	return fallback
}

func RunMultiStreamDownload(ctx context.Context, pn *ProbeNet, scope string, ep SpeedEndpoint, duration time.Duration, redact bool) SpeedtestSide {
	return RunStreamDownload(ctx, pn, scope, ep, 4, duration, redact)
}

func RunStreamDownload(ctx context.Context, pn *ProbeNet, scope string, ep SpeedEndpoint, streams int, duration time.Duration, redact bool) SpeedtestSide {
	if streams < 1 {
		streams = 1
	}
	if ep.Port <= 0 {
		if ep.UseTLS {
			ep.Port = 443
		} else {
			ep.Port = 80
		}
	}
	side := SpeedtestSide{
		Scope:    scope,
		Provider: ep.Provider,
		Host:     ep.Host,
	}
	targetIP := resolveHostCleanIP(ctx, pn, ep.Host, ep.Fallback)
	if targetIP == "" {
		side.Err = "failed to resolve endpoint"
		return side
	}
	dispIP := targetIP
	if redact {
		dispIP = RedactIP(dispIP)
	}
	side.TargetIP = dispIP

	runCtx, cancel := context.WithTimeout(ctx, duration+2500*time.Millisecond)
	defer cancel()

	var totalBytes atomic.Int64
	var firstByteNs atomic.Int64
	startTime := time.Now()
	maxTotalBytes := int64(24 * 1024 * 1024)
	if streams == 1 {
		maxTotalBytes = int64(12 * 1024 * 1024)
	}

	var samples []float64
	var sampMu sync.Mutex
	sampDone := make(chan struct{})
	go func() {
		defer close(sampDone)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		var lastBytes int64
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				cur := totalBytes.Load()
				delta := cur - lastBytes
				lastBytes = cur
				mbps := round2((float64(delta) * 8.0) / (0.25 * 1_000_000.0))
				sampMu.Lock()
				samples = append(samples, mbps)
				sampMu.Unlock()
				if time.Since(startTime) >= duration || cur >= maxTotalBytes {
					cancel()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr string
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(streamIdx int) {
			defer wg.Done()
			reqStart := time.Now()
			scheme := "http"
			if ep.UseTLS {
				scheme = "https"
			}
			hostHeader := ep.Host
			if (ep.UseTLS && ep.Port != 443) || (!ep.UseTLS && ep.Port != 80) {
				hostHeader = net.JoinHostPort(ep.hostOrEmpty(), strconv.Itoa(ep.Port))
			}
			tr := &http.Transport{
				DisableKeepAlives: true,
				ForceAttemptHTTP2: false,
				DialContext: func(dctx context.Context, _ string, addr string) (net.Conn, error) {
					h, pStr, splitErr := net.SplitHostPort(addr)
					if splitErr != nil {
						h = addr
					}
					dialPort := ep.Port
					if pNum, pErr := strconv.Atoi(pStr); pErr == nil && pNum > 0 {
						dialPort = pNum
					}
					dialIP := targetIP
					if !strings.EqualFold(h, ep.Host) {
						resolved := resolveHostCleanIP(dctx, pn, h, "")
						if resolved == "" {
							return nil, fmt.Errorf("failed to resolve redirect host %s", h)
						}
						dialIP = resolved
					}
					c, _, err := pn.DialTCP(dctx, dialIP, dialPort, 3500*time.Millisecond, true)
					return c, err
				},
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: false,
					MinVersion:         tls.VersionTLS12,
				},
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: duration + 2*time.Second}

			req, reqErr := http.NewRequestWithContext(runCtx, http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, hostHeader, ep.Path), nil)
			if reqErr != nil {
				return
			}
			req.Host = ep.Host
			req.Header.Set("User-Agent", "Mozilla/5.0 FilterNet/2.2")
			if !strings.Contains(ep.Path, "__down") {
				if streams == 1 {
					req.Header.Set("Range", "bytes=0-12582911")
				} else {
					req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", streamIdx*6291456, streamIdx*6291456+6291455))
				}
			}
			resp, doErr := client.Do(req)
			if doErr != nil {
				errMu.Lock()
				if firstErr == "" {
					firstErr = CompactNetErr(doErr)
				}
				errMu.Unlock()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				errMu.Lock()
				if firstErr == "" {
					firstErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
				}
				errMu.Unlock()
				return
			}
			buf := make([]byte, 32*1024)
			for {
				n, rErr := resp.Body.Read(buf)
				if n > 0 {
					firstByteNs.CompareAndSwap(0, time.Since(reqStart).Nanoseconds())
					if totalBytes.Add(int64(n)) >= maxTotalBytes {
						cancel()
						return
					}
				}
				if rErr != nil {
					break
				}
			}
		}(i)
	}
	wg.Wait()
	cancel()
	<-sampDone

	elapsed := time.Since(startTime).Seconds()
	if elapsed < 0.05 {
		elapsed = 0.05
	}
	dlBytes := totalBytes.Load()
	side.BytesDown = dlBytes
	side.DurationSec = round2(elapsed)
	if fb := firstByteNs.Load(); fb > 0 {
		side.TTFBMs = round2(float64(fb) / 1_000_000.0)
	}
	if dlBytes > 0 {
		side.OK = true
		side.DownloadMbps = round2((float64(dlBytes) * 8.0) / (elapsed * 1_000_000.0))
		if streams == 1 {
			side.SingleStreamMbps = side.DownloadMbps
		} else {
			side.MultiStreamMbps = side.DownloadMbps
			side.MultiStreamCount = streams
		}
		sampMu.Lock()
		if len(samples) < 2 {
			samples = []float64{side.DownloadMbps, side.DownloadMbps}
		}
		sampMu.Unlock()
	} else if firstErr != "" {
		side.Err = firstErr
	} else {
		side.Err = "0 bytes transferred"
	}
	sampMu.Lock()
	side.SamplesMbps = samples
	sampMu.Unlock()
	return side
}

func (ep SpeedEndpoint) hostOrEmpty() string {
	return ep.Host
}

func measureSideDownload(ctx context.Context, pn *ProbeNet, scope string, candidates []SpeedEndpoint, duration time.Duration, redact bool) (SpeedtestSide, SpeedEndpoint, string) {
	singleDur := duration / 2
	if singleDur < 1500*time.Millisecond {
		singleDur = 1500 * time.Millisecond
	}
	if singleDur > 3*time.Second {
		singleDur = 3 * time.Second
	}
	multiDur := duration
	if multiDur < 2*time.Second {
		multiDur = 2 * time.Second
	}

	var bestFallback SpeedtestSide
	for _, cand := range candidates {
		singleRes := RunStreamDownload(ctx, pn, scope, cand, 1, singleDur, redact)
		if singleRes.OK && singleRes.BytesDown >= 32768 {
			multiRes := RunStreamDownload(ctx, pn, scope, cand, 4, multiDur, redact)
			combined := singleRes
			combined.MultiStreamCount = 4
			if multiRes.OK && multiRes.BytesDown > 0 {
				combined.MultiStreamMbps = multiRes.DownloadMbps
				combined.DownloadMbps = multiRes.DownloadMbps
				combined.BytesDown = singleRes.BytesDown + multiRes.BytesDown
				combined.DurationSec = round2(singleRes.DurationSec + multiRes.DurationSec)
				if len(multiRes.SamplesMbps) > 0 {
					combined.SamplesMbps = multiRes.SamplesMbps
				}
			} else {
				combined.MultiStreamMbps = singleRes.DownloadMbps
				combined.DownloadMbps = singleRes.DownloadMbps
			}
			cleanIP := resolveHostCleanIP(ctx, pn, cand.Host, cand.Fallback)
			return combined, cand, cleanIP
		}
		if !bestFallback.OK {
			bestFallback = singleRes
		}
	}
	return bestFallback, SpeedEndpoint{}, ""
}

type uploadMeterReader struct {
	remaining int64
	uploaded  atomic.Int64
	chunk     []byte
}

func (u *uploadMeterReader) Read(p []byte) (int, error) {
	if u.remaining <= 0 {
		return 0, io.EOF
	}
	toSend := len(p)
	if int64(toSend) > u.remaining {
		toSend = int(u.remaining)
	}
	for off := 0; off < toSend; {
		copied := copy(p[off:toSend], u.chunk)
		off += copied
	}
	u.remaining -= int64(toSend)
	u.uploaded.Add(int64(toSend))
	return toSend, nil
}

func MeasureHTTPUpload(ctx context.Context, pn *ProbeNet, ep SpeedEndpoint, targetIP string, maxBytes int64, timeout time.Duration) (float64, int64, bool) {
	if targetIP == "" {
		return 0, 0, false
	}
	if ep.Port <= 0 {
		if ep.UseTLS {
			ep.Port = 443
		} else {
			ep.Port = 80
		}
	}
	uCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	scheme := "http"
	if ep.UseTLS {
		scheme = "https"
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, _ string, _ string) (net.Conn, error) {
			c, _, err := pn.DialTCP(dctx, targetIP, ep.Port, 3*time.Second, true)
			return c, err
		},
		TLSClientConfig: &tls.Config{
			ServerName: ep.Host,
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}

	chunk := make([]byte, 16*1024)
	for i := range chunk {
		chunk[i] = 'F'
	}
	hostHeader := ep.Host
	if (ep.UseTLS && ep.Port != 443) || (!ep.UseTLS && ep.Port != 80) {
		hostHeader = net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	}
	mr := &uploadMeterReader{remaining: maxBytes, chunk: chunk}
	req, err := http.NewRequestWithContext(uCtx, http.MethodPost, fmt.Sprintf("%s://%s%s", scheme, hostHeader, ep.Path), mr)
	if err != nil {
		return 0, 0, false
	}
	req.Host = ep.Host
	req.ContentLength = maxBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "FilterNet/2.2")

	t0 := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(t0).Seconds()
	if elapsed < 0.005 {
		elapsed = 0.005
	}
	sent := mr.uploaded.Load()
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && sent > 0 {
			return round2((float64(sent) * 8.0) / (elapsed * 1_000_000.0)), sent, true
		}
	}
	if err == nil && sent > 0 {
		return round2((float64(sent) * 8.0) / (elapsed * 1_000_000.0)), sent, true
	}
	return 0, sent, false
}

func MeasureAdaptiveUpload(ctx context.Context, pn *ProbeNet, candidates []SpeedEndpoint, timeout time.Duration) (float64, float64, float64, int64, bool) {
	for _, ep := range candidates {
		ip := resolveHostCleanIP(ctx, pn, ep.Host, ep.Fallback)
		if ip == "" {
			continue
		}
		probeBytes := int64(98304)
		probeMbps, probeSent, ok := MeasureHTTPUpload(ctx, pn, ep, ip, probeBytes, 4500*time.Millisecond)
		if !ok || probeSent <= 0 {
			continue
		}
		singleMbps := probeMbps
		totalBytes := probeSent
		scaledBytes := int64(probeMbps * 125000.0 * 2.0)
		if scaledBytes < 262144 {
			scaledBytes = 262144
		}
		if scaledBytes > 2*1024*1024 {
			scaledBytes = 2 * 1024 * 1024
		}
		if probeMbps >= 0.5 {
			if sMbps, sBytes, sOK := MeasureHTTPUpload(ctx, pn, ep, ip, scaledBytes, timeout); sOK && sBytes > 0 {
				singleMbps = sMbps
				totalBytes += sBytes
			}
		}
		multiMbps := singleMbps
		if singleMbps >= 1.0 {
			perStream := scaledBytes / 2
			if perStream < 262144 {
				perStream = 262144
			}
			if perStream > 1024*1024 {
				perStream = 1024 * 1024
			}
			var wg sync.WaitGroup
			var multiBytes atomic.Int64
			var multiOK atomic.Bool
			t0 := time.Now()
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, b, uOK := MeasureHTTPUpload(ctx, pn, ep, ip, perStream, timeout); uOK && b > 0 {
						multiBytes.Add(b)
						multiOK.Store(true)
					}
				}()
			}
			wg.Wait()
			el := time.Since(t0).Seconds()
			if el < 0.005 {
				el = 0.005
			}
			mb := multiBytes.Load()
			if multiOK.Load() && mb > 0 {
				multiMbps = round2((float64(mb) * 8.0) / (el * 1_000_000.0))
				totalBytes += mb
			}
		}
		bestMbps := singleMbps
		if multiMbps > bestMbps {
			bestMbps = multiMbps
		}
		return bestMbps, singleMbps, multiMbps, totalBytes, true
	}
	return 0, 0, 0, 0, false
}

func RunSpeedtestComparison(ctx context.Context, pn *ProbeNet, duration time.Duration, redact bool) SpeedtestReport {
	return RunSpeedtestComparisonWithRegion(ctx, pn, nil, duration, redact)
}

func RunSpeedtestComparisonWithRegion(ctx context.Context, pn *ProbeNet, rc *RegionConfig, duration time.Duration, redact bool) SpeedtestReport {
	if rc == nil {
		rc = DefaultGlobalRegionConfig()
	}
	rep := SpeedtestReport{}
	gw := DetectGatewayForSource(pn.SourceIP)
	if gw == "" {
		gw = "127.0.0.1"
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		tier := MeasureTCPBurst(ctx, pn, "Local Gateway", gw, 80, 5, 1000*time.Millisecond, true)
		if redact && tier.Target != "" && !net.ParseIP(gw).IsLoopback() {
			tier.Target = RedactIP(gw) + ":80"
		}
		rep.LocalGateway = tier
	}()
	go func() {
		defer wg.Done()
		domIP := resolveHostCleanIP(ctx, pn, rc.DomesticTierHost, rc.DomesticTierFallback)
		port := rc.DomesticTierPort
		if port <= 0 {
			port = 443
		}
		label := rc.DomesticTierLabel
		if label == "" {
			label = "Domestic (" + rc.LabelEN + ")"
		}
		rep.DomesticTier = MeasureTCPBurst(ctx, pn, label, domIP, port, 5, 2200*time.Millisecond, false)
	}()
	go func() {
		defer wg.Done()
		rep.ForeignTier = MeasureTCPBurst(ctx, pn, "Foreign Clean (Cloudflare)", "1.1.1.1", 443, 5, 2500*time.Millisecond, false)
	}()
	wg.Wait()

	domRes, _, _ := measureSideDownload(ctx, pn, "domestic", rc.DomesticDownload, duration, redact)
	rep.Domestic = domRes

	extRes, _, _ := measureSideDownload(ctx, pn, "international", rc.InternationalDownload, duration, redact)
	rep.International = extRes

	var upWg sync.WaitGroup
	if len(rc.DomesticUpload) > 0 {
		upWg.Add(1)
		go func() {
			defer upWg.Done()
			best, single, multi, bytesUp, ok := MeasureAdaptiveUpload(ctx, pn, rc.DomesticUpload, 5*time.Second)
			rep.Domestic.UploadMbps = best
			rep.Domestic.UploadSingleMbps = single
			rep.Domestic.UploadMultiMbps = multi
			rep.Domestic.BytesUp = bytesUp
			rep.Domestic.UploadSupported = ok
		}()
	}
	if len(rc.InternationalUpload) > 0 {
		upWg.Add(1)
		go func() {
			defer upWg.Done()
			best, single, multi, bytesUp, ok := MeasureAdaptiveUpload(ctx, pn, rc.InternationalUpload, 5*time.Second)
			rep.International.UploadMbps = best
			rep.International.UploadSingleMbps = single
			rep.International.UploadMultiMbps = multi
			rep.International.BytesUp = bytesUp
			rep.International.UploadSupported = ok
		}()
	}
	upWg.Wait()

	if rep.Domestic.DownloadMbps > 0 && rep.International.DownloadMbps > 0 {
		rep.DownloadRatio = round2(rep.Domestic.DownloadMbps / rep.International.DownloadMbps)
		if rep.Domestic.DownloadMbps > rep.International.DownloadMbps {
			rep.BandwidthGapPct = round2(((rep.Domestic.DownloadMbps - rep.International.DownloadMbps) / rep.Domestic.DownloadMbps) * 100.0)
		}
	}
	if rep.ForeignTier.MedianMs > 0 && rep.DomesticTier.MedianMs > 0 {
		rep.LatencyDiffMs = round2(rep.ForeignTier.MedianMs - rep.DomesticTier.MedianMs)
	}
	return rep
}
