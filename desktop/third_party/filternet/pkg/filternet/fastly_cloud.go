package filternet

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

type FastlyResult struct {
	RC         int     `json:"rc"`
	HTTPCode   int     `json:"http_code"`
	Bytes      int64   `json:"bytes"`
	Mbps       float64 `json:"mbps"`
	Stalled    bool    `json:"stalled"`
	StallStage string  `json:"stall_stage"`
	Err        string  `json:"err,omitempty"`
}

func ProbeFastlyDebianRange(ctx context.Context, pn *ProbeNet, ip, rng string, timeout time.Duration) FastlyResult {
	r := pn.FetchHTTPPinned(
		ctx,
		ip,
		"deb.debian.org",
		"/debian/dists/stable/Release",
		80,
		false,
		false,
		http.MethodGet,
		nil,
		map[string]string{"Range": "bytes=" + rng},
		0,
		timeout,
	)
	rc := 28
	if r.OK {
		rc = 0
	}
	stage := "range_stall"
	if r.OK && r.Bytes >= 4096 {
		stage = "range_ok"
	}
	return FastlyResult{
		RC:         rc,
		HTTPCode:   r.HTTPCode,
		Bytes:      r.Bytes,
		Mbps:       r.Mbps,
		Stalled:    !r.OK,
		StallStage: stage,
		Err:        r.Err,
	}
}

func ProbeFastlyDebianFull(ctx context.Context, pn *ProbeNet, ip string, timeout time.Duration) FastlyResult {
	r := pn.FetchHTTPPinned(
		ctx,
		ip,
		"deb.debian.org",
		"/debian/dists/stable/main/binary-amd64/Packages.xz",
		80,
		false,
		false,
		http.MethodGet,
		nil,
		map[string]string{"Range": "bytes=0-524287"},
		0,
		timeout,
	)
	complete := r.OK && (r.HTTPCode == 200 || r.HTTPCode == 206) && r.Bytes >= 480000
	var stage string
	switch {
	case complete:
		stage = "ok"
	case r.Bytes == 0:
		stage = "zero_bytes"
	case r.Bytes < 12000:
		stage = "early_5kb"
	case r.Bytes < 120000:
		stage = "mid_41kb"
	case r.Bytes < 262144:
		stage = "mid_128kb"
	case r.Bytes < 480000:
		stage = "mid_256kb"
	default:
		stage = "partial"
	}
	rc := 28
	if complete {
		rc = 0
	}
	errTxt := r.Err
	if errTxt == "" && !complete {
		errTxt = fmt.Sprintf("stalled at %d B (%s)", r.Bytes, stage)
	}
	return FastlyResult{
		RC:         rc,
		HTTPCode:   r.HTTPCode,
		Bytes:      r.Bytes,
		Mbps:       r.Mbps,
		Stalled:    !complete,
		StallStage: stage,
		Err:        errTxt,
	}
}

func RunFastlyChecks(ctx context.Context, pn *ProbeNet) map[string]FastlyResult {
	out := make(map[string]FastlyResult, 10)
	sem := make(chan struct{}, 3)
	var retries atomic.Int32
	var mu sync.Mutex
	var wg sync.WaitGroup

	rangeChecks := []struct {
		key string
		ip  string
		rng string
	}{
		{"151.101.18.132_4k", "151.101.18.132", "0-4095"},
		{"151.101.18.132_20k", "151.101.18.132", "0-20479"},
		{"146.75.118.132_20k", "146.75.118.132", "0-20479"},
		{"151.101.130.132_20k", "151.101.130.132", "0-20479"},
	}
	fullChecks := []struct {
		key string
		ip  string
	}{
		{"151.101.18.132_full", "151.101.18.132"},
		{"151.101.130.132_full", "151.101.130.132"},
		{"151.101.66.132_full", "151.101.66.132"},
		{"146.75.118.132_full", "146.75.118.132"},
		{"151.101.2.132_full", "151.101.2.132"},
		{"151.101.194.132_full", "151.101.194.132"},
	}

	for _, rc := range rangeChecks {
		wg.Add(1)
		go func(k, ip, rng string) {
			defer wg.Done()
			sem <- struct{}{}
			res := ProbeFastlyDebianRange(ctx, pn, ip, rng, 5*time.Second)
			<-sem
			mu.Lock()
			out[k] = res
			mu.Unlock()
		}(rc.key, rc.ip, rc.rng)
	}
	for _, fc := range fullChecks {
		wg.Add(1)
		go func(k, ip string) {
			defer wg.Done()
			sem <- struct{}{}
			res := ProbeFastlyDebianFull(ctx, pn, ip, 11*time.Second)
			if res.Stalled && res.Bytes == 0 && res.HTTPCode == 0 && ctx.Err() == nil && retries.Add(1) <= 1 {
				res = ProbeFastlyDebianFull(ctx, pn, ip, 7*time.Second)
			}
			<-sem
			mu.Lock()
			out[k] = res
			mu.Unlock()
		}(fc.key, fc.ip)
	}
	wg.Wait()
	return out
}

func RunCloudChecks(ctx context.Context, pn *ProbeNet) map[string]TLSResult {
	targets := []struct {
		label string
		ip    string
		sni   string
	}{
		{"Hetzner-FSN1", "78.46.170.2", "fsn1-speed.hetzner.com"},
		{"Vultr-FRA", "108.61.210.117", "fra-de-ping.vultr.com"},
		{"Vultr-AMS", "108.61.198.102", "ams-nl-ping.vultr.com"},
		{"Cloudflare-Edge", "104.16.132.229", "cloudflare.com"},
		{"Linode-Akamai", "184.86.103.140", "api.linode.com"},
		{"DO-FRA-Spaces", "5.101.109.44", "fra1.digitaloceanspaces.com"},
		{"OVH-Proof", "141.95.207.211", "proof.ovh.net"},
		{"Microsoft-150.171.109.71", "150.171.109.71", "microsoft.com"},
	}
	out := make(map[string]TLSResult, len(targets))
	sem := make(chan struct{}, 4)
	var retries atomic.Int32
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(label, ip, sni string) {
			defer wg.Done()
			sem <- struct{}{}
			res := RawTLSProbe(ctx, pn, ip, sni, "normal", 443, 4500*time.Millisecond)
			if !res.OK && (res.Outcome == "TCP_TIMEOUT" || res.Outcome == "TLS_TIMEOUT") && ctx.Err() == nil && retries.Add(1) <= 1 {
				res = RawTLSProbe(ctx, pn, ip, sni, "normal", 443, 4*time.Second)
			}
			<-sem
			mu.Lock()
			out[label] = res
			mu.Unlock()
		}(t.label, t.ip, t.sni)
	}
	wg.Wait()
	return out
}
