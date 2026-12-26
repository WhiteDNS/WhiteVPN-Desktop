package mihomoconf

import (
	"sort"
	"strconv"
	"strings"
)

// PrioritizeProxies stably reorders proxies without dropping any entry.
// When deprioritizeUDP is true, UDP/QUIC-native proxies are moved after TCP proxies.
// When preferPort443 is true, port 443 is placed first, CDN TLS ports second, and others third.
func PrioritizeProxies(proxies []Proxy, deprioritizeUDP, preferPort443 bool) []Proxy {
	if len(proxies) <= 1 || (!deprioritizeUDP && !preferPort443) {
		return proxies
	}
	out := make([]Proxy, len(proxies))
	copy(out, proxies)
	sort.SliceStable(out, func(i, j int) bool {
		return proxyPriorityScore(out[i], deprioritizeUDP, preferPort443) < proxyPriorityScore(out[j], deprioritizeUDP, preferPort443)
	})
	return out
}

func proxyPriorityScore(p Proxy, deprioritizeUDP, preferPort443 bool) int {
	score := 0
	if deprioritizeUDP && isUDPOrQUICProxy(p) {
		score += 10
	}
	if preferPort443 {
		switch proxyPort(p) {
		case 443:
			score += 0
		case 8443, 2053, 2083, 2087, 2096:
			score += 1
		default:
			score += 2
		}
	}
	return score
}

func isUDPOrQUICProxy(p Proxy) bool {
	switch strings.ToLower(stringValue(p, "type")) {
	case "hysteria2", "hysteria", "tuic", "wireguard":
		return true
	}
	netType := strings.ToLower(stringValue(p, "network"))
	return netType == "quic" || netType == "kcp"
}

func proxyPort(p Proxy) int {
	switch v := p["port"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err == nil {
			return n
		}
	}
	return 0
}
