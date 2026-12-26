package mihomoconf

import "testing"

func TestPrioritizeProxiesStableAndNeverDrops(t *testing.T) {
	proxies := []Proxy{
		{"name": "hy2-443", "type": "hysteria2", "port": 443},
		{"name": "vless-9000", "type": "vless", "port": 9000},
		{"name": "vless-8443", "type": "vless", "port": 8443},
		{"name": "vless-443-a", "type": "vless", "port": 443},
		{"name": "wg-51820", "type": "wireguard", "port": 51820},
		{"name": "vless-443-b", "type": "vless", "port": 443},
		{"name": "vmess-quic-443", "type": "vmess", "network": "quic", "port": 443},
	}

	got := PrioritizeProxies(proxies, true, true)
	if len(got) != len(proxies) {
		t.Fatalf("expected %d proxies, got %d", len(proxies), len(got))
	}
	want := []string{
		"vless-443-a",
		"vless-443-b",
		"vless-8443",
		"vless-9000",
		"hy2-443",
		"vmess-quic-443",
		"wg-51820",
	}
	for i, name := range want {
		if got[i].Name() != name {
			t.Fatalf("index %d: got %q, want %q", i, got[i].Name(), name)
		}
	}
}
