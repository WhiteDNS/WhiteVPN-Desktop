package filternetdiag

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strings"
)

var vpnInterfaceMarkers = []string{
	"whitevpn", "tun", "tap", "utun", "wg", "wintun", "wireguard",
	"tailscale", "zerotier", "clash", "mihomo", "sing", "ppp",
}

func isVPNLikeInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, marker := range vpnInterfaceMarkers {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func ComputeNetworkFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "unknown"
	}
	var parts []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVPNLikeInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet == nil || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				continue
			}
			masked := ip.Mask(ipNet.Mask)
			if v4 := masked.To4(); v4 != nil {
				ones, _ := ipNet.Mask.Size()
				parts = append(parts, iface.Name+"|v4|"+v4.String()+"/"+itoa(ones))
			} else if v6 := masked.To16(); v6 != nil {
				ones, _ := ipNet.Mask.Size()
				parts = append(parts, iface.Name+"|v6|"+v6.String()+"/"+itoa(ones))
			}
		}
	}
	if len(parts) == 0 {
		return "unknown"
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, ";")))
	return hex.EncodeToString(sum[:8])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
