package filternet

import (
	"net"
	"syscall"
)

func bindSocketToDevice(fd uintptr, iface string) error {
	if iface == "" {
		return nil
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, ifi.Index)
}
