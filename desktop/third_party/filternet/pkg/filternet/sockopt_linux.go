package filternet

import "syscall"

func bindSocketToDevice(fd uintptr, iface string) error {
	if iface == "" {
		return nil
	}
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
}
