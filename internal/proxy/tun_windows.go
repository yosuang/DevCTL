//go:build windows

package proxy

import "golang.org/x/sys/windows"

func hasTUNPrivilege(_ string) bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func tunEscalationHint(_ string) string {
	return "Run from an Administrator terminal to enable TUN mode:\n  devctl proxy start --tun=require"
}
