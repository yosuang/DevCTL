//go:build darwin

package proxy

import (
	"os"
)

func hasTUNPrivilege(exePath string) bool {
	if os.Geteuid() == 0 {
		return true
	}
	if exePath == "" {
		return false
	}
	info, err := os.Stat(exePath)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSetuid != 0
}

func tunEscalationHint(_ string) string {
	return "Run with administrator privileges to enable TUN mode:\n  sudo devctl proxy start --tun=require"
}
