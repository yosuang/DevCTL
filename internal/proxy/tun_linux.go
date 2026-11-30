//go:build linux

package proxy

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const capNetAdminBit = 12

func hasTUNPrivilege(_ string) bool {
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return false
	}
	if os.Geteuid() == 0 {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexVal := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		mask, err := strconv.ParseUint(hexVal, 16, 64)
		if err != nil {
			return false
		}
		return (mask & (1 << capNetAdminBit)) != 0
	}
	return false
}

func tunEscalationHint(exePath string) string {
	if exePath != "" {
		return fmt.Sprintf("Grant CAP_NET_ADMIN or run as root to enable TUN mode:\n  sudo setcap cap_net_admin,cap_net_bind_service=+ep %s\n  # or:\n  sudo devctl proxy start --tun=require", exePath)
	}
	return "Run as root (sudo devctl proxy start --tun=require) to enable TUN mode."
}
