//go:build !darwin && !linux && !windows

package proxy

func hasTUNPrivilege(_ string) bool {
	return false
}

func tunEscalationHint(_ string) string {
	return "Run with elevated privileges (devctl proxy start --tun=require) to enable TUN mode."
}
