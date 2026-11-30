package proxy

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMergeTemplatePlaceholderAndProxyGroup(t *testing.T) {
	tmpl := `mode: rule
log-level: warning
proxies: []
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - __PROXIES__
      - DIRECT
rules:
  - MATCH,PROXY
`
	nodes, err := ParseNodeInput([]byte("hy2://pass@192.0.2.1:443#NodeA\ntrojan://pass@192.0.2.2:443#NodeB"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeTemplate([]byte(tmpl), nodes)
	if err != nil {
		t.Fatalf("MergeTemplate: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(merged, &doc); err != nil {
		t.Fatal(err)
	}
	groups := doc["proxy-groups"].([]any)
	proxyGroup := groups[0].(map[string]any)
	rawProxies := proxyGroup["proxies"].([]any)
	got := make([]string, 0, len(rawProxies))
	for _, p := range rawProxies {
		got = append(got, p.(string))
	}
	want := []string{"NodeA", "NodeB", "DIRECT"}
	if !slices.Equal(got, want) {
		t.Fatalf("group proxies %v, want %v", got, want)
	}
}

func TestMergeTemplatePopulatesProxyGroupWithoutPlaceholder(t *testing.T) {
	tmpl := `mode: rule
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Auto
      - old-stale-node
      - DIRECT
  - name: Auto
    type: url-test
    proxies:
      - __PROXIES__
`
	nodes, err := ParseNodeInput([]byte("vless://11111111-1111-1111-1111-111111111111@192.0.2.3:443?security=tls#HK1"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeTemplate([]byte(tmpl), nodes)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(merged, &doc); err != nil {
		t.Fatal(err)
	}
	groups := doc["proxy-groups"].([]any)
	autoProxies := groups[1].(map[string]any)["proxies"].([]any)
	if len(autoProxies) != 1 || autoProxies[0] != "HK1" {
		t.Fatalf("unexpected Auto group proxies: %v", autoProxies)
	}
}

func TestPrepareRuntimeConfigEnforcesSafetyAndTUN(t *testing.T) {
	base := `
allow-lan: true
bind-address: 0.0.0.0
external-controller: 0.0.0.0:9090
secret: leak
port: 1234
mode: rule
proxies:
  - name: N1
    type: hysteria2
    server: 192.0.2.1
    port: 443
    password: pass
rules:
  - MATCH,PROXY
`
	withTUN, err := PrepareRuntimeConfig([]byte(base), 7890, true)
	if err != nil {
		t.Fatalf("PrepareRuntimeConfig TUN=true: %v", err)
	}
	doc := assertSafeConfig(t, withTUN, 7890)
	tun, ok := doc["tun"].(map[string]any)
	if !ok || tun["enable"] != true {
		t.Fatalf("expected tun.enable=true, got %v", doc["tun"])
	}

	noTUN, err := PrepareRuntimeConfig([]byte(base), 7891, false)
	if err != nil {
		t.Fatalf("PrepareRuntimeConfig TUN=false: %v", err)
	}
	docNoTUN := assertSafeConfig(t, noTUN, 7891)
	tunOff, ok := docNoTUN["tun"].(map[string]any)
	if !ok || tunOff["enable"] != false {
		t.Fatalf("expected tun.enable=false, got %v", docNoTUN["tun"])
	}
	if strings.Contains(string(noTUN), "external-controller") || strings.Contains(string(noTUN), "0.0.0.0") {
		t.Fatalf("unsafe field remained in runtime config: %s", string(noTUN))
	}
}
