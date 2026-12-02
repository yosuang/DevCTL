package proxy

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseHysteria2URI(t *testing.T) {
	raw := "hy2://pass%3A123@203.0.113.1:8443?sni=example.com&obfs=salamander&obfs-password=obfspass&insecure=1&alpn=h3#Edge%20HK"
	nodes, err := ParseNodeInput([]byte(raw))
	if err != nil {
		t.Fatalf("ParseNodeInput: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	n := nodes[0]
	if n.Type != "hysteria2" || n.Name != "Edge HK" {
		t.Fatalf("unexpected node metadata: %+v", n)
	}
	if n.Fields["server"] != yamlString("203.0.113.1") || n.Fields["port"] != 8443 || n.Fields["password"] != yamlString("pass:123") {
		t.Fatalf("unexpected core fields: %v", n.Fields)
	}
	if n.Fields["obfs"] != yamlString("salamander") || n.Fields["obfs-password"] != yamlString("obfspass") || n.Fields["skip-cert-verify"] != true {
		t.Fatalf("unexpected obfs/tls fields: %v", n.Fields)
	}
}

func TestParseHysteria2URI3xUIAndQueryNormalization(t *testing.T) {
	raw3xUI := "hysteria2://example-pass@192.0.2.1:29115?alpn=h3&obfs=salamander&obfs-password=example-obfs&security=tls&sni=example.invalid&fp=chrome&fastopen=1&type=udp#Hysteria2-devctl"
	nodes, err := ParseNodeInput([]byte(raw3xUI))
	if err != nil {
		t.Fatalf("ParseNodeInput 3x-UI: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	n := nodes[0]
	if n.Type != "hysteria2" || n.Name != "Hysteria2-devctl" {
		t.Fatalf("unexpected node metadata: %+v", n)
	}
	if n.Fields["type"] != yamlString("hysteria2") ||
		n.Fields["sni"] != yamlString("example.invalid") ||
		n.Fields["obfs"] != yamlString("salamander") ||
		n.Fields["obfs-password"] != yamlString("example-obfs") {
		t.Fatalf("unexpected fields: %v", n.Fields)
	}
	alpn, ok := n.Fields["alpn"].([]yamlString)
	if !ok || len(alpn) != 1 || alpn[0] != yamlString("h3") {
		t.Fatalf("unexpected alpn: %v", n.Fields["alpn"])
	}
	for _, disallowed := range []string{"security", "tls", "fp", "fastopen"} {
		if _, exists := n.Fields[disallowed]; exists {
			t.Fatalf("unexpected leaked query key %q in fields: %v", disallowed, n.Fields)
		}
	}

	validPin := strings.Repeat("a1", 32)
	rawCaseVariants := "hysteria2://example-pass@192.0.2.1:443?SNI=Mixed.Example&pinsha256=" + validPin + "&AllowInsecure=true&Security=TLS&ECH=false&OBFS=none#Normalized"
	nodes, err = ParseNodeInput([]byte(rawCaseVariants))
	if err != nil {
		t.Fatalf("ParseNodeInput case variants: %v", err)
	}
	n = nodes[0]
	if n.Fields["sni"] != yamlString("Mixed.Example") ||
		n.Fields["fingerprint"] != yamlString(validPin) ||
		n.Fields["skip-cert-verify"] != true {
		t.Fatalf("unexpected normalized fields: %v", n.Fields)
	}
	if _, exists := n.Fields["obfs"]; exists {
		t.Fatalf("expected obfs=none to omit obfs field, got %v", n.Fields)
	}

	rawEmptyObfs := "hysteria2://example-pass@192.0.2.1:443?obfs=&obfs-password=&ech=0#NoObfs"
	nodes, err = ParseNodeInput([]byte(rawEmptyObfs))
	if err != nil {
		t.Fatalf("ParseNodeInput empty obfs: %v", err)
	}
	n = nodes[0]
	for _, k := range []string{"obfs", "obfs-password"} {
		if _, exists := n.Fields[k]; exists {
			t.Fatalf("expected %q omitted for empty obfs, got %v", k, n.Fields)
		}
	}
}

func TestParseHysteria2URIRejectsInvalidSecurityAndDuplicates(t *testing.T) {
	validPin := strings.Repeat("b2", 32)
	cases := []struct {
		name       string
		query      string
		wantPrefix string
	}{
		{name: "security_none", query: "security=none", wantPrefix: "uri_unsupported:"},
		{name: "security_reality", query: "security=reality", wantPrefix: "uri_unsupported:"},
		{name: "lowercase_invalid_pin", query: "pinsha256=not-a-pin", wantPrefix: "uri_invalid:"},
		{name: "duplicate_case_sni", query: "sni=a.example&SNI=b.example", wantPrefix: "uri_invalid:"},
		{name: "duplicate_insecure_alias", query: "insecure=0&allowInsecure=1", wantPrefix: "uri_invalid:"},
		{name: "duplicate_up_alias", query: "up=10&upmbps=20", wantPrefix: "uri_invalid:"},
		{name: "duplicate_down_alias", query: "down=10&downmbps=20", wantPrefix: "uri_invalid:"},
		{name: "duplicate_pin_case", query: "pinSHA256=" + validPin + "&pinsha256=" + validPin, wantPrefix: "uri_invalid:"},
		{name: "salamander_empty_password", query: "obfs=salamander&obfs-password=", wantPrefix: "uri_invalid:"},
		{name: "obfs_none_with_password", query: "obfs=none&obfs-password=example-obfs-secret", wantPrefix: "uri_invalid:"},
		{name: "unsupported_obfs", query: "obfs=gecko&obfs-password=example-obfs-secret", wantPrefix: "uri_unsupported:"},
		{name: "ech_enabled", query: "ech=1", wantPrefix: "uri_unsupported:"},
		{name: "ech_string", query: "ech=abc", wantPrefix: "uri_unsupported:"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := "hysteria2://super-secret-password@192.0.2.1:443?" + tc.query + "#Edge"
			_, err := ParseNodeInput([]byte(raw))
			if err == nil {
				t.Fatalf("expected error for %q, got nil", tc.query)
			}
			if !strings.HasPrefix(err.Error(), tc.wantPrefix) {
				t.Fatalf("expected error prefix %q, got %v", tc.wantPrefix, err)
			}
			if strings.Contains(err.Error(), "super-secret-password") || strings.Contains(err.Error(), "example-obfs-secret") {
				t.Fatalf("error leaked secret: %v", err)
			}
		})
	}
}

func TestParseVLESSTLSRealityWSAndGRPC(t *testing.T) {
	reality := "vless://11111111-1111-1111-1111-111111111111@203.0.113.2:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY123&sid=deadbeef&type=tcp#Reality"
	ws := "vless://22222222-2222-2222-2222-222222222222@203.0.113.3:443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fws#VLESS-WS"
	grpc := "vless://33333333-3333-3333-3333-333333333333@203.0.113.4:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=tun#VLESS-gRPC"

	nodes, err := ParseNodeInput([]byte(strings.Join([]string{reality, ws, grpc}, "\n")))
	if err != nil {
		t.Fatalf("ParseNodeInput: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	ro, ok := nodes[0].Fields["reality-opts"].(map[string]any)
	if !ok || ro["public-key"] != yamlString("PUBKEY123") || ro["short-id"] != yamlString("deadbeef") {
		t.Fatalf("unexpected reality-opts: %v", nodes[0].Fields["reality-opts"])
	}
	if nodes[0].Fields["flow"] != yamlString("xtls-rprx-vision") {
		t.Fatalf("unexpected flow: %v", nodes[0].Fields["flow"])
	}
	wsOpts, ok := nodes[1].Fields["ws-opts"].(map[string]any)
	if !ok || wsOpts["path"] != yamlString("/ws") || nodes[1].Fields["network"] != yamlString("ws") {
		t.Fatalf("unexpected ws-opts: %v", nodes[1].Fields)
	}
	grpcOpts, ok := nodes[2].Fields["grpc-opts"].(map[string]any)
	if !ok || grpcOpts["grpc-service-name"] != yamlString("tun") || nodes[2].Fields["network"] != yamlString("grpc") {
		t.Fatalf("unexpected grpc-opts: %v", nodes[2].Fields)
	}
}

func TestParseVMessTrojanAndSS(t *testing.T) {
	vmessJSON, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "VMess-Node", "add": "203.0.113.5", "port": "443",
		"id": "44444444-4444-4444-4444-444444444444", "aid": "0", "scy": "aes-128-gcm",
		"net": "ws", "host": "cdn.example.com", "path": "/vmess", "tls": "tls", "sni": "cdn.example.com",
	})
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString(vmessJSON)
	trojanURI := "trojan://secretpass@203.0.113.6:443?sni=trojan.example.com&alpn=h2,http/1.1#Trojan"
	ssSIP := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:sspass")) + "@203.0.113.7:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dexample.com#SS-SIP"
	ssLegacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:legacypass@203.0.113.8:8389")) + "#SS-Legacy"

	nodes, err := ParseNodeInput([]byte(strings.Join([]string{vmessURI, trojanURI, ssSIP, ssLegacy}, "\n")))
	if err != nil {
		t.Fatalf("ParseNodeInput: %v", err)
	}
	if len(nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(nodes))
	}
	if nodes[0].Type != "vmess" || nodes[0].Fields["cipher"] != yamlString("aes-128-gcm") || nodes[0].Fields["tls"] != true {
		t.Fatalf("unexpected vmess node: %+v", nodes[0].Fields)
	}
	if nodes[1].Type != "trojan" || nodes[1].Fields["sni"] != yamlString("trojan.example.com") {
		t.Fatalf("unexpected trojan node: %+v", nodes[1].Fields)
	}
	if nodes[2].Type != "ss" || nodes[2].Fields["cipher"] != yamlString("aes-256-gcm") || nodes[2].Fields["plugin"] != yamlString("obfs") {
		t.Fatalf("unexpected ss SIP002 node: %+v", nodes[2].Fields)
	}
	if nodes[3].Type != "ss" || nodes[3].Fields["port"] != 8389 || nodes[3].Fields["password"] != yamlString("legacypass") {
		t.Fatalf("unexpected ss legacy node: %+v", nodes[3].Fields)
	}
}

func TestParseYAMLSanitizesDangerousFieldsAndDeduplicatesNames(t *testing.T) {
	maliciousYAML := `
allow-lan: true
external-controller: 0.0.0.0:9090
secret: badsecret
tun:
  enable: true
script:
  code: bad
listeners:
  - name: bad
    type: socks
    port: 1080
proxies:
  - name: Edge
    type: trojan
    server: 203.0.113.10
    port: 443
    password: "true"
    sni: example.com
    external-controller: injected
    script: injected
  - name: Edge
    type: vless
    server: 203.0.113.11
    port: 443
    uuid: 55555555-5555-5555-5555-555555555555
    tls: true
    arbitrary-evil-key: dropme
`
	nodes, err := ParseNodeInput([]byte(maliciousYAML))
	if err != nil {
		t.Fatalf("ParseNodeInput YAML: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Name != "Edge" || nodes[1].Name != "Edge (2)" {
		t.Fatalf("unexpected dedup names: %q, %q", nodes[0].Name, nodes[1].Name)
	}
	for _, key := range []string{"external-controller", "script", "arbitrary-evil-key"} {
		if _, exists := nodes[0].Fields[key]; exists {
			t.Fatalf("node 0 leaked disallowed field %s", key)
		}
		if _, exists := nodes[1].Fields[key]; exists {
			t.Fatalf("node 1 leaked disallowed field %s", key)
		}
	}
}

func TestParseNodeInputRejectsErrorsWithoutSecretLeak(t *testing.T) {
	cases := []string{
		"",
		"socks://super-secret-password@192.0.2.1:1080",
		"hysteria2://super-secret-password@192.0.2.1:443?ech=1",
		"proxies:\n  - name: bad\n    type: wireguard\n    server: 192.0.2.1\n    port: 51820\n    private-key: super-secret-password\n",
	}
	for _, tc := range cases {
		_, err := ParseNodeInput([]byte(tc))
		if err == nil {
			t.Fatalf("expected error for %q", tc)
		}
		if strings.Contains(err.Error(), "super-secret-password") {
			t.Fatalf("error leaked secret: %v", err)
		}
	}
}
