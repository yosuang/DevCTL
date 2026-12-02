package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var errBadPin = errors.New("pin")

// yamlString forces a YAML scalar to marshal as a string so values such as "true" or "1234" stay strings.
type yamlString string

func (s yamlString) MarshalYAML() (any, error) {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: string(s)}, nil
}

// Node represents one sanitized Mihomo outbound entry extracted from a URI or YAML config.
type Node struct {
	Name   string
	Type   string
	Fields map[string]any
}

var supportedSchemes = []string{"hysteria2", "hy2", "vless", "vmess", "trojan", "ss"}

var topLevelDangerousKeys = map[string]struct{}{
	"external-controller":      {},
	"external-controller-unix": {},
	"external-controller-tls":  {},
	"external-ui":              {},
	"external-ui-name":         {},
	"external-ui-url":          {},
	"secret":                   {},
	"allow-lan":                {},
	"bind-address":             {},
	"tun":                      {},
	"script":                   {},
	"listeners":                {},
	"hosts":                    {},
	"dns":                      {},
	"rules":                    {},
	"rule-providers":           {},
	"proxy-groups":             {},
	"proxy-providers":          {},
	"tunnels":                  {},
	"experimental":             {},
	"sniffer":                  {},
	"authentication":           {},
	"profile":                  {},
}

var commonAllowedNodeKeys = map[string]struct{}{
	"name":       {},
	"type":       {},
	"server":     {},
	"port":       {},
	"udp":        {},
	"ip-version": {},
	"tfo":        {},
	"mptcp":      {},
}

var protocolAllowedKeys = map[string]map[string]struct{}{
	"hysteria2": {
		"password":         {},
		"ports":            {},
		"obfs":             {},
		"obfs-password":    {},
		"sni":              {},
		"skip-cert-verify": {},
		"fingerprint":      {},
		"alpn":             {},
		"up":               {},
		"down":             {},
	},
	"vless": {
		"uuid":               {},
		"flow":               {},
		"encryption":         {},
		"tls":                {},
		"servername":         {},
		"sni":                {},
		"client-fingerprint": {},
		"fingerprint":        {},
		"skip-cert-verify":   {},
		"alpn":               {},
		"network":            {},
		"ws-opts":            {},
		"grpc-opts":          {},
		"h2-opts":            {},
		"reality-opts":       {},
		"packet-encoding":    {},
	},
	"vmess": {
		"uuid":               {},
		"alterId":            {},
		"cipher":             {},
		"tls":                {},
		"servername":         {},
		"sni":                {},
		"client-fingerprint": {},
		"fingerprint":        {},
		"skip-cert-verify":   {},
		"alpn":               {},
		"network":            {},
		"ws-opts":            {},
		"grpc-opts":          {},
		"h2-opts":            {},
		"http-opts":          {},
		"packet-encoding":    {},
	},
	"trojan": {
		"password":           {},
		"sni":                {},
		"client-fingerprint": {},
		"fingerprint":        {},
		"skip-cert-verify":   {},
		"alpn":               {},
		"network":            {},
		"ws-opts":            {},
		"grpc-opts":          {},
		"reality-opts":       {},
		"ss-opts":            {},
	},
	"ss": {
		"cipher":       {},
		"password":     {},
		"plugin":       {},
		"plugin-opts":  {},
		"udp-over-tcp": {},
	},
}

// ParseNodeInput parses either one or more proxy URIs (hysteria2/hy2, vless, vmess, trojan, ss)
// or a Mihomo YAML document/snippet, whitelisting only safe outbound node definitions.
func ParseNodeInput(raw []byte) ([]Node, error) {
	cleaned := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(cleaned)) == 0 || bytes.IndexByte(cleaned, 0) >= 0 {
		return nil, local("uri_invalid", "proxy input is empty or invalid")
	}

	lines := nonEmptyLines(string(cleaned))
	if len(lines) > 0 && looksLikeURILines(lines) {
		nodes := make([]Node, 0, len(lines))
		for _, line := range lines {
			node, err := parseProxyURI(line)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, node)
		}
		return ensureUniqueNames(nodes), nil
	}

	nodes, err := parseYAMLNodes(cleaned)
	if err != nil {
		return nil, err
	}
	return ensureUniqueNames(nodes), nil
}

func nonEmptyLines(s string) []string {
	rawLines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func looksLikeURILines(lines []string) bool {
	for _, line := range lines {
		idx := strings.Index(line, "://")
		if idx <= 0 {
			return false
		}
		scheme := line[:idx]
		if strings.ContainsAny(scheme, " \t:") {
			return false
		}
	}
	return true
}

func parseProxyURI(line string) (Node, error) {
	idx := strings.Index(line, "://")
	if idx <= 0 {
		return Node{}, local("uri_invalid", "proxy URI is invalid")
	}
	scheme := strings.ToLower(line[:idx])
	if strings.HasSuffix(scheme, "+realm") {
		return Node{}, local("uri_unsupported", "proxy URI scheme is not supported")
	}
	if !slices.Contains(supportedSchemes, scheme) {
		return Node{}, local("uri_unsupported", "proxy URI scheme is not supported")
	}
	switch scheme {
	case "hysteria2", "hy2":
		return parseHysteria2URI(line)
	case "vless":
		return parseVLESSURI(line)
	case "vmess":
		return parseVMessURI(line)
	case "trojan":
		return parseTrojanURI(line)
	case "ss":
		return parseSSURI(line)
	default:
		return Node{}, local("uri_unsupported", "proxy URI scheme is not supported")
	}
}

func parseHysteria2URI(raw string) (Node, error) {
	parsed, host, port, err := parseStandardProxyURL(raw, false)
	if err != nil {
		return Node{}, err
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return Node{}, local("uri_invalid", "hysteria2 URI path is invalid")
	}
	if parsed.User == nil {
		return Node{}, local("uri_invalid", "hysteria2 URI is missing authentication")
	}
	password := parsed.User.Username()
	if pass, hasPass := parsed.User.Password(); hasPass {
		if password == "" {
			password = pass
		} else {
			password = password + ":" + pass
		}
	}
	if password == "" {
		return Node{}, local("uri_invalid", "hysteria2 URI is missing authentication")
	}

	fields := map[string]any{
		"type":     yamlString("hysteria2"),
		"server":   yamlString(host),
		"port":     port,
		"password": yamlString(password),
	}
	query := parsed.Query()
	seen := make(map[string]struct{}, len(query))
	for rawKey, vals := range query {
		key := strings.ToLower(rawKey)
		switch key {
		case "allowinsecure":
			key = "insecure"
		case "upmbps":
			key = "up"
		case "downmbps":
			key = "down"
		case "sni", "obfs", "obfs-password", "pinsha256", "insecure", "alpn", "up", "down", "mport", "security", "ech":
		default:
			continue
		}
		if len(vals) != 1 {
			return Node{}, local("uri_invalid", "hysteria2 query parameter is duplicated")
		}
		if _, dup := seen[key]; dup {
			return Node{}, local("uri_invalid", "hysteria2 query parameter is duplicated")
		}
		seen[key] = struct{}{}
		val := vals[0]
		switch key {
		case "sni":
			if val == "" || strings.ContainsAny(val, " \t") {
				return Node{}, local("uri_invalid", "hysteria2 sni is invalid")
			}
			fields["sni"] = yamlString(val)
		case "obfs":
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "", "none":
			case "salamander":
				fields["obfs"] = yamlString("salamander")
			default:
				return Node{}, local("uri_unsupported", "hysteria2 obfs type is not supported")
			}
		case "obfs-password":
			if val != "" {
				fields["obfs-password"] = yamlString(val)
			}
		case "pinsha256":
			fp, fpErr := certificateFingerprint(val)
			if fpErr != nil {
				return Node{}, local("uri_invalid", "hysteria2 pinSHA256 is invalid")
			}
			fields["fingerprint"] = yamlString(fp)
		case "insecure":
			b, bErr := parseURIBool(val)
			if bErr != nil {
				return Node{}, local("uri_invalid", "hysteria2 insecure flag is invalid")
			}
			fields["skip-cert-verify"] = b
		case "alpn":
			if parts := splitNonEmptyCSV(val); len(parts) > 0 {
				fields["alpn"] = toYAMLStrings(parts)
			}
		case "up":
			if val != "" {
				fields["up"] = yamlString(val)
			}
		case "down":
			if val != "" {
				fields["down"] = yamlString(val)
			}
		case "mport":
			if val != "" {
				fields["ports"] = yamlString(val)
			}
		case "security":
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "", "tls":
			default:
				return Node{}, local("uri_unsupported", "hysteria2 security mode is not supported")
			}
		case "ech":
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "", "0", "false":
			default:
				return Node{}, local("uri_unsupported", "hysteria2 ech parameter is not supported")
			}
		}
	}
	if _, hasObfsPwd := fields["obfs-password"]; hasObfsPwd && fields["obfs"] == nil {
		return Node{}, local("uri_invalid", "hysteria2 obfs-password requires obfs=salamander")
	}
	if fields["obfs"] != nil && fields["obfs-password"] == nil {
		return Node{}, local("uri_invalid", "hysteria2 obfs requires obfs-password")
	}

	name := strings.TrimSpace(parsed.Fragment)
	fields["name"] = yamlString(name)
	return Node{Name: name, Type: "hysteria2", Fields: fields}, nil
}

func parseVLESSURI(raw string) (Node, error) {
	parsed, host, port, err := parseStandardProxyURL(raw, true)
	if err != nil {
		return Node{}, err
	}
	if parsed.User == nil || parsed.User.Username() == "" {
		return Node{}, local("uri_invalid", "vless URI is missing uuid")
	}
	uuid := parsed.User.Username()
	q := parsed.Query()
	fields := map[string]any{
		"type":   yamlString("vless"),
		"server": yamlString(host),
		"port":   port,
		"uuid":   yamlString(uuid),
		"udp":    true,
	}
	if enc := q.Get("encryption"); enc != "" {
		if enc != "none" {
			return Node{}, local("uri_unsupported", "vless encryption is not supported")
		}
		fields["encryption"] = yamlString(enc)
	}
	if flow := q.Get("flow"); flow != "" {
		fields["flow"] = yamlString(flow)
	}
	security := strings.ToLower(q.Get("security"))
	switch security {
	case "", "none":
		if security == "none" {
			fields["tls"] = false
		}
	case "tls":
		fields["tls"] = true
	case "reality":
		fields["tls"] = true
		pbk := q.Get("pbk")
		if pbk == "" {
			return Node{}, local("uri_invalid", "vless reality is missing public key")
		}
		ro := map[string]any{"public-key": yamlString(pbk)}
		if sid := q.Get("sid"); sid != "" {
			ro["short-id"] = yamlString(sid)
		}
		fields["reality-opts"] = ro
	default:
		return Node{}, local("uri_unsupported", "vless security mode is not supported")
	}

	applyCommonTLSQuery(fields, q, true)
	if err := applyTransportQuery(fields, q); err != nil {
		return Node{}, err
	}
	name := strings.TrimSpace(parsed.Fragment)
	fields["name"] = yamlString(name)
	return Node{Name: name, Type: "vless", Fields: fields}, nil
}

func parseTrojanURI(raw string) (Node, error) {
	parsed, host, port, err := parseStandardProxyURL(raw, true)
	if err != nil {
		return Node{}, err
	}
	if parsed.User == nil || parsed.User.Username() == "" {
		return Node{}, local("uri_invalid", "trojan URI is missing password")
	}
	q := parsed.Query()
	fields := map[string]any{
		"type":     yamlString("trojan"),
		"server":   yamlString(host),
		"port":     port,
		"password": yamlString(parsed.User.Username()),
		"udp":      true,
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni != "" {
		fields["sni"] = yamlString(sni)
	}
	if fp := q.Get("fp"); fp != "" {
		fields["client-fingerprint"] = yamlString(fp)
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		fields["alpn"] = toYAMLStrings(alpn)
	}
	if ins := firstQuery(q, "allowInsecure", "insecure"); ins != "" {
		b, bErr := parseURIBool(ins)
		if bErr != nil {
			return Node{}, local("uri_invalid", "trojan insecure flag is invalid")
		}
		fields["skip-cert-verify"] = b
	}
	if err := applyTransportQuery(fields, q); err != nil {
		return Node{}, err
	}
	name := strings.TrimSpace(parsed.Fragment)
	fields["name"] = yamlString(name)
	return Node{Name: name, Type: "trojan", Fields: fields}, nil
}

func parseVMessURI(raw string) (Node, error) {
	encoded := strings.TrimSpace(strings.TrimPrefix(raw, "vmess://"))
	if fragIdx := strings.IndexByte(encoded, '#'); fragIdx >= 0 {
		encoded = encoded[:fragIdx]
	}
	payload, err := decodeFlexibleBase64(encoded)
	if err != nil {
		return Node{}, local("uri_invalid", "vmess URI payload is invalid")
	}
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		return Node{}, local("uri_invalid", "vmess JSON payload is invalid")
	}
	host := strings.TrimSpace(anyToString(doc["add"]))
	uuid := strings.TrimSpace(anyToString(doc["id"]))
	port, portErr := anyToPort(doc["port"])
	if host == "" || uuid == "" || portErr != nil {
		return Node{}, local("uri_invalid", "vmess node is missing server, port, or id")
	}
	alterID := 0
	if rawAID := strings.TrimSpace(anyToString(doc["aid"])); rawAID != "" {
		n, convErr := strconv.Atoi(rawAID)
		if convErr != nil || n < 0 {
			return Node{}, local("uri_invalid", "vmess alterId is invalid")
		}
		alterID = n
	}
	cipher := strings.TrimSpace(anyToString(doc["scy"]))
	if cipher == "" {
		cipher = "auto"
	}

	fields := map[string]any{
		"type":    yamlString("vmess"),
		"server":  yamlString(host),
		"port":    port,
		"uuid":    yamlString(uuid),
		"alterId": alterID,
		"cipher":  yamlString(cipher),
		"udp":     true,
	}
	if strings.EqualFold(anyToString(doc["tls"]), "tls") {
		fields["tls"] = true
		if sni := strings.TrimSpace(anyToString(doc["sni"])); sni != "" {
			fields["servername"] = yamlString(sni)
		}
	}
	if fp := strings.TrimSpace(anyToString(doc["fp"])); fp != "" {
		fields["client-fingerprint"] = yamlString(fp)
	}
	if alpn := splitNonEmptyCSV(anyToString(doc["alpn"])); len(alpn) > 0 {
		fields["alpn"] = toYAMLStrings(alpn)
	}
	if skipRaw, ok := doc["skip-cert-verify"]; ok {
		if b, bErr := anyToBool(skipRaw); bErr == nil {
			fields["skip-cert-verify"] = b
		}
	}
	netType := strings.ToLower(strings.TrimSpace(anyToString(doc["net"])))
	hostHdr := strings.TrimSpace(anyToString(doc["host"]))
	pathStr := strings.TrimSpace(anyToString(doc["path"]))
	if err := applyTransportFields(fields, netType, hostHdr, pathStr, pathStr); err != nil {
		return Node{}, err
	}
	name := strings.TrimSpace(anyToString(doc["ps"]))
	fields["name"] = yamlString(name)
	return Node{Name: name, Type: "vmess", Fields: fields}, nil
}

func parseSSURI(raw string) (Node, error) {
	body := strings.TrimPrefix(raw, "ss://")
	var name string
	if i := strings.IndexByte(body, '#'); i >= 0 {
		frag, _ := url.QueryUnescape(body[i+1:])
		name = strings.TrimSpace(frag)
		body = body[:i]
	}
	var rawQuery string
	if i := strings.IndexByte(body, '?'); i >= 0 {
		rawQuery = body[i+1:]
		body = body[:i]
	}
	body = strings.TrimSuffix(body, "/")

	var method, password, host string
	var port int
	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		userInfo := body[:at]
		hostPort := body[at+1:]
		if !strings.Contains(userInfo, ":") {
			decoded, err := decodeFlexibleBase64(userInfo)
			if err != nil {
				return Node{}, local("uri_invalid", "ss userinfo is invalid")
			}
			userInfo = string(decoded)
		} else if unesc, err := url.PathUnescape(userInfo); err == nil {
			userInfo = unesc
		}
		var ok bool
		method, password, ok = strings.Cut(userInfo, ":")
		if !ok || method == "" || password == "" {
			return Node{}, local("uri_invalid", "ss credentials are invalid")
		}
		var err error
		host, port, err = splitAndValidateHostPort(hostPort)
		if err != nil {
			return Node{}, err
		}
	} else {
		decoded, err := decodeFlexibleBase64(body)
		if err != nil {
			return Node{}, local("uri_invalid", "ss URI payload is invalid")
		}
		decodedStr := string(decoded)
		userInfo, hostPort, ok := strings.Cut(decodedStr, "@")
		if !ok {
			return Node{}, local("uri_invalid", "ss URI payload is missing @")
		}
		method, password, ok = strings.Cut(userInfo, ":")
		if !ok || method == "" || password == "" {
			return Node{}, local("uri_invalid", "ss credentials are invalid")
		}
		host, port, err = splitAndValidateHostPort(hostPort)
		if err != nil {
			return Node{}, err
		}
	}

	fields := map[string]any{
		"name":     yamlString(name),
		"type":     yamlString("ss"),
		"server":   yamlString(host),
		"port":     port,
		"cipher":   yamlString(method),
		"password": yamlString(password),
		"udp":      true,
	}
	if rawQuery != "" {
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return Node{}, local("uri_invalid", "ss query string is invalid")
		}
		if pluginRaw := q.Get("plugin"); pluginRaw != "" {
			applySSPlugin(fields, pluginRaw)
		}
	}
	return Node{Name: name, Type: "ss", Fields: fields}, nil
}

func applySSPlugin(fields map[string]any, raw string) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return
	}
	pluginName := strings.TrimSpace(parts[0])
	switch pluginName {
	case "obfs-local", "simple-obfs":
		pluginName = "obfs"
	}
	fields["plugin"] = yamlString(pluginName)
	opts := make(map[string]any)
	for _, kv := range parts[1:] {
		k, v, ok := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" {
			continue
		}
		switch {
		case pluginName == "obfs" && k == "obfs":
			opts["mode"] = yamlString(v)
		case pluginName == "obfs" && k == "obfs-host":
			opts["host"] = yamlString(v)
		case k == "tls":
			opts["tls"] = true
		default:
			opts[k] = yamlString(v)
		}
	}
	if len(opts) > 0 {
		fields["plugin-opts"] = opts
	}
}

func parseYAMLNodes(raw []byte) ([]Node, error) {
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, local("uri_invalid", "YAML input is invalid")
	}
	var rawList []any
	switch v := doc.(type) {
	case map[string]any:
		if proxiesVal, hasProxies := v["proxies"]; hasProxies {
			seq, ok := proxiesVal.([]any)
			if !ok {
				return nil, local("uri_invalid", "YAML proxies field is not a list")
			}
			rawList = seq
		} else if _, hasType := v["type"]; hasType {
			rawList = []any{v}
		} else {
			return nil, local("uri_invalid", "YAML input does not contain proxies")
		}
	case []any:
		rawList = v
	default:
		return nil, local("uri_invalid", "YAML input does not contain proxies")
	}

	if len(rawList) == 0 {
		return nil, local("uri_invalid", "YAML input contains no proxy nodes")
	}

	nodes := make([]Node, 0, len(rawList))
	for _, entry := range rawList {
		m, ok := entry.(map[string]any)
		if !ok {
			return nil, local("uri_invalid", "YAML proxy entry is not a mapping")
		}
		node, err := sanitizeYAMLNode(m)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

func sanitizeYAMLNode(raw map[string]any) (Node, error) {
	rawType := strings.ToLower(strings.TrimSpace(anyToString(raw["type"])))
	allowed, ok := protocolAllowedKeys[rawType]
	if !ok {
		return Node{}, local("uri_unsupported", "YAML proxy type is not supported")
	}
	server := strings.TrimSpace(anyToString(raw["server"]))
	port, portErr := anyToPort(raw["port"])
	if server == "" || portErr != nil {
		return Node{}, local("uri_invalid", "YAML proxy entry is missing valid server or port")
	}
	name := strings.TrimSpace(anyToString(raw["name"]))

	fields := make(map[string]any)
	for k, v := range raw {
		if _, isDangerous := topLevelDangerousKeys[k]; isDangerous {
			continue
		}
		if _, inCommon := commonAllowedNodeKeys[k]; inCommon {
			fields[k] = sanitizeScalarStrings(v)
			continue
		}
		if _, inProto := allowed[k]; inProto {
			fields[k] = sanitizeScalarStrings(v)
		}
	}
	fields["type"] = yamlString(rawType)
	fields["server"] = yamlString(server)
	fields["port"] = port
	fields["name"] = yamlString(name)
	return Node{Name: name, Type: rawType, Fields: fields}, nil
}

func sanitizeScalarStrings(v any) any {
	switch x := v.(type) {
	case string:
		return yamlString(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeScalarStrings(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = sanitizeScalarStrings(val)
		}
		return out
	default:
		return v
	}
}

func ensureUniqueNames(nodes []Node) []Node {
	used := make(map[string]int, len(nodes))
	for i := range nodes {
		base := strings.TrimSpace(nodes[i].Name)
		if base == "" {
			base = fmt.Sprintf("%s-%d", nodes[i].Type, i+1)
		}
		count := used[base]
		used[base] = count + 1
		finalName := base
		if count > 0 {
			for {
				candidate := fmt.Sprintf("%s (%d)", base, count+1)
				if used[candidate] == 0 {
					used[candidate] = 1
					finalName = candidate
					break
				}
				count++
			}
		}
		nodes[i].Name = finalName
		nodes[i].Fields["name"] = yamlString(finalName)
	}
	return nodes
}

func parseStandardProxyURL(raw string, defaultPort443 bool) (*url.URL, string, int, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, "", 0, local("uri_invalid", "proxy URI is invalid")
	}
	host := parsed.Hostname()
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return nil, "", 0, local("uri_invalid", "proxy URI host is invalid")
	}
	portText := parsed.Port()
	if portText == "" {
		if !defaultPort443 {
			return nil, "", 0, local("uri_invalid", "proxy URI is missing port")
		}
		portText = "443"
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, "", 0, local("uri_invalid", "proxy URI port is invalid")
	}
	return parsed, host, port, nil
}

func splitAndValidateHostPort(hostPort string) (string, int, error) {
	host, portText, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return "", 0, local("uri_invalid", "proxy server address is invalid")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, local("uri_invalid", "proxy server port is invalid")
	}
	return host, port, nil
}

func applyCommonTLSQuery(fields map[string]any, q url.Values, useServerName bool) {
	if sni := q.Get("sni"); sni != "" {
		if useServerName {
			fields["servername"] = yamlString(sni)
		} else {
			fields["sni"] = yamlString(sni)
		}
	}
	if fp := q.Get("fp"); fp != "" {
		fields["client-fingerprint"] = yamlString(fp)
	}
	if alpn := splitNonEmptyCSV(q.Get("alpn")); len(alpn) > 0 {
		fields["alpn"] = toYAMLStrings(alpn)
	}
	if ins := firstQuery(q, "allowInsecure", "insecure"); ins != "" {
		if b, err := parseURIBool(ins); err == nil {
			fields["skip-cert-verify"] = b
		}
	}
}

func applyTransportQuery(fields map[string]any, q url.Values) error {
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	return applyTransportFields(fields, netType, q.Get("host"), q.Get("path"), q.Get("serviceName"))
}

func applyTransportFields(fields map[string]any, netType, hostHdr, pathStr, serviceName string) error {
	switch netType {
	case "", "tcp", "raw":
		return nil
	case "ws", "httpupgrade":
		fields["network"] = yamlString("ws")
		wsOpts := make(map[string]any)
		if pathStr != "" {
			wsOpts["path"] = yamlString(pathStr)
		}
		if hostHdr != "" {
			wsOpts["headers"] = map[string]any{"Host": yamlString(hostHdr)}
		}
		if netType == "httpupgrade" {
			wsOpts["v2ray-http-upgrade"] = true
		}
		if len(wsOpts) > 0 {
			fields["ws-opts"] = wsOpts
		}
	case "grpc":
		fields["network"] = yamlString("grpc")
		svc := serviceName
		if svc == "" {
			svc = pathStr
		}
		if svc != "" {
			fields["grpc-opts"] = map[string]any{"grpc-service-name": yamlString(svc)}
		}
	case "h2":
		fields["network"] = yamlString("h2")
		h2Opts := make(map[string]any)
		if pathStr != "" {
			h2Opts["path"] = yamlString(pathStr)
		}
		if hostHdr != "" {
			h2Opts["host"] = toYAMLStrings(splitNonEmptyCSV(hostHdr))
		}
		if len(h2Opts) > 0 {
			fields["h2-opts"] = h2Opts
		}
	default:
		return local("uri_unsupported", "proxy transport network is not supported")
	}
	return nil
}

// certificateFingerprint returns the lowercase hex SHA-256 pin Mihomo's verifier accepts.
func certificateFingerprint(pin string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSpace(pin))
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if len(cleaned) != hex.EncodedLen(32) {
		return "", errBadPin
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil || len(raw) != 32 {
		return "", errBadPin
	}
	return hex.EncodeToString(raw), nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func parseURIBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, errors.New("invalid bool")
	}
}

func splitNonEmptyCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func toYAMLStrings(items []string) []yamlString {
	out := make([]yamlString, len(items))
	for i, item := range items {
		out[i] = yamlString(item)
	}
	return out
}

func firstQuery(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func anyToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case yamlString:
		return string(x)
	case int:
		return strconv.Itoa(x)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return ""
	}
}

func anyToPort(v any) (int, error) {
	var port int
	switch x := v.(type) {
	case int:
		port = x
	case int64:
		port = int(x)
	case float64:
		port = int(x)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return 0, err
		}
		port = n
	default:
		return 0, errors.New("bad port")
	}
	if port < 1 || port > 65535 {
		return 0, errors.New("port out of range")
	}
	return port, nil
}

func anyToBool(v any) (bool, error) {
	switch x := v.(type) {
	case bool:
		return x, nil
	case string:
		return parseURIBool(x)
	default:
		return false, errors.New("bad bool")
	}
}
