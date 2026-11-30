package proxy

import (
	"bytes"
	"slices"

	"gopkg.in/yaml.v3"
)

const proxiesPlaceholder = "__PROXIES__"

// MergeTemplate injects sanitized nodes into a Mihomo config template:
//   - replaces top-level `proxies` with the parsed nodes;
//   - in `proxy-groups`, replaces `"__PROXIES__"` placeholders with node names, or
//     populates the `"PROXY"` group if present, preserving built-in targets such as
//     DIRECT/REJECT and references to other groups;
//   - creates a default `"PROXY"` select group if `proxy-groups` is absent.
func MergeTemplate(templateYAML []byte, nodes []Node) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, local("uri_invalid", "no proxy nodes to merge")
	}

	root, err := decodeRootMapping(templateYAML)
	if err != nil {
		return nil, err
	}

	nodeMaps := make([]map[string]any, len(nodes))
	names := make([]string, len(nodes))
	for i, n := range nodes {
		nodeMaps[i] = n.Fields
		names[i] = n.Name
	}

	proxiesNode, err := marshalYAMLNode(nodeMaps)
	if err != nil {
		return nil, err
	}
	setMappingValue(root, "proxies", proxiesNode)

	groupsNode := getMappingValue(root, "proxy-groups")
	if groupsNode == nil || groupsNode.Kind != yaml.SequenceNode || len(groupsNode.Content) == 0 {
		defaultGroups, gErr := marshalYAMLNode([]map[string]any{{
			"name":    yamlString("PROXY"),
			"type":    yamlString("select"),
			"proxies": append(toYAMLStrings(names), yamlString("DIRECT")),
		}})
		if gErr != nil {
			return nil, gErr
		}
		setMappingValue(root, "proxy-groups", defaultGroups)
	} else {
		groupNames := collectGroupNames(groupsNode)
		replacedPlaceholder := false
		var proxyGroup *yaml.Node
		for _, g := range groupsNode.Content {
			if g.Kind != yaml.MappingNode {
				continue
			}
			if gName := scalarStringValue(getMappingValue(g, "name")); gName == "PROXY" {
				proxyGroup = g
			}
			gProxies := getMappingValue(g, "proxies")
			if gProxies != nil && gProxies.Kind == yaml.SequenceNode && expandPlaceholder(gProxies, names) {
				replacedPlaceholder = true
			}
		}
		if !replacedPlaceholder {
			if proxyGroup != nil {
				populateProxyGroup(proxyGroup, names, groupNames)
			} else {
				newGroup, gErr := marshalYAMLNode(map[string]any{
					"name":    yamlString("PROXY"),
					"type":    yamlString("select"),
					"proxies": append(toYAMLStrings(names), yamlString("DIRECT")),
				})
				if gErr != nil {
					return nil, gErr
				}
				groupsNode.Content = slices.Insert(groupsNode.Content, 0, newGroup)
			}
		}
	}

	return encodeYAMLRoot(root)
}

// PrepareRuntimeConfig produces an ephemeral runtime Mihomo YAML config from the
// persisted config with loopback safety overrides, dynamic mixed-port, and TUN state.
func PrepareRuntimeConfig(persistedYAML []byte, port int, enableTUN bool) ([]byte, error) {
	if port < 1 || port > 65535 {
		return nil, errNotListening
	}
	root, err := decodeRootMapping(persistedYAML)
	if err != nil {
		return nil, err
	}

	setMappingValue(root, "allow-lan", boolNode(false))
	setMappingValue(root, "bind-address", strNode(loopbackHost))
	setMappingValue(root, "mixed-port", intNode(port))

	for _, key := range []string{
		"port",
		"socks-port",
		"redir-port",
		"tproxy-port",
		"external-controller",
		"external-controller-unix",
		"external-controller-tls",
		"external-ui",
		"external-ui-url",
		"secret",
	} {
		deleteMappingKey(root, key)
	}

	if enableTUN {
		tunNode := getMappingValue(root, "tun")
		if tunNode != nil && tunNode.Kind == yaml.MappingNode {
			setMappingValue(tunNode, "enable", boolNode(true))
		} else {
			defaultTUN, tErr := marshalYAMLNode(map[string]any{
				"enable":                true,
				"stack":                 yamlString("system"),
				"auto-route":            true,
				"auto-detect-interface": true,
				"dns-hijack":            []yamlString{yamlString("any:53")},
			})
			if tErr != nil {
				return nil, tErr
			}
			setMappingValue(root, "tun", defaultTUN)
		}
	} else {
		disabledTUN, tErr := marshalYAMLNode(map[string]any{"enable": false})
		if tErr != nil {
			return nil, tErr
		}
		setMappingValue(root, "tun", disabledTUN)
	}

	return encodeYAMLRoot(root)
}

func decodeRootMapping(raw []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, local("uri_invalid", "config template is invalid YAML")
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, local("uri_invalid", "config template must be a YAML mapping")
	}
	return root, nil
}

func encodeYAMLRoot(root *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalYAMLNode(v any) (*yaml.Node, error) {
	raw, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return nil, local("uri_invalid", "failed to build YAML node")
	}
	return doc.Content[0], nil
}

func getMappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func setMappingValue(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, strNode(key), val)
}

func deleteMappingKey(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func strNode(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

func boolNode(b bool) *yaml.Node {
	val := "false"
	if b {
		val = "true"
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: val}
}

func intNode(n int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: yamlIntStr(n)}
}

func yamlIntStr(n int) string {
	return string(bytes.TrimSpace(mustMarshalInt(n)))
}

func mustMarshalInt(n int) []byte {
	b, _ := yaml.Marshal(n)
	return b
}

func scalarStringValue(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func collectGroupNames(groups *yaml.Node) map[string]struct{} {
	out := make(map[string]struct{})
	for _, g := range groups.Content {
		if name := scalarStringValue(getMappingValue(g, "name")); name != "" {
			out[name] = struct{}{}
		}
	}
	return out
}

func expandPlaceholder(seq *yaml.Node, names []string) bool {
	replaced := false
	next := make([]*yaml.Node, 0, len(seq.Content)+len(names))
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode && item.Value == proxiesPlaceholder {
			replaced = true
			for _, name := range names {
				next = append(next, strNode(name))
			}
			continue
		}
		next = append(next, item)
	}
	if replaced {
		seq.Content = next
	}
	return replaced
}

func populateProxyGroup(group *yaml.Node, names []string, groupNames map[string]struct{}) {
	existing := getMappingValue(group, "proxies")
	var preserved []string
	if existing != nil && existing.Kind == yaml.SequenceNode {
		for _, item := range existing.Content {
			val := scalarStringValue(item)
			if val == "" || val == proxiesPlaceholder {
				continue
			}
			if val == "DIRECT" || val == "REJECT" {
				preserved = append(preserved, val)
				continue
			}
			if _, isGroup := groupNames[val]; isGroup && val != "PROXY" {
				preserved = append(preserved, val)
			}
		}
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	seen := make(map[string]struct{}, len(names)+len(preserved))
	for _, name := range names {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			seq.Content = append(seq.Content, strNode(name))
		}
	}
	for _, p := range preserved {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			seq.Content = append(seq.Content, strNode(p))
		}
	}
	setMappingValue(group, "proxies", seq)
}
