package sub

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuildClashYAMLRoundTrip(t *testing.T) {
	proxies := []clashProxy{
		{
			Name:              "node-vless-reality",
			Type:              "vless",
			Server:            "1.2.3.4",
			Port:              443,
			UUID:              "11111111-2222-3333-4444-555555555555",
			Encryption:        "mlkem768x25519plus.native.0rtt.pub",
			Network:           "tcp",
			TLS:               boolPtr(true),
			UDP:               true,
			Flow:              "xtls-rprx-vision",
			PacketEncoding:    "xudp",
			Servername:        "apple.com",
			ClientFingerprint: "chrome",
			RealityOpts: &clashRealityOpts{
				PublicKey:             "pub-key",
				ShortID:               "12345678",
				SupportX25519MLKEM768: true,
			},
		},
		{
			Name:    "node-vless-ws",
			Type:    "vless",
			Server:  "1.2.3.4",
			Port:    8080,
			UUID:    "11111111-2222-3333-4444-555555555555",
			Network: "ws",
			TLS:     boolPtr(false),
			UDP:     true,
			WSOpts: &clashWSOpts{
				Path:    "/ws-path",
				Headers: map[string]string{"Host": "ws.example.com"},
			},
		},
		{
			Name:           "node-hy2",
			Type:           "hysteria2",
			Server:         "1.2.3.4",
			Port:           8443,
			Ports:          "20000-30000",
			HopInterval:    60,
			Password:       "hy2: #pass",
			SNI:            "custom.example.org",
			Obfs:           "salamander",
			ObfsPassword:   "obfs-secret",
			SkipCertVerify: true,
		},
		{
			Name:    "node-vmess",
			Type:    "vmess",
			Server:  "1.2.3.4",
			Port:    8446,
			UUID:    "11111111-2222-3333-4444-555555555555",
			AlterID: intPtr(0),
			Cipher:  "auto",
			UDP:     true,
			Network: "ws",
			WSOpts:  &clashWSOpts{Path: "/vm"},
		},
		{
			Name:     "node-ss-st",
			Type:     "ss",
			Server:   "1.2.3.4",
			Port:     8450,
			Cipher:   "2022-blake3-aes-128-gcm",
			Password: "ss-key",
			Plugin:   "shadow-tls",
			PluginOpts: &clashShadowTLSOpts{
				Host:     "apple.com",
				Password: "st-password",
				Version:  3,
			},
		},
	}
	names := []string{
		"node-vless-reality",
		"node-vless-ws",
		"node-hy2",
		"node-vmess",
		"node-ss-st",
	}

	raw, err := buildClashYAML(proxies, names)
	if err != nil {
		t.Fatalf("buildClashYAML failed: %v", err)
	}

	// Verify generic YAML validity.
	var generic map[string]any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("yaml.Unmarshal into map failed: %v\n%s", err, string(raw))
	}

	// Verify typed round-trip.
	var parsed clashConfig
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf(
			"yaml.Unmarshal into clashConfig failed: %v\n%s",
			err,
			string(raw),
		)
	}

	if parsed.MixedPort != 7890 || !parsed.AllowLAN || parsed.Mode != "rule" ||
		!parsed.UnifiedDelay || !parsed.TCPConcurrent {
		t.Fatalf("unexpected top-level config: %+v", parsed)
	}
	if !parsed.DNS.Enable || parsed.DNS.EnhancedMode != "fake-ip" ||
		!parsed.DNS.RespectRules {
		t.Fatalf("unexpected DNS config: %+v", parsed.DNS)
	}
	wantNameserver := []string{
		"https://8.8.8.8/dns-query",
		"https://1.1.1.1/dns-query",
	}
	if !reflect.DeepEqual(parsed.DNS.Nameserver, wantNameserver) {
		t.Fatalf("DNS.Nameserver = %v, want %v", parsed.DNS.Nameserver, wantNameserver)
	}
	wantDirectDoH := []string{
		"https://223.5.5.5/dns-query",
		"https://1.12.12.12/dns-query",
	}
	if !reflect.DeepEqual(parsed.DNS.DirectNameserver, wantDirectDoH) ||
		!reflect.DeepEqual(parsed.DNS.ProxyServerNameserver, wantDirectDoH) {
		t.Fatalf(
			"DNS direct/proxy nameservers = (%v, %v), want %v",
			parsed.DNS.DirectNameserver,
			parsed.DNS.ProxyServerNameserver,
			wantDirectDoH,
		)
	}
	if len(parsed.Proxies) != len(proxies) {
		t.Fatalf("got %d proxies, want %d", len(parsed.Proxies), len(proxies))
	}
	if !reflect.DeepEqual(parsed.Proxies, proxies) {
		t.Fatalf(
			"round-trip proxies mismatch:\ngot:  %#v\nwant: %#v",
			parsed.Proxies,
			proxies,
		)
	}
	if len(parsed.ProxyGroups) != 2 {
		t.Fatalf("got %d proxy-groups, want 2", len(parsed.ProxyGroups))
	}
	wantProxyGroup := append([]string{"AUTO"}, names...)
	if !reflect.DeepEqual(parsed.ProxyGroups[0].Proxies, wantProxyGroup) {
		t.Fatalf(
			"PROXY group = %v, want %v",
			parsed.ProxyGroups[0].Proxies,
			wantProxyGroup,
		)
	}
	if !reflect.DeepEqual(parsed.ProxyGroups[1].Proxies, names) {
		t.Fatalf(
			"AUTO group = %v, want %v",
			parsed.ProxyGroups[1].Proxies,
			names,
		)
	}
	if parsed.ProxyGroups[1].Interval != 600 ||
		parsed.ProxyGroups[1].Tolerance != 80 ||
		!parsed.ProxyGroups[1].Lazy {
		t.Fatalf(
			"AUTO group url-test settings = %+v, want interval=600 tolerance=80 lazy=true",
			parsed.ProxyGroups[1],
		)
	}

	// Verify alterId: 0 is present on vmess and omitted on non-vmess.
	rawProxies, ok := generic["proxies"].([]any)
	if !ok || len(rawProxies) != len(proxies) {
		t.Fatalf("unexpected raw proxies: %#v", generic["proxies"])
	}
	if _, hasAlterID := rawProxies[0].(map[string]any)["alterId"]; hasAlterID {
		t.Fatalf("vless proxy should not emit alterId: %#v", rawProxies[0])
	}
	if v, ok := rawProxies[3].(map[string]any)["alterId"]; !ok || v != 0 {
		t.Fatalf("vmess proxy alterId = %#v (ok=%v), want 0", v, ok)
	}
	if v, ok := rawProxies[1].(map[string]any)["tls"]; !ok || v != false {
		t.Fatalf("vless-ws proxy tls = %#v (ok=%v), want false", v, ok)
	}
	if _, hasTLS := rawProxies[4].(map[string]any)["tls"]; hasTLS {
		t.Fatalf("ss proxy should not emit tls: %#v", rawProxies[4])
	}
}

func TestBuildClashYAMLAdversarialInputs(t *testing.T) {
	cases := []struct {
		label      string
		namePrefix string
	}{
		{label: "colon-space", namePrefix: "foo: bar"},
		{label: "space-hash", namePrefix: "foo #comment"},
		{
			label:      "newline-injection",
			namePrefix: "node\n  injected: true\n- name: fake",
		},
		{label: "bool-true", namePrefix: "true"},
		{label: "null-literal", namePrefix: "null"},
		{label: "empty", namePrefix: ""},
		{label: "unicode-emoji", namePrefix: "🇭🇰 香港节点 🚀"},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			name := tc.namePrefix
			if name != "" {
				name += "-vless-reality"
			} else {
				name = "vless-reality"
			}
			// Also test raw NamePrefix itself as a proxy name (e.g. exact "true", "null", "").
			exactName := tc.namePrefix
			proxies := []clashProxy{
				{
					Name:     name,
					Type:     "trojan",
					Server:   "1.2.3.4",
					Port:     443,
					Password: tc.namePrefix,
					SNI:      "example.com",
					UDP:      true,
				},
				{
					Name:     exactName,
					Type:     "ss",
					Server:   "1.2.3.4",
					Port:     8448,
					Cipher:   "2022-blake3-aes-128-gcm",
					Password: "key",
				},
			}
			names := []string{name, exactName}

			raw, err := buildClashYAML(proxies, names)
			if err != nil {
				t.Fatalf("buildClashYAML failed: %v", err)
			}

			var generic map[string]any
			if err := yaml.Unmarshal(raw, &generic); err != nil {
				t.Fatalf(
					"yaml.Unmarshal into map failed: %v\n%s",
					err,
					string(raw),
				)
			}

			var parsed clashConfig
			if err := yaml.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf(
					"yaml.Unmarshal into clashConfig failed: %v\n%s",
					err,
					string(raw),
				)
			}

			if len(parsed.Proxies) != 2 {
				t.Fatalf(
					"got %d proxies, want 2 (possible injection)\n%s",
					len(parsed.Proxies),
					string(raw),
				)
			}
			if parsed.Proxies[0].Name != name {
				t.Fatalf(
					"proxy[0].Name = %q, want %q",
					parsed.Proxies[0].Name,
					name,
				)
			}
			if parsed.Proxies[0].Password != tc.namePrefix {
				t.Fatalf(
					"proxy[0].Password = %q, want %q",
					parsed.Proxies[0].Password,
					tc.namePrefix,
				)
			}
			if parsed.Proxies[1].Name != exactName {
				t.Fatalf(
					"proxy[1].Name = %q, want %q",
					parsed.Proxies[1].Name,
					exactName,
				)
			}

			// Verify exactName is decoded as a YAML string, not bool/nil, in generic map.
			rawProxies := generic["proxies"].([]any)
			p1 := rawProxies[1].(map[string]any)
			if gotName, ok := p1["name"].(string); !ok || gotName != exactName {
				t.Fatalf(
					"generic proxy[1].name = %#v (%T), want string %q",
					p1["name"],
					p1["name"],
					exactName,
				)
			}
			if _, hasInjected := rawProxies[0].(map[string]any)["injected"]; hasInjected {
				t.Fatalf(
					"YAML injection detected in proxy[0]: %#v",
					rawProxies[0],
				)
			}

			// Verify proxy-groups preserve exact names.
			wantGroup := []string{"AUTO", name, exactName}
			if !reflect.DeepEqual(parsed.ProxyGroups[0].Proxies, wantGroup) {
				t.Fatalf(
					"PROXY group = %#v, want %#v",
					parsed.ProxyGroups[0].Proxies,
					wantGroup,
				)
			}
		})
	}
}

func TestBuildClashYAMLEmptyProxies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proxies []clashProxy
		names   []string
	}{
		{name: "nil", proxies: nil, names: nil},
		{name: "empty-slice", proxies: []clashProxy{}, names: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := buildClashYAML(tc.proxies, tc.names)
			if err != nil {
				t.Fatalf("buildClashYAML failed: %v", err)
			}
			var parsed clashConfig
			if err := yaml.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("yaml.Unmarshal failed: %v\n%s", err, string(raw))
			}
			if len(parsed.Proxies) != 0 {
				t.Fatalf("got %d proxies, want 0", len(parsed.Proxies))
			}
			if !reflect.DeepEqual(
				parsed.ProxyGroups[0].Proxies,
				[]string{"AUTO"},
			) {
				t.Fatalf(
					"PROXY group = %v, want [AUTO]",
					parsed.ProxyGroups[0].Proxies,
				)
			}
			if len(parsed.ProxyGroups[1].Proxies) != 0 {
				t.Fatalf(
					"AUTO group = %v, want empty",
					parsed.ProxyGroups[1].Proxies,
				)
			}
		})
	}
}

// TestBuildClashYAMLDomesticDirectSuffixes guards the compact Mihomo DNS
// policy and direct rule-set configuration.
func TestBuildClashYAMLDomesticDirectSuffixes(t *testing.T) {
	raw, err := buildClashYAML(nil, nil)
	if err != nil {
		t.Fatalf("buildClashYAML failed: %v", err)
	}
	var parsed clashConfig
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v\n%s", err, string(raw))
	}

	policies := make(map[string]bool, len(parsed.DNS.NameserverPolicy))
	for _, entry := range parsed.DNS.NameserverPolicy {
		if rest, ok := strings.CutPrefix(entry.Key, "rule-set:"); ok {
			for _, item := range strings.Split(rest, ",") {
				policies["rule-set:"+item] = true
			}
			continue
		}
		for _, item := range strings.Split(entry.Key, ",") {
			policies[item] = true
		}
	}
	rules := make(map[string]bool, len(parsed.Rules))
	for _, r := range parsed.Rules {
		rules[r] = true
	}

	for _, d := range appleDirectDomainSuffixes {
		if policies["+."+d] || rules["DOMAIN-SUFFIX,"+d+",DIRECT"] {
			t.Fatalf("legacy Apple suffix %q still overrides the remote rule sets", d)
		}
	}
	if len(parsed.RuleProviders) != 5 {
		t.Fatalf("got %d rule-providers, want 5", len(parsed.RuleProviders))
	}
	for name, url := range map[string]string{
		"geosite-apple-cn": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple-cn.mrs",
		"geosite-icloud":   "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/icloud.mrs",
		"geosite-cn":       "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
	} {
		provider, ok := parsed.RuleProviders[name]
		if !ok || provider.URL != url || provider.Type != "http" || provider.Behavior != "domain" || provider.Format != "mrs" || provider.Interval != 86400 {
			t.Fatalf("invalid domain rule provider %q: %+v", name, provider)
		}
		if !policies["rule-set:"+name] || !rules["RULE-SET,"+name+",DIRECT"] {
			t.Fatalf("domain rule provider %q missing DNS or direct routing", name)
		}
	}
	for name, tc := range map[string]struct {
		url  string
		rule string
	}{
		"geoip-private": {
			url:  "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs",
			rule: "RULE-SET,geoip-private,DIRECT,no-resolve",
		},
		"geoip-cn": {
			url:  "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
			rule: "RULE-SET,geoip-cn,DIRECT",
		},
	} {
		provider, ok := parsed.RuleProviders[name]
		if !ok || provider.URL != tc.url || provider.Type != "http" || provider.Behavior != "ipcidr" || provider.Format != "mrs" || provider.Interval != 86400 {
			t.Fatalf("invalid ipcidr rule provider %q: %+v", name, provider)
		}
		if !rules[tc.rule] {
			t.Fatalf("missing ipcidr rule %q", tc.rule)
		}
	}
	if !policies["+.cn"] || !policies["+.waveshare.net"] {
		t.Fatalf("missing domestic nameserver-policy entries: %+v", parsed.DNS.NameserverPolicy)
	}
	if !rules["DOMAIN-SUFFIX,cn,DIRECT"] || !rules["DOMAIN-SUFFIX,waveshare.net,DIRECT"] {
		t.Fatalf("missing cn or waveshare.net direct rules: %v", parsed.Rules)
	}
}

func TestBuildClashYAMLDeterministicOrder(t *testing.T) {
	raw1, err := buildClashYAML(nil, nil)
	if err != nil {
		t.Fatalf("buildClashYAML #1 failed: %v", err)
	}
	raw2, err := buildClashYAML(nil, nil)
	if err != nil {
		t.Fatalf("buildClashYAML #2 failed: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("buildClashYAML output is not deterministic")
	}

	var parsed clashConfig
	if err := yaml.Unmarshal(raw1, &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	if len(parsed.DNS.NameserverPolicy) != 2 {
		t.Fatalf("got %d nameserver-policy entries, want 2", len(parsed.DNS.NameserverPolicy))
	}
	if parsed.DNS.NameserverPolicy[0].Key != "+.cn,+.waveshare.net" {
		t.Fatalf(
			"first nameserver-policy key = %q, want +.cn,+.waveshare.net",
			parsed.DNS.NameserverPolicy[0].Key,
		)
	}
}
