package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunx/internal/config"
	"tunx/internal/core"

	"gopkg.in/yaml.v3"
)

func TestTLSFingerprintFormats(t *testing.T) {
	var proxy clashProxy
	applyClashTLS(&proxy, strings.Repeat("01abcdef", 8))
	want := strings.Repeat("01:ab:cd:ef:", 7) + "01:ab:cd:ef"
	if proxy.Fingerprint != want || proxy.SkipCertVerify {
		t.Fatalf("unexpected Clash TLS settings: %+v", proxy)
	}
	pin := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if got := sbTLS("example.org", pin, nil).CertificatePublicKeySHA256; len(got) != 1 || got[0] != pin {
		t.Fatalf("unexpected Sing-box pins: %v", got)
	}
}

func TestGenerateAllFormats(t *testing.T) {
	tmp := t.TempDir()
	if _, _, err := core.EnsureSelfSignedCert(tmp, "custom.example.org"); err != nil {
		t.Fatalf("cert: %v", err)
	}
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}

	cfg := &config.Config{
		BaseDir:    tmp,
		SubDir:     filepath.Join(tmp, "sub"),
		UUID:       u,
		NamePrefix: "my node",
		RealitySNI: "apple.com",
		SubEnabled: true,
		SubID:      "secret-sub",
		SubPort:    18080,
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 443,
			config.ProtoVWST: 2053,
			config.ProtoXUPT: 2083,
			config.ProtoHYPT: 8443,
			config.ProtoTUPT: 8444,
			config.ProtoANPT: 8445,
			config.ProtoVMST: 8446,
			config.ProtoTRPT: 8447,
			config.ProtoSSPT: 8448,
			config.ProtoSOPT: 8449,
			config.ProtoSTPT: 8450,
			config.ProtoMXPT: 8451,
		},
		Usernames: map[config.ProtoKey]string{
			config.ProtoSOPT: "user?/",
			config.ProtoMXPT: "mix?/",
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoHYPT: "hy2 pass/word",
			config.ProtoTUPT: "tuic pass",
			config.ProtoANPT: "any pass",
			config.ProtoTRPT: "trojan pass",
			config.ProtoSOPT: "???pass",
			config.ProtoSTPT: "st pass",
			config.ProtoMXPT: "???mix",
		},
	}
	materials := config.PublicMaterials{
		Xray:         &config.RealityPublic{PublicKey: "pub", ShortID: "12345678"},
		VLESSEncrypt: "none",
		SS2022Key:    "???/+++/===",
	}

	summary, err := Generate(cfg, materials, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !strings.Contains(summary, "vless://") ||
		!strings.Contains(summary, "hysteria2://") {
		t.Fatalf("missing expected links in summary:\n%s", summary)
	}
	if strings.Contains(summary, "www.bing.com") {
		t.Fatalf(
			"unexpected hardcoded www.bing.com when cert has custom.example.org:\n%s",
			summary,
		)
	}
	if !strings.Contains(summary, "vcn=custom.example.org") ||
		!strings.Contains(summary, "sni=custom.example.org") {
		t.Fatalf(
			"expected cert-derived SNI/vcn custom.example.org:\n%s",
			summary,
		)
	}
	if !strings.Contains(summary, "pinSHA256=") ||
		!strings.Contains(summary, "pcs=") {
		t.Fatalf(
			"expected certificate pinSHA256 on hy2 and pcs on xray vless:\n%s",
			summary,
		)
	}
	if !strings.Contains(summary, "/singbox.json\n") ||
		!strings.Contains(summary, "/singbox-proxy.json\n") {
		t.Fatalf(
			"expected both Sing-box subscription URLs in summary:\n%s",
			summary,
		)
	}

	subRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "secret-sub", "sub"))
	if err != nil {
		t.Fatalf("read sub: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(subRaw))
	if err != nil {
		t.Fatalf("decode base64 sub: %v", err)
	}
	allLines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	for _, line := range allLines {
		if strings.HasPrefix(line, "hysteria2://") {
			if strings.Contains(line, "pcs=") {
				t.Fatalf("hysteria2 link should not contain pcs=: %s", line)
			}
			if !strings.Contains(line, "pinSHA256=") {
				t.Fatalf("hysteria2 link should contain pinSHA256=: %s", line)
			}
			if !strings.Contains(line, "/?") {
				t.Fatalf("hysteria2 link should use the spec /? separator: %s", line)
			}
			if !strings.Contains(line, "mport=20000-30000") {
				t.Fatalf(
					"hysteria2 link should include default port-hopping mport=20000-30000: %s",
					line,
				)
			}
		}
		if strings.Contains(strings.ToLower(line), "insecure=1") {
			t.Fatal("link disables certificate verification")
		}
		if strings.HasPrefix(line, "vmess://") {
			rawJSON, err := base64.StdEncoding.DecodeString(
				strings.TrimPrefix(line, "vmess://"),
			)
			if err != nil {
				t.Fatalf("decode vmess: %v", err)
			}
			var vm map[string]any
			if err := json.Unmarshal(rawJSON, &vm); err != nil {
				t.Fatalf("unmarshal vmess: %v", err)
			}
			if vm["sni"] != "custom.example.org" {
				t.Fatalf("vmess sni = %v, want custom.example.org", vm["sni"])
			}
			if vm["allowInsecure"] != nil {
				t.Fatalf(
					"vmess allowInsecure = %v, want omitted",
					vm["allowInsecure"],
				)
			}
		}
		if strings.HasPrefix(line, "ss://") ||
			strings.HasPrefix(line, "socks://") {
			atIdx := strings.Index(line, "@")
			schemeEnd := strings.Index(line, "://") + 3
			userinfo := line[schemeEnd:atIdx]
			if strings.ContainsAny(userinfo, "/+=") {
				t.Fatalf(
					"ss/socks userinfo should use RawURLEncoding without /+=: %s",
					line,
				)
			}
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			frag := line[idx+1:]
			if strings.Contains(frag, "+") {
				t.Fatalf(
					"fragment should use PathEscape (%%20), not QueryEscape (+): %s",
					line,
				)
			}
			if !strings.Contains(frag, "my%20node-") {
				t.Fatalf("expected %%20-escaped prefix in fragment: %s", line)
			}
		}
	}

	srRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "secret-sub", "sr"))
	if err != nil {
		t.Fatalf("read sr: %v", err)
	}
	if len(srRaw) == 0 {
		t.Fatal("empty sr subscription")
	}
	srDecoded, err := base64.StdEncoding.DecodeString(string(srRaw))
	if err != nil {
		t.Fatalf("decode sr: %v", err)
	}
	if strings.Contains(string(srDecoded), "pcs=") {
		t.Fatalf(
			"sr subscription must not contain Xray pcs=:\n%s",
			string(srDecoded),
		)
	}
	if strings.Contains(strings.ToLower(string(srDecoded)), "insecure=1") {
		t.Fatal("sr disables certificate verification")
	}

	clashYAML, err := os.ReadFile(
		filepath.Join(cfg.SubDir, "secret-sub", "clash.yaml"),
	)
	if err != nil {
		t.Fatalf("read clash.yaml: %v", err)
	}
	var parsedClash clashConfig
	if err := yaml.Unmarshal(clashYAML, &parsedClash); err != nil {
		t.Fatalf("invalid clash.yaml: %v\n%s", err, string(clashYAML))
	}
	if strings.Contains(string(clashYAML), "www.bing.com") {
		t.Fatalf(
			"clash.yaml should not hardcode www.bing.com:\n%s",
			string(clashYAML),
		)
	}
	for _, proxy := range parsedClash.Proxies {
		if proxy.SkipCertVerify {
			t.Fatalf("certificate verification disabled for %s", proxy.Name)
		}
	}
	if !parsedClash.DNS.Enable || parsedClash.DNS.EnhancedMode != "fake-ip" ||
		!parsedClash.DNS.RespectRules {
		t.Fatalf(
			"clash.yaml missing TUN-compatible split DNS block:\n%s",
			string(clashYAML),
		)
	}
	if len(parsedClash.DNS.DirectNameserver) == 0 ||
		parsedClash.DNS.DirectNameserver[0] != "https://223.5.5.5/dns-query" {
		t.Fatalf(
			"clash.yaml missing DoH proxy/direct nameserver: %+v",
			parsedClash.DNS.DirectNameserver,
		)
	}
	hasPolicy := func(key string) bool {
		for _, entry := range parsedClash.DNS.NameserverPolicy {
			if rest, ok := strings.CutPrefix(entry.Key, "rule-set:"); ok {
				for _, item := range strings.Split(rest, ",") {
					if "rule-set:"+item == key {
						return true
					}
				}
				continue
			}
			for _, item := range strings.Split(entry.Key, ",") {
				if item == key {
					return true
				}
			}
		}
		return false
	}
	if !hasPolicy("+.cn") ||
		!hasPolicy("rule-set:geosite-cn") ||
		!hasPolicy("rule-set:geosite-apple-cn") ||
		!hasPolicy("rule-set:geosite-icloud") {
		t.Fatalf(
			"clash.yaml missing leak-free nameserver-policy entries: %+v",
			parsedClash.DNS.NameserverPolicy,
		)
	}
	hasRule := func(want string) bool {
		for _, r := range parsedClash.Rules {
			if r == want {
				return true
			}
		}
		return false
	}
	for _, wantRule := range []string{
		"RULE-SET,geoip-private,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,cn,DIRECT",
		"RULE-SET,geosite-cn,DIRECT",
		"RULE-SET,geosite-apple-cn,DIRECT",
		"RULE-SET,geosite-icloud,DIRECT",
		"RULE-SET,geoip-cn,DIRECT",
		"MATCH,PROXY",
	} {
		if !hasRule(wantRule) {
			t.Fatalf("clash.yaml missing rule %q", wantRule)
		}
	}
	if strings.Contains(string(clashYAML), "fallback-filter:") {
		t.Fatalf(
			"clash.yaml should not use domestic-primary fallback-filter that leaks foreign queries:\n%s",
			string(clashYAML),
		)
	}
	if strings.Contains(string(clashYAML), "geodata-mode") ||
		strings.Contains(string(clashYAML), "geo-auto-update") ||
		strings.Contains(string(clashYAML), "GEOSITE,") {
		t.Fatalf(
			"clash.yaml should not require remote geodata download:\n%s",
			string(clashYAML),
		)
	}
	var foundReality, foundHY2 bool
	for _, p := range parsedClash.Proxies {
		if p.Type == "vless" && p.Encryption != "" {
			t.Fatalf(
				"clash.yaml should omit encryption when VLESS encryption is disabled: %+v",
				p,
			)
		}
		if p.RealityOpts != nil {
			foundReality = true
			if !p.RealityOpts.SupportX25519MLKEM768 {
				t.Fatalf(
					"clash.yaml missing support-x25519mlkem768 for Xray 26.9.8+ Reality: %+v",
					p,
				)
			}
		}
		if p.Type == "hysteria2" {
			foundHY2 = true
			if p.Ports != "20000-30000" || p.HopInterval != 60 {
				t.Fatalf(
					"clash.yaml hy2 ports=%q hop-interval=%d, want 20000-30000 / 60",
					p.Ports,
					p.HopInterval,
				)
			}
		}
	}
	if !foundReality || !foundHY2 {
		t.Fatalf(
			"clash.yaml missing expected proxies (reality=%v, hy2=%v)",
			foundReality,
			foundHY2,
		)
	}

	sbJSON, err := os.ReadFile(
		filepath.Join(cfg.SubDir, "secret-sub", "singbox.json"),
	)
	if err != nil {
		t.Fatalf("read singbox.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sbJSON, &parsed); err != nil {
		t.Fatalf("invalid singbox.json: %v", err)
	}
	if strings.Contains(string(sbJSON), "www.bing.com") {
		t.Fatalf(
			"singbox.json should not hardcode www.bing.com:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), "geosite-cn") {
		t.Fatalf("singbox.json missing geosite-cn rule_set")
	}
	if strings.Contains(string(sbJSON), `"download_detour"`) {
		t.Fatalf(
			"singbox.json should not use deprecated download_detour:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"http_clients"`) ||
		!strings.Contains(string(sbJSON), `"http_client"`) {
		t.Fatalf(
			"singbox.json should configure http_clients and rule_set http_client:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"dns-local"`) ||
		!strings.Contains(string(sbJSON), `"dns-direct"`) ||
		!strings.Contains(string(sbJSON), `"dns-remote"`) ||
		!strings.Contains(string(sbJSON), `"default_domain_resolver": "dns-local"`) ||
		!strings.Contains(string(sbJSON), `"hijack-dns"`) {
		t.Fatalf("singbox.json missing split DNS config:\n%s", string(sbJSON))
	}
	if !strings.Contains(string(sbJSON), `"type": "https"`) {
		t.Fatalf(
			"singbox.json dns-direct should use https DoH:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"chatgpt.com"`) ||
		!strings.Contains(string(sbJSON), `"claude.ai"`) {
		t.Fatalf(
			"singbox.json missing ChatGPT/Claude proxy rules:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"geosite-apple-cn"`) ||
		!strings.Contains(string(sbJSON), `"geosite-icloud"`) ||
		!strings.Contains(string(sbJSON), `"apple.com"`) ||
		!strings.Contains(string(sbJSON), `"icloud.com"`) {
		t.Fatalf("singbox.json missing Apple direct rules:\n%s", string(sbJSON))
	}
	if !strings.Contains(string(sbJSON), `"douyin.com"`) ||
		!strings.Contains(string(sbJSON), `"douyinvod.com"`) ||
		!strings.Contains(string(sbJSON), `"snssdk.com"`) {
		t.Fatalf(
			"singbox.json missing Douyin domestic direct rules:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"deepseek.com"`) {
		t.Fatalf(
			"singbox.json missing DeepSeek domestic direct rules:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"experimental"`) ||
		!strings.Contains(string(sbJSON), `"cache_file"`) {
		t.Fatalf(
			"singbox.json should cache remote rule-sets via experimental.cache_file:\n%s",
			string(sbJSON),
		)
	}

	var sbTun map[string]any
	for _, rawIn := range parsed["inbounds"].([]any) {
		in, _ := rawIn.(map[string]any)
		if in["type"] == "tun" && in["tag"] == "tun-in" {
			sbTun = in
			break
		}
	}
	if sbTun == nil {
		t.Fatalf("singbox.json missing tun-in inbound:\n%s", string(sbJSON))
	}
	if len(parsed["inbounds"].([]any)) != 1 {
		t.Fatalf(
			"singbox.json should only contain the tun inbound:\n%s",
			string(sbJSON),
		)
	}
	if sbTun["auto_route"] != true || sbTun["strict_route"] != true {
		t.Fatalf(
			"singbox.json tun-in should enable auto_route and strict_route: %#v",
			sbTun,
		)
	}
	if addrs, _ := sbTun["address"].([]any); len(addrs) == 0 {
		t.Fatalf("singbox.json tun-in missing address: %#v", sbTun)
	}

	sbProxyJSON, err := os.ReadFile(
		filepath.Join(cfg.SubDir, "secret-sub", "singbox-proxy.json"),
	)
	if err != nil {
		t.Fatalf("read singbox-proxy.json: %v", err)
	}
	var parsedProxy map[string]any
	if err := json.Unmarshal(sbProxyJSON, &parsedProxy); err != nil {
		t.Fatalf("invalid singbox-proxy.json: %v", err)
	}
	proxyInbounds, _ := parsedProxy["inbounds"].([]any)
	if len(proxyInbounds) != 1 {
		t.Fatalf(
			"singbox-proxy.json should only contain the mixed inbound:\n%s",
			string(sbProxyJSON),
		)
	}
	mixedIn, _ := proxyInbounds[0].(map[string]any)
	if mixedIn["type"] != "mixed" || mixedIn["tag"] != "mixed-in" ||
		mixedIn["listen"] != "127.0.0.1" || mixedIn["listen_port"] != float64(2080) {
		t.Fatalf("singbox-proxy.json mixed inbound unexpected: %#v", mixedIn)
	}
	if strings.Contains(string(sbProxyJSON), `"tun-in"`) {
		t.Fatalf(
			"singbox-proxy.json must not contain a tun inbound:\n%s",
			string(sbProxyJSON),
		)
	}
	if !strings.Contains(string(sbProxyJSON), `"geosite-cn"`) {
		t.Fatalf(
			"singbox-proxy.json missing shared routing config:\n%s",
			string(sbProxyJSON),
		)
	}

	for _, rawOut := range parsed["outbounds"].([]any) {
		ob := rawOut.(map[string]any)
		obType, _ := ob["type"].(string)
		if obType == "hysteria2" {
			ports, ok := ob["server_ports"].([]any)
			if !ok || len(ports) != 1 || ports[0] != "20000:30000" {
				t.Fatalf(
					"hy2 server_ports = %#v, want [20000:30000]",
					ob["server_ports"],
				)
			}
			if ob["hop_interval"] != "60s" {
				t.Fatalf("hy2 hop_interval = %v, want 60s", ob["hop_interval"])
			}
			if _, hasSinglePort := ob["server_port"]; hasSinglePort {
				t.Fatalf(
					"hy2 should omit server_port when server_ports is set: %#v",
					ob,
				)
			}
		}
		if obType == "vmess" || obType == "trojan" {
			tlsObj, ok := ob["tls"].(map[string]any)
			if !ok {
				t.Fatalf("%s outbound missing tls object", obType)
			}
			if tlsObj["server_name"] != "custom.example.org" {
				t.Fatalf(
					"%s tls.server_name = %v, want custom.example.org",
					obType,
					tlsObj["server_name"],
				)
			}
			if _, hasPin := tlsObj["certificate_public_key_sha256"]; !hasPin {
				t.Fatalf("%s tls missing certificate_public_key_sha256", obType)
			}
			if _, hasInsecure := tlsObj["insecure"]; hasInsecure {
				t.Fatalf(
					"%s tls should not set insecure when cert.crt exists",
					obType,
				)
			}
		}
	}
}

func TestCertSNIFallback(t *testing.T) {

	if got := CertificateServerName(nil, "fallback.example.net"); got != "fallback.example.net" {
		t.Fatalf("got %q, want fallback.example.net", got)
	}
	if got := CertificateServerName(nil, ""); got != "www.bing.com" {
		t.Fatalf("got %q, want www.bing.com", got)
	}
}

func TestGenerateHY2PortHoppingOptOut(t *testing.T) {
	tmp := t.TempDir()
	if _, _, err := core.EnsureSelfSignedCert(tmp, "example.org"); err != nil {
		t.Fatal(err)
	}
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	cfg := &config.Config{
		BaseDir:    tmp,
		SubDir:     filepath.Join(tmp, "sub"),
		UUID:       u,
		RealitySNI: "example.org",
		SubEnabled: true,
		SubID:      "optout",
		SubPort:    18080,
		HYJumpPort: "off",
		Ports:      map[config.ProtoKey]int{config.ProtoHYPT: 8443},
		Passwords:  map[config.ProtoKey]string{config.ProtoHYPT: "pw"},
	}
	summary, err := Generate(cfg, config.PublicMaterials{}, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if strings.Contains(summary, "mport=") {
		t.Fatalf("expected no mport= when HYJumpPort=off:\n%s", summary)
	}
	sbJSON, err := os.ReadFile(
		filepath.Join(cfg.SubDir, "optout", "singbox.json"),
	)
	if err != nil {
		t.Fatalf("read singbox.json: %v", err)
	}
	if strings.Contains(string(sbJSON), `"server_ports"`) ||
		strings.Contains(string(sbJSON), `"hop_interval"`) {
		t.Fatalf(
			"expected single server_port without port hopping when HYJumpPort=off:\n%s",
			string(sbJSON),
		)
	}
	if !strings.Contains(string(sbJSON), `"server_port": 8443`) {
		t.Fatalf(
			"expected server_port 8443 when HYJumpPort=off:\n%s",
			string(sbJSON),
		)
	}
}

func TestGenerateArgoNodes(t *testing.T) {
	tmp := t.TempDir()
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	cfg := &config.Config{
		BaseDir:    tmp,
		SubDir:     filepath.Join(tmp, "sub"),
		UUID:       u,
		RealitySNI: "example.org",
		SubEnabled: true,
		SubID:      "argo-sub",
		SubPort:    18080,
		ArgoProto:  "vless-ws",
		ArgoDomain: "ws.example.com",
		CFIPs:      []string{"104.16.1.1", "visa.com"},
		Ports:      map[config.ProtoKey]int{config.ProtoVWPT: 2086},
	}
	summary, err := Generate(
		cfg,
		config.PublicMaterials{VLESSEncrypt: "none"},
		"1.2.3.4",
	)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !strings.Contains(summary, "@104.16.1.1:443?") ||
		!strings.Contains(summary, "@visa.com:443?") {
		t.Fatalf("missing Argo CFIP 443 links in summary:\n%s", summary)
	}
	if !strings.Contains(summary, "security=tls&sni=ws.example.com") ||
		!strings.Contains(summary, "host=ws.example.com") {
		t.Fatalf("missing Argo TLS/SNI/Host params:\n%s", summary)
	}
	if strings.Contains(summary, "1.2.3.4:2086") {
		t.Fatalf(
			"plaintext direct vless-ws node should not be exported when Argo handles it:\n%s",
			summary,
		)
	}

	srRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "argo-sub", "sr"))
	if err != nil {
		t.Fatalf("read argo sr: %v", err)
	}
	srDecoded, err := base64.StdEncoding.DecodeString(string(srRaw))
	if err != nil {
		t.Fatalf("decode argo sr: %v", err)
	}
	srLines := strings.Split(strings.TrimSpace(string(srDecoded)), "\n")
	if len(srLines) != 2 {
		t.Fatalf("expected 2 argo sr lines, got %d:\n%s", len(srLines), string(srDecoded))
	}
	for _, line := range srLines {
		rest, ok := strings.CutPrefix(line, "vless://")
		if !ok {
			t.Fatalf("argo sr line is not vless://: %s", line)
		}
		auth, _, _ := strings.Cut(rest, "?")
		if strings.Contains(auth, "@") {
			t.Fatalf("argo sr line should use Shadowrocket base64 authority: %s", line)
		}
		rawAuthority, err := base64.StdEncoding.DecodeString(auth)
		if err != nil {
			t.Fatalf("decode Shadowrocket authority %q: %v", auth, err)
		}
		if !strings.HasPrefix(string(rawAuthority), "auto:"+u+"@") {
			t.Fatalf("unexpected Shadowrocket authority: %q", string(rawAuthority))
		}
		for _, want := range []string{
			"obfs=websocket",
			"obfsParam=ws.example.com",
			"peer=ws.example.com",
			"path=%2F" + u + "-vw",
			"tls=1",
		} {
			if !strings.Contains(line, want) {
				t.Fatalf("argo sr line missing %q:\n%s", want, line)
			}
		}
	}

	clashYAML, err := os.ReadFile(
		filepath.Join(cfg.SubDir, "argo-sub", "clash.yaml"),
	)
	if err != nil {
		t.Fatalf("read clash.yaml: %v", err)
	}
	var parsedArgoClash clashConfig
	if err := yaml.Unmarshal(clashYAML, &parsedArgoClash); err != nil {
		t.Fatalf("invalid argo clash.yaml: %v\n%s", err, string(clashYAML))
	}
	if len(parsedArgoClash.Proxies) != 2 {
		t.Fatalf(
			"got %d argo clash proxies, want 2",
			len(parsedArgoClash.Proxies),
		)
	}
	for _, p := range parsedArgoClash.Proxies {
		if p.Port == 2086 {
			t.Fatalf(
				"clash.yaml should not export plaintext port 2086 when Argo handles vless-ws: %+v",
				p,
			)
		}
		if p.Port != 443 || p.Servername != "ws.example.com" ||
			p.WSOpts == nil ||
			p.WSOpts.Headers["Host"] != "ws.example.com" {
			t.Fatalf("clash.yaml missing Argo TLS/Host config: %+v", p)
		}
	}

	sbJSON, err := os.ReadFile(
		filepath.Join(cfg.SubDir, "argo-sub", "singbox.json"),
	)
	if err != nil {
		t.Fatalf("read singbox.json: %v", err)
	}
	if !strings.Contains(string(sbJSON), `"server_port": 443`) ||
		!strings.Contains(string(sbJSON), `"server_name": "ws.example.com"`) {
		t.Fatalf("singbox.json missing Argo TLS outbound:\n%s", string(sbJSON))
	}
}

func TestGenerateProtocolAliasesNoHostname(t *testing.T) {
	tmp := t.TempDir()
	if _, _, err := core.EnsureSelfSignedCert(tmp, "example.org"); err != nil {
		t.Fatal(err)
	}
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	hostname, _ := os.Hostname()
	cfg := &config.Config{
		BaseDir:    tmp,
		SubDir:     filepath.Join(tmp, "sub"),
		UUID:       u,
		RealitySNI: "example.org",
		SubEnabled: true,
		SubID:      "alias-sub",
		SubPort:    18080,
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 443,
			config.ProtoHYPT: 8443,
			config.ProtoARPT: 11443,
			config.ProtoTRPT: 7443,
			config.ProtoSTPT: 12442,
			config.ProtoMXPT: 1081,
			config.ProtoHTPT: 8080,
		},
	}
	materials := config.PublicMaterials{
		Xray:         &config.RealityPublic{PublicKey: "pub", ShortID: "12345678"},
		VLESSEncrypt: "none",
		Singbox:      &config.RealityPublic{PublicKey: "sbpub", ShortID: "87654321"},
		SS2022Key:    "test-ss2022-key",
	}

	summary, err := Generate(cfg, materials, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	if hostname != "" && strings.Contains(summary, hostname) {
		t.Fatalf(
			"generated links must not contain OS hostname %q:\n%s",
			hostname,
			summary,
		)
	}

	expectedFragments := []string{
		"#vless-reality\n",
		"#hysteria2\n",
		"#anytls-reality\n",
		"#trojan-tls\n",
		"#ss2022-shadowtls\n",
		"#mixed-socks5\n",
		"#https\n",
	}
	for _, want := range expectedFragments {
		if !strings.Contains(summary, want) {
			t.Fatalf("expected fragment %q in summary:\n%s", want, summary)
		}
	}
}

func TestTLSRequiresCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{BaseDir: dir, Ports: map[config.ProtoKey]int{config.ProtoHYPT: 443}}
	for _, bad := range []string{"", "not a certificate"} {
		if bad != "" {
			if err := os.WriteFile(filepath.Join(dir, "cert.crt"), []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Generate(cfg, config.PublicMaterials{}, "192.0.2.1"); err == nil || !strings.Contains(err.Error(), "generate TLS subscription") {
			t.Fatalf("expected certificate error, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "jh.txt")); !os.IsNotExist(err) {
			t.Fatal("unexpected subscription file")
		}
	}
}

func TestVLESSEncryptionSkipsUnsupportedSingboxOutbound(t *testing.T) {
	tmp := t.TempDir()
	if _, _, err := core.EnsureSelfSignedCert(tmp, "example.org"); err != nil {
		t.Fatal(err)
	}
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		BaseDir:    tmp,
		SubDir:     filepath.Join(tmp, "sub"),
		UUID:       u,
		RealitySNI: "example.org",
		SubEnabled: true,
		SubID:      "enc-sub",
		SubPort:    18080,
		Ports:      map[config.ProtoKey]int{config.ProtoVLPT: 443},
	}
	enc := "mlkem768x25519plus.native.0rtt.clientkey"
	summary, err := Generate(cfg, config.PublicMaterials{
		Xray:         &config.RealityPublic{PublicKey: "pub", ShortID: "12345678"},
		VLESSEncrypt: enc,
	}, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(summary, "encryption="+url.QueryEscape(enc)) {
		t.Fatalf("raw VLESS link missing encryption parameter:\n%s", summary)
	}
	sbJSON, err := os.ReadFile(filepath.Join(cfg.SubDir, "enc-sub", "singbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sbJSON), `"type": "vless"`) {
		t.Fatalf("sing-box profile must omit VLESS Encryption nodes:\n%s", string(sbJSON))
	}
	clashYAML, err := os.ReadFile(filepath.Join(cfg.SubDir, "enc-sub", "clash.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(clashYAML), "encryption: "+enc) {
		t.Fatalf("clash profile missing VLESS encryption:\n%s", string(clashYAML))
	}
}

func TestGenerateRejectsSubIDPathTraversal(t *testing.T) {
	tmp := t.TempDir()
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", ".", "..", "../escaped", "a/b", "a\\b", "bad\nid", "bad\x00id"} {
		cfg := &config.Config{
			BaseDir:    tmp,
			SubDir:     filepath.Join(tmp, "sub"),
			UUID:       u,
			RealitySNI: "example.org",
			SubEnabled: true,
			SubID:      bad,
			SubPort:    18080,
			Ports:      map[config.ProtoKey]int{config.ProtoVLPT: 443},
		}
		if _, err := Generate(cfg, config.PublicMaterials{
			Xray:         &config.RealityPublic{PublicKey: "pub", ShortID: "12345678"},
			VLESSEncrypt: "none",
		}, "1.2.3.4"); err == nil {
			t.Fatalf("expected Generate to reject SubID %q", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "escaped")); !os.IsNotExist(err) {
		t.Fatalf("path traversal created directory outside SubDir: %v", err)
	}
}

func TestGenerateArgoVLESSWSSkipsSingboxWhenVLESSEnc(t *testing.T) {
	tmp := t.TempDir()
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	enc := "mlkem768x25519plus.native.0rtt.clientkey"
	cfg := &config.Config{
		BaseDir:    tmp,
		SubDir:     filepath.Join(tmp, "sub"),
		UUID:       u,
		RealitySNI: "example.org",
		SubEnabled: true,
		SubID:      "argo-enc",
		SubPort:    18080,
		VLESSEnc:   true,
		ArgoProto:  "vwpt",
		ArgoDomain: "ws.example.com",
		CFIPs:      []string{"104.16.1.1"},
		Ports:      map[config.ProtoKey]int{config.ProtoVWPT: 2086},
	}
	summary, err := Generate(cfg, config.PublicMaterials{VLESSEncrypt: enc}, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !strings.Contains(summary, "encryption="+url.QueryEscape(enc)) {
		t.Fatalf("Argo VLESS-WS link missing encryption:\n%s", summary)
	}
	clashYAML, err := os.ReadFile(filepath.Join(cfg.SubDir, "argo-enc", "clash.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(clashYAML), "encryption: "+enc) {
		t.Fatalf("Argo VLESS-WS Clash profile missing encryption:\n%s", string(clashYAML))
	}
	for _, name := range []string{"singbox.json", "singbox-proxy.json"} {
		sbJSON, err := os.ReadFile(filepath.Join(cfg.SubDir, "argo-enc", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(sbJSON), `"type": "vless"`) {
			t.Fatalf("%s must omit Argo VLESS-WS outbound when VLESSEnc is enabled:\n%s", name, string(sbJSON))
		}
	}
}
