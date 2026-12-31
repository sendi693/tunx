package sub

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunx/internal/config"

	"gopkg.in/yaml.v3"
)

func TestGenerateSnellV6(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		BaseDir:        tmp,
		SubDir:         filepath.Join(tmp, "sub"),
		UUID:           "11111111-2222-4333-8444-555555555555",
		NamePrefix:     "hk",
		SubEnabled:     true,
		SubID:          "snell-sub",
		SubPort:        18080,
		SnellMode:      "unshaped",
		SnellDNSIPPref: "prefer-ipv4",
		Ports: map[config.ProtoKey]int{
			config.ProtoSNPT: 6160,
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoSNPT: "0123456789abcdef0123456789abcdef",
		},
		Usernames: make(map[config.ProtoKey]string),
	}

	summary, err := Generate(cfg, config.PublicMaterials{}, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	wantLink := "snell://0123456789abcdef0123456789abcdef@1.2.3.4:6160?version=6&mode=unshaped#hk-snell-v6"
	if !strings.Contains(summary, wantLink) {
		t.Fatalf("expected snell link %q in summary:\n%s", wantLink, summary)
	}
	wantSurge := "hk-snell-v6 = snell, 1.2.3.4, 6160, psk=0123456789abcdef0123456789abcdef, version=6, mode=unshaped, reuse=true"
	if !strings.Contains(summary, "=== Surge Proxy ===") || !strings.Contains(summary, wantSurge) {
		t.Fatalf("expected Surge proxy line %q in summary:\n%s", wantSurge, summary)
	}

	subRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "snell-sub", "sub"))
	if err != nil {
		t.Fatalf("read sub: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(subRaw))
	if err != nil {
		t.Fatalf("decode sub: %v", err)
	}
	if !strings.Contains(string(decoded), wantLink) {
		t.Fatalf("expected snell link in base64 sub, got:\n%s", string(decoded))
	}

	clashRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "snell-sub", "clash.yaml"))
	if err != nil {
		t.Fatalf("read clash.yaml: %v", err)
	}
	var parsed clashConfig
	if err := yaml.Unmarshal(clashRaw, &parsed); err != nil {
		t.Fatalf("unmarshal clash.yaml: %v\n%s", err, string(clashRaw))
	}
	if len(parsed.Proxies) != 1 {
		t.Fatalf("expected 1 clash proxy, got %d", len(parsed.Proxies))
	}
	p := parsed.Proxies[0]
	if p.Name != "hk-snell-v6" || p.Type != "snell" || p.Server != "1.2.3.4" || p.Port != 6160 ||
		p.PSK != "0123456789abcdef0123456789abcdef" || p.Version != 6 || p.Mode != "unshaped" ||
		!p.UDP || p.Reuse == nil || !*p.Reuse {
		t.Fatalf("unexpected clash snell proxy: %+v", p)
	}

	sbRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "snell-sub", "singbox.json"))
	if err != nil {
		t.Fatalf("read singbox.json: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal(sbRaw, &sbDoc); err != nil {
		t.Fatalf("unmarshal singbox.json: %v", err)
	}
	if strings.Contains(string(sbRaw), `"type":"snell"`) || strings.Contains(string(sbRaw), `"type": "snell"`) {
		t.Fatalf("singbox.json must not contain unsupported snell outbound:\n%s", string(sbRaw))
	}
}
