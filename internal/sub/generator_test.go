package sub

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/singbox"
	"tunx/internal/xray"
)

func TestGenerateAllFormats(t *testing.T) {
	tmp := t.TempDir()
	if _, _, err := core.EnsureSelfSignedCert(tmp); err != nil {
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
		RealitySNI: "apple.com",
		SubEnabled: true,
		SubID:      "secret-sub",
		SubPort:    18080,
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 443,
			config.ProtoHYPT: 8443,
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoHYPT: "hy2-pass",
		},
	}
	xrKeys := &xray.Keys{PublicKey: "pub", ShortID: "12345678", Encryption: "none"}
	sbKeys := &singbox.Keys{}

	summary, err := Generate(cfg, xrKeys, sbKeys, "1.2.3.4")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !strings.Contains(summary, "vless://") || !strings.Contains(summary, "hysteria2://") {
		t.Fatalf("missing expected links in summary:\n%s", summary)
	}
	if !strings.Contains(summary, "pinSHA256=") || !strings.Contains(summary, "pcs=") {
		t.Fatalf("expected certificate pinSHA256/pcs instead of insecure=1:\n%s", summary)
	}
	if strings.Contains(summary, "insecure=1") {
		t.Fatalf("unexpected insecure=1 when cert.crt exists:\n%s", summary)
	}

	subRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "secret-sub", "sub"))
	if err != nil {
		t.Fatalf("read sub: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(subRaw))
	if err != nil {
		t.Fatalf("decode base64 sub: %v", err)
	}
	if !strings.Contains(string(decoded), "vless://") {
		t.Fatalf("decoded sub missing vless link")
	}

	srRaw, err := os.ReadFile(filepath.Join(cfg.SubDir, "secret-sub", "sr"))
	if err != nil {
		t.Fatalf("read sr: %v", err)
	}
	if len(srRaw) == 0 {
		t.Fatal("empty sr subscription")
	}

	clashYAML, err := os.ReadFile(filepath.Join(cfg.SubDir, "secret-sub", "clash.yaml"))
	if err != nil {
		t.Fatalf("read clash.yaml: %v", err)
	}
	if !strings.Contains(string(clashYAML), "GEOIP,CN,DIRECT") {
		t.Fatalf("clash.yaml missing basic CN routing rule")
	}
	if strings.Contains(string(clashYAML), "geodata-mode") || strings.Contains(string(clashYAML), "geo-auto-update") || strings.Contains(string(clashYAML), "GEOSITE,") {
		t.Fatalf("clash.yaml should not require remote geodata download:\n%s", string(clashYAML))
	}

	sbJSON, err := os.ReadFile(filepath.Join(cfg.SubDir, "secret-sub", "singbox.json"))
	if err != nil {
		t.Fatalf("read singbox.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sbJSON, &parsed); err != nil {
		t.Fatalf("invalid singbox.json: %v", err)
	}
	if !strings.Contains(string(sbJSON), "geosite-cn") {
		t.Fatalf("singbox.json missing geosite-cn rule_set")
	}
}
