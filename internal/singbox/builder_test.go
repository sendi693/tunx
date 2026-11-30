package singbox

import (
	"encoding/json"
	"testing"

	"tunx/internal/config"
)

func TestBuildConfigSpecCompliance(t *testing.T) {
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	cfg := &config.Config{
		UUID:       u,
		RealitySNI: "apple.com",
		WarpPolicy: config.ParseWarpPolicy(""),
		Ports: map[config.ProtoKey]int{
			config.ProtoHYPT: 8443,
			config.ProtoANPT: 9443,
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoHYPT: "hy2-secret-pass",
			config.ProtoANPT: "anytls-secret-pass",
		},
	}
	keys := &Keys{}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")

	if _, hasEndpoints := doc["endpoints"]; hasEndpoints {
		t.Fatal("wireguard endpoint must not be emitted when warp is disabled")
	}
	inbounds := doc["inbounds"].([]any)
	hyUsers := inbounds[0].(map[string]any)["users"].([]map[string]any)
	if hyUsers[0]["password"] != "hy2-secret-pass" {
		t.Fatalf("expected independent hy2 password, got %v", hyUsers[0]["password"])
	}
	route := doc["route"].(map[string]any)
	sniff_rule := route["rules"].([]any)[0].(map[string]any)
	sniff_inbounds, ok := sniff_rule["inbound"].([]string)
	if sniff_rule["action"] != "sniff" || sniff_rule["invert"] != true ||
		!ok || len(sniff_inbounds) != 1 || sniff_inbounds[0] != inbounds[0].(map[string]any)["tag"] {
		t.Fatalf("expected the sniff rule to exclude only the Hysteria2 inbound, got %v", sniff_rule)
	}
	if _, err := json.Marshal(doc); err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(route["rules"].([]any)) != 3 {
		t.Fatal("expected sniff, resolve, and default loopback/metadata reject rules only when hy2_block_private is false")
	}
	loopbackRule := route["rules"].([]any)[2].(map[string]any)
	if loopbackRule["action"] != "reject" {
		t.Fatalf("expected default loopback/metadata reject rule, got %v", loopbackRule)
	}
	cfg.Hy2_block_private = true
	doc = BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	rules := doc["route"].(map[string]any)["rules"].([]any)
	reject_rule := rules[3].(map[string]any)
	if rules[1].(map[string]any)["action"] != "resolve" ||
		reject_rule["action"] != "reject" || reject_rule["inbound"].([]string)[0] != hy2_inbound_tag {
		t.Fatalf("expected private destination rejection after resolution for Hysteria2, got %v", rules)
	}
}

func TestArgoInboundBindsLoopback(t *testing.T) {
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	cfg := &config.Config{
		UUID:       u,
		RealitySNI: "apple.com",
		ArgoProto:  "vmess-ws",
		WarpPolicy: config.ParseWarpPolicy(""),
		Ports: map[config.ProtoKey]int{
			config.ProtoVMPT: 2095,
			config.ProtoHYPT: 8443,
		},
		Passwords: map[config.ProtoKey]string{config.ProtoHYPT: "pw"},
	}
	doc := BuildConfig(cfg, &Keys{}, "/tmp/cert.crt", "/tmp/private.key")
	for _, ib := range doc["inbounds"].([]any) {
		m := ib.(map[string]any)
		switch m["tag"] {
		case "vmess-sb":
			if m["listen"] != "127.0.0.1" {
				t.Fatalf("expected Argo-backed vmess-sb to bind 127.0.0.1, got %v", m["listen"])
			}
		case hy2_inbound_tag:
			if m["listen"] != "::" {
				t.Fatalf("expected non-Argo hy2-sb to bind ::, got %v", m["listen"])
			}
		}
	}
}
