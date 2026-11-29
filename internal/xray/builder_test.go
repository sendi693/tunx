package xray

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
			config.ProtoVLPT: 443,
			config.ProtoXHPT: 8443,
			config.ProtoVWPT: 8080,
		},
	}
	keys := &Keys{PrivateKey: "priv", PublicKey: "pub", ShortID: "12345678", Decryption: "none"}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty config")
	}

	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 3 {
		t.Fatalf("expected 3 inbounds, got %d", len(inbounds))
	}

	// Ensure ws & xhttp do NOT have flow: xtls-rprx-vision
	for _, ib := range inbounds {
		m := ib.(map[string]any)
		tag := m["tag"].(string)
		clients := m["settings"].(map[string]any)["clients"].([]map[string]any)
		if tag == "vless-ws" || tag == "xhttp-reality" {
			if _, hasFlow := clients[0]["flow"]; hasFlow {
				t.Fatalf("inbound %s must not set flow", tag)
			}
		}
	}
}
