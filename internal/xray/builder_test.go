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

	// Ensure ws & xhttp do NOT have flow: xtls-rprx-vision, and REALITY sets minClientVer for Mihomo compatibility.
	for _, ib := range inbounds {
		m := ib.(map[string]any)
		tag := m["tag"].(string)
		clients := m["settings"].(map[string]any)["clients"].([]map[string]any)
		if tag == "vless-ws" || tag == "xhttp-reality" {
			if _, hasFlow := clients[0]["flow"]; hasFlow {
				t.Fatalf("inbound %s must not set flow", tag)
			}
		}
		ss := m["streamSettings"].(map[string]any)
		if ss["security"] == "reality" {
			rs := ss["realitySettings"].(map[string]any)
			if rs["minClientVer"] != "0.0.0" {
				t.Fatalf("inbound %s expected minClientVer=0.0.0, got %v", tag, rs["minClientVer"])
			}
		}
	}

	routing := doc["routing"].(map[string]any)
	rules := routing["rules"].([]any)
	firstRule := rules[0].(map[string]any)
	if firstRule["outboundTag"] != "block" {
		t.Fatalf("expected first routing rule to block loopback/metadata, got %v", firstRule)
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
		ArgoProto:  "vless-ws",
		WarpPolicy: config.ParseWarpPolicy(""),
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 2053,
			config.ProtoVWPT: 2086,
		},
	}
	keys := &Keys{PrivateKey: "priv", PublicKey: "pub", ShortID: "12345678", Decryption: "none"}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	for _, ib := range doc["inbounds"].([]any) {
		m := ib.(map[string]any)
		switch m["tag"] {
		case "vless-ws":
			if m["listen"] != "127.0.0.1" {
				t.Fatalf("expected Argo-backed vless-ws to bind 127.0.0.1, got %v", m["listen"])
			}
		case "reality-vision":
			if m["listen"] != "::" {
				t.Fatalf("expected non-Argo reality-vision to bind ::, got %v", m["listen"])
			}
		}
	}
}
