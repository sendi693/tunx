package xray

import (
	"encoding/json"
	"strings"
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
	keys := &Keys{
		PrivateKey: "priv",
		PublicKey:  "pub",
		ShortID:    "12345678",
		Decryption: "none",
	}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty config")
	}

	if doc.Log == nil || doc.Log.LogLevel != "warning" {
		t.Fatalf("expected log.loglevel=warning, got %+v", doc.Log)
	}
	if len(doc.Inbounds) != 3 {
		t.Fatalf("expected 3 inbounds, got %d", len(doc.Inbounds))
	}

	// Ensure ws & xhttp do NOT have flow: xtls-rprx-vision, and REALITY sets minClientVer for Mihomo compatibility.
	for _, ib := range doc.Inbounds {
		if ib.Settings == nil || len(ib.Settings.Clients) != 1 {
			t.Fatalf(
				"inbound %s expected 1 client, got %+v",
				ib.Tag,
				ib.Settings,
			)
		}
		client := ib.Settings.Clients[0]
		switch ib.Tag {
		case "reality-vision":
			if client.Flow != "xtls-rprx-vision" {
				t.Fatalf(
					"inbound %s expected flow=xtls-rprx-vision, got %q",
					ib.Tag,
					client.Flow,
				)
			}
		case "vless-ws", "xhttp-reality":
			if client.Flow != "" {
				t.Fatalf(
					"inbound %s must not set flow, got %q",
					ib.Tag,
					client.Flow,
				)
			}
		}

		if ib.StreamSettings == nil {
			t.Fatalf("inbound %s missing streamSettings", ib.Tag)
		}
		if ib.StreamSettings.Security == "reality" {
			rs := ib.StreamSettings.RealitySettings
			if rs == nil {
				t.Fatalf("inbound %s missing realitySettings", ib.Tag)
			}
			if rs.MinClientVer != "0.0.0" {
				t.Fatalf(
					"inbound %s expected minClientVer=0.0.0, got %q",
					ib.Tag,
					rs.MinClientVer,
				)
			}
			if rs.Target != "apple.com:443" {
				t.Fatalf(
					"inbound %s expected target=apple.com:443, got %q",
					ib.Tag,
					rs.Target,
				)
			}
			if rs.LimitFallbackUpload == nil ||
				rs.LimitFallbackUpload.BytesPerSec != 65536 {
				t.Fatalf(
					"inbound %s unexpected limitFallbackUpload: %+v",
					ib.Tag,
					rs.LimitFallbackUpload,
				)
			}
			if rs.LimitFallbackDownload == nil ||
				rs.LimitFallbackDownload.BurstBytesPerSec != 131072 {
				t.Fatalf(
					"inbound %s unexpected limitFallbackDownload: %+v",
					ib.Tag,
					rs.LimitFallbackDownload,
				)
			}
		}
	}

	if doc.Routing == nil || len(doc.Routing.Rules) < 2 {
		t.Fatalf("expected at least 2 routing rules, got %+v", doc.Routing)
	}
	if doc.Routing.Rules[0].OutboundTag != "block" {
		t.Fatalf(
			"expected first routing rule to block loopback/metadata, got %+v",
			doc.Routing.Rules[0],
		)
	}
	if doc.Routing.Rules[len(doc.Routing.Rules)-1].OutboundTag != "direct" {
		t.Fatalf(
			"expected last routing rule to route direct, got %+v",
			doc.Routing.Rules[len(doc.Routing.Rules)-1],
		)
	}

	// Verify JSON schema semantics (explicit false/zero fields preserved, empty optional fields omitted).
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal json failed: %v", err)
	}
	rawInbounds := decoded["inbounds"].([]any)
	for _, item := range rawInbounds {
		m := item.(map[string]any)
		tag := m["tag"].(string)
		sniff := m["sniffing"].(map[string]any)
		if v, ok := sniff["metadataOnly"]; !ok || v != false {
			t.Fatalf(
				"inbound %s expected explicit sniffing.metadataOnly=false in JSON, got %v (present=%v)",
				tag,
				v,
				ok,
			)
		}
		clients := m["settings"].(map[string]any)["clients"].([]any)
		firstClient := clients[0].(map[string]any)
		if tag == "vless-ws" || tag == "xhttp-reality" {
			if _, hasFlow := firstClient["flow"]; hasFlow {
				t.Fatalf("inbound %s must omit flow in JSON", tag)
			}
		}
		ss := m["streamSettings"].(map[string]any)
		if ss["security"] == "reality" {
			rs := ss["realitySettings"].(map[string]any)
			up := rs["limitFallbackUpload"].(map[string]any)
			if v, ok := up["afterBytes"]; !ok || v != float64(0) {
				t.Fatalf(
					"inbound %s expected explicit afterBytes=0 in JSON, got %v (present=%v)",
					tag,
					v,
					ok,
				)
			}
		}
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
	keys := &Keys{
		PrivateKey: "priv",
		PublicKey:  "pub",
		ShortID:    "12345678",
		Decryption: "none",
	}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	for _, ib := range doc.Inbounds {
		switch ib.Tag {
		case "vless-ws":
			if ib.Listen != "127.0.0.1" {
				t.Fatalf(
					"expected Argo-backed vless-ws to bind 127.0.0.1, got %q",
					ib.Listen,
				)
			}
		case "reality-vision":
			if ib.Listen != "::" {
				t.Fatalf(
					"expected non-Argo reality-vision to bind ::, got %q",
					ib.Listen,
				)
			}
		}
	}
}

func TestBuildConfigAllProtocolsAndWarp(t *testing.T) {
	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate uuid: %v", err)
	}
	cfg := &config.Config{
		UUID:       u,
		RealitySNI: "www.apple.com",
		WarpPolicy: config.ParseWarpPolicy("x4"),
		WarpPriv:   "wg-priv-key",
		WarpV6:     "2606:4700:110::1",
		WarpRes:    []int{1, 2, 3},
		Passwords: map[config.ProtoKey]string{
			config.ProtoTRRP: "trojan-secret",
		},
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 10001,
			config.ProtoXHPT: 10002,
			config.ProtoVXPT: 10003,
			config.ProtoVWPT: 10004,
			config.ProtoXUPT: 10005,
			config.ProtoXCPT: 10006,
			config.ProtoVWST: 10007,
			config.ProtoVGRT: 10008,
			config.ProtoVHPT: 10009,
			config.ProtoTRRP: 10010,
		},
	}
	keys := &Keys{
		PrivateKey: "priv",
		PublicKey:  "pub",
		ShortID:    "abcdef01",
		Decryption: "none",
	}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")

	if len(doc.Inbounds) != 10 {
		t.Fatalf("expected 10 inbounds, got %d", len(doc.Inbounds))
	}
	if len(doc.Outbounds) != 4 {
		t.Fatalf(
			"expected 4 outbounds with WARP enabled, got %d",
			len(doc.Outbounds),
		)
	}
	if len(doc.Routing.Rules) != 3 {
		t.Fatalf(
			"expected 3 routing rules with WARP enabled, got %d",
			len(doc.Routing.Rules),
		)
	}
	if doc.Routing.Rules[1].OutboundTag != "warp-out" {
		t.Fatalf(
			"expected second routing rule to target warp-out, got %+v",
			doc.Routing.Rules[1],
		)
	}

	// Verify Trojan inbound omits decryption and uses password.
	var trojan *Inbound
	for i := range doc.Inbounds {
		if doc.Inbounds[i].Tag == "trojan-reality" {
			trojan = &doc.Inbounds[i]
			break
		}
	}
	if trojan == nil {
		t.Fatal("missing trojan-reality inbound")
	}
	if trojan.Settings.Decryption != "" {
		t.Fatalf(
			"trojan inbound must not set decryption, got %q",
			trojan.Settings.Decryption,
		)
	}
	if trojan.Settings.Clients[0].Password != "trojan-secret" {
		t.Fatalf(
			"expected trojan password=trojan-secret, got %q",
			trojan.Settings.Clients[0].Password,
		)
	}

	// Round-trip marshal and unmarshal into Config to verify JSON tags match struct fields cleanly.
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var roundTrip Config
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("unmarshal round-trip failed: %v", err)
	}
	if len(roundTrip.Inbounds) != 10 || len(roundTrip.Outbounds) != 4 ||
		len(roundTrip.Routing.Rules) != 3 {
		t.Fatalf(
			"round-trip counts mismatch: inbounds=%d outbounds=%d rules=%d",
			len(
				roundTrip.Inbounds,
			),
			len(roundTrip.Outbounds),
			len(roundTrip.Routing.Rules),
		)
	}
}

func TestBuildConfigPrivateBlockAndRawTransport(t *testing.T) {
	cfg := &config.Config{
		UUID:         "11111111-1111-4111-8111-111111111111",
		RealitySNI:   "example.com",
		BlockPrivate: true,
		WarpPolicy:   config.ParseWarpPolicy(""),
		Ports:        map[config.ProtoKey]int{config.ProtoVLPT: 443},
	}
	keys := &Keys{PrivateKey: "priv", PublicKey: "pub", ShortID: "12345678", Decryption: "none"}
	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	if doc.Inbounds[0].StreamSettings.Network != "raw" {
		t.Fatalf("network = %q, want raw", doc.Inbounds[0].StreamSettings.Network)
	}
	blocked := strings.Join(doc.Routing.Rules[0].IP, ",")
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"} {
		if !strings.Contains(blocked, cidr) {
			t.Fatalf("missing private CIDR %s in %q", cidr, blocked)
		}
	}
	cfg.BlockPrivate = false
	doc = BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	if strings.Contains(strings.Join(doc.Routing.Rules[0].IP, ","), "10.0.0.0/8") {
		t.Fatal("private CIDRs emitted when BlockPrivate is false")
	}
}
