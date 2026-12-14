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

	if len(doc.Endpoints) != 0 {
		t.Fatal("wireguard endpoint must not be emitted when warp is disabled")
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0].Type != "anytls" {
		t.Fatal("Hysteria2 must not bind a sing-box listener")
	}
	if doc.Route == nil || len(doc.Route.Rules) != 3 {
		t.Fatalf(
			"expected sniff, resolve, and default loopback/metadata reject rules only when hy2_block_private is false, got %+v",
			doc.Route,
		)
	}
	sniffRule := doc.Route.Rules[0]
	if sniffRule.Action != "sniff" || sniffRule.Invert {
		t.Fatal("unexpected sniff rule")
	}
	loopbackRule := doc.Route.Rules[2]
	if loopbackRule.Action != "reject" {
		t.Fatalf(
			"expected default loopback/metadata reject rule, got %+v",
			loopbackRule,
		)
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if _, hasEndpoints := obj["endpoints"]; hasEndpoints {
		t.Fatal("json output must omit endpoints when warp is disabled")
	}
	logObj := obj["log"].(map[string]any)
	if v, ok := logObj["disabled"].(bool); !ok || v {
		t.Fatalf("expected log.disabled=false in json, got %+v", logObj)
	}
	rawInbounds := obj["inbounds"].([]any)
	rawAN := rawInbounds[0].(map[string]any)
	if _, ok := rawAN["ignore_client_bandwidth"]; ok {
		t.Fatal("unexpected HY2 options")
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
	for _, ib := range doc.Inbounds {
		switch ib.Tag {
		case "vmess-sb":
			if ib.Listen != "127.0.0.1" {
				t.Fatalf(
					"expected Argo-backed vmess-sb to bind 127.0.0.1, got %v",
					ib.Listen,
				)
			}
			if len(ib.Users) != 1 || ib.Users[0].AlterID == nil ||
				*ib.Users[0].AlterID != 0 {
				t.Fatalf("expected vmess user alterId=0, got %+v", ib.Users)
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
		HY2Obfs:    "obfs-secret",
		WarpPolicy: config.ParseWarpPolicy("s"),
		WarpPriv:   "warp-private-key",
		WarpV6:     "2606:4700:110:8a36:df92:102a:9602:fa18",
		WarpRes:    []int{1, 2, 3},
		Ports: map[config.ProtoKey]int{
			config.ProtoVMPT: 10001,
			config.ProtoHYPT: 10002,
			config.ProtoTUPT: 10003,
			config.ProtoANPT: 10004,
			config.ProtoARPT: 10005,
			config.ProtoNVPT: 10006,
			config.ProtoSSPT: 10007,
			config.ProtoSOPT: 10008,
			config.ProtoVMST: 10009,
			config.ProtoTRPT: 10010,
			config.ProtoSTPT: 10011,
			config.ProtoMXPT: 10012,
			config.ProtoHTPT: 10013,
		},
		Passwords: map[config.ProtoKey]string{},
		Usernames: map[config.ProtoKey]string{},
	}
	keys := &Keys{
		PrivateKey: "reality-priv",
		PublicKey:  "reality-pub",
		ShortID:    "a1b2c3d4",
		SS2022Key:  "ss2022-secret",
	}

	doc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	if len(doc.Inbounds) != 11 {
		t.Fatalf("expected 11 inbounds, got %d", len(doc.Inbounds))
	}
	if len(doc.Endpoints) != 1 || doc.Endpoints[0].Tag != "warp-out" {
		t.Fatalf("expected wireguard warp-out endpoint, got %+v", doc.Endpoints)
	}
	if len(doc.Endpoints[0].Peers) != 1 ||
		len(doc.Endpoints[0].Peers[0].Reserved) != 3 {
		t.Fatalf(
			"expected warp peer with reserved bytes, got %+v",
			doc.Endpoints[0].Peers,
		)
	}
	lastRule := doc.Route.Rules[len(doc.Route.Rules)-1]
	if lastRule.Outbound != "warp-out" {
		t.Fatalf("expected final warp routing rule, got %+v", lastRule)
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal all protocols failed: %v", err)
	}
	var roundTrip Config
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("round-trip unmarshal failed: %v", err)
	}
	if len(roundTrip.Inbounds) != 11 || len(roundTrip.Endpoints) != 1 {
		t.Fatalf(
			"round-trip mismatch: inbounds=%d endpoints=%d",
			len(roundTrip.Inbounds),
			len(roundTrip.Endpoints),
		)
	}

	// Verify VMess alterId=0 is present in JSON while non-VMess users omit alterId.
	var rawDoc map[string]any
	if err := json.Unmarshal(raw, &rawDoc); err != nil {
		t.Fatalf("unmarshal raw map failed: %v", err)
	}
	rawInbounds := rawDoc["inbounds"].([]any)
	vmessUser := rawInbounds[0].(map[string]any)["users"].([]any)[0].(map[string]any)
	if v, ok := vmessUser["alterId"].(float64); !ok || v != 0 {
		t.Fatalf("expected vmess user alterId=0 in json, got %+v", vmessUser)
	}
	for _, ib := range doc.Inbounds {
		if ib.Type == "hysteria2" {
			t.Fatal("duplicate HY2 listener")
		}
		if ib.Type == "naive" {
			t.Fatal("naive must run as a standalone Caddy server, not in sing-box")
		}
	}

	// Verify ShadowTLS without standalone SSPT emits internal ss-2022-st detour without listen/listen_port.
	cfg.Ports = map[config.ProtoKey]int{config.ProtoSTPT: 10011}
	stDoc := BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	if len(stDoc.Inbounds) != 2 {
		t.Fatalf(
			"expected 2 inbounds for shadowtls without sspt, got %d",
			len(stDoc.Inbounds),
		)
	}
	if stDoc.Inbounds[0].Tag != "ss-2022-st" ||
		stDoc.Inbounds[0].Listen != "" ||
		stDoc.Inbounds[0].ListenPort != 0 {
		t.Fatalf(
			"expected internal ss-2022-st detour without listen address, got %+v",
			stDoc.Inbounds[0],
		)
	}
	if stDoc.Inbounds[1].Detour != "ss-2022-st" ||
		!stDoc.Inbounds[1].StrictMode ||
		stDoc.Inbounds[1].Version != 3 {
		t.Fatalf(
			"expected shadowtls v3 strict detour to ss-2022-st, got %+v",
			stDoc.Inbounds[1],
		)
	}
}
