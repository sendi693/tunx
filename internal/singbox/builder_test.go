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
	if len(doc.Inbounds) != 2 {
		t.Fatalf("expected 2 inbounds, got %d", len(doc.Inbounds))
	}
	hy := doc.Inbounds[0]
	if len(hy.Users) != 1 || hy.Users[0].Password != "hy2-secret-pass" {
		t.Fatalf("expected independent hy2 password, got %+v", hy.Users)
	}
	if hy.IgnoreClientBandwidth == nil || *hy.IgnoreClientBandwidth != false {
		t.Fatalf(
			"expected hy2 ignore_client_bandwidth=false, got %v",
			hy.IgnoreClientBandwidth,
		)
	}

	if doc.Route == nil || len(doc.Route.Rules) != 3 {
		t.Fatalf(
			"expected sniff, resolve, and default loopback/metadata reject rules only when hy2_block_private is false, got %+v",
			doc.Route,
		)
	}
	sniffRule := doc.Route.Rules[0]
	if sniffRule.Action != "sniff" || !sniffRule.Invert ||
		len(sniffRule.Inbound) != 1 || sniffRule.Inbound[0] != hy.Tag {
		t.Fatalf(
			"expected the sniff rule to exclude only the Hysteria2 inbound, got %+v",
			sniffRule,
		)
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
	rawHY := rawInbounds[0].(map[string]any)
	if v, ok := rawHY["ignore_client_bandwidth"].(bool); !ok || v {
		t.Fatalf(
			"expected hy2 ignore_client_bandwidth=false in json, got %+v",
			rawHY,
		)
	}
	rawAN := rawInbounds[1].(map[string]any)
	if _, hasIgnore := rawAN["ignore_client_bandwidth"]; hasIgnore {
		t.Fatalf(
			"expected non-hy2 inbound to omit ignore_client_bandwidth, got %+v",
			rawAN,
		)
	}

	cfg.Hy2_block_private = true
	doc = BuildConfig(cfg, keys, "/tmp/cert.crt", "/tmp/private.key")
	if len(doc.Route.Rules) != 4 {
		t.Fatalf(
			"expected 4 rules when hy2_block_private is true, got %d",
			len(doc.Route.Rules),
		)
	}
	rejectRule := doc.Route.Rules[3]
	if doc.Route.Rules[1].Action != "resolve" ||
		rejectRule.Action != "reject" || len(rejectRule.Inbound) != 1 || rejectRule.Inbound[0] != hy2_inbound_tag {
		t.Fatalf(
			"expected private destination rejection after resolution for Hysteria2, got %+v",
			doc.Route.Rules,
		)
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
		case hy2_inbound_tag:
			if ib.Listen != "::" {
				t.Fatalf(
					"expected non-Argo hy2-sb to bind ::, got %v",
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
	if len(doc.Inbounds) != 13 {
		t.Fatalf("expected 13 inbounds, got %d", len(doc.Inbounds))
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
	if len(roundTrip.Inbounds) != 13 || len(roundTrip.Endpoints) != 1 {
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
	hy2Inbound := rawInbounds[1].(map[string]any)
	if hy2Inbound["masquerade"] != "https://www.apple.com" {
		t.Fatalf("expected hy2 masquerade, got %v", hy2Inbound["masquerade"])
	}
	if hy2Inbound["obfs"].(map[string]any)["password"] != "obfs-secret" {
		t.Fatalf("expected hy2 obfs password, got %v", hy2Inbound["obfs"])
	}
	hy2User := hy2Inbound["users"].([]any)[0].(map[string]any)
	if _, hasAlterID := hy2User["alterId"]; hasAlterID {
		t.Fatalf("expected non-vmess user to omit alterId, got %+v", hy2User)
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
