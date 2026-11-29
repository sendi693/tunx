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
	if _, err := json.Marshal(doc); err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
}
