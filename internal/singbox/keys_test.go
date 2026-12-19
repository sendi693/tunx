package singbox

import (
	"testing"

	"tunx/internal/config"
)

func TestEnsureKeysPureGoX25519AndSS2022(t *testing.T) {
	cfg := &config.Config{
		BaseDir: t.TempDir(),
		Ports: map[config.ProtoKey]int{
			config.ProtoARPT: 11443,
			config.ProtoSSPT: 12443,
		},
	}
	keys, err := EnsureKeys(cfg, "")
	if err != nil {
		t.Fatalf("EnsureKeys failed: %v", err)
	}
	if len(keys.PrivateKey) != 43 || len(keys.PublicKey) != 43 || len(keys.ShortID) != 16 {
		t.Fatalf("unexpected reality keys: %+v", keys)
	}
	if keys.SS2022Key == "" {
		t.Fatal("expected non-empty SS2022Key")
	}
}
