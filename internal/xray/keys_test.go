package xray

import (
	"testing"

	"tunx/internal/config"
)

func TestEnsureKeysPureGoX25519(t *testing.T) {
	cfg := &config.Config{
		BaseDir: t.TempDir(),
		Ports:   map[config.ProtoKey]int{config.ProtoVLPT: 443},
	}
	// Empty xrayBin proves no external binary is invoked for Reality keygen.
	keys, err := EnsureKeys(cfg, "")
	if err != nil {
		t.Fatalf("EnsureKeys failed: %v", err)
	}
	if len(keys.PrivateKey) != 43 || len(keys.PublicKey) != 43 {
		t.Fatalf("expected 43-char RawURL base64 X25519 keys, got priv=%d pub=%d", len(keys.PrivateKey), len(keys.PublicKey))
	}
	if len(keys.ShortID) != 8 {
		t.Fatalf("expected 8-char hex short ID, got %q", keys.ShortID)
	}
	// Second call must return identical persisted keys.
	keys2, err := EnsureKeys(cfg, "")
	if err != nil {
		t.Fatalf("second EnsureKeys failed: %v", err)
	}
	if keys2.PrivateKey != keys.PrivateKey || keys2.PublicKey != keys.PublicKey || keys2.ShortID != keys.ShortID {
		t.Fatalf("expected persisted keys to match, got %+v vs %+v", keys2, keys)
	}
}
