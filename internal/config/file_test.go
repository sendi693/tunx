package config

import (
	"testing"
)

func TestSaveAndLoadFileConfig(t *testing.T) {
	tmp := t.TempDir()
	u, err := GenerateUUIDv4()
	if err != nil {
		t.Fatalf("uuid: %v", err)
	}
	cfg := &Config{
		BaseDir:    tmp,
		UUID:       u,
		RealitySNI: "apple.com",
		SubEnabled: true,
		SubPort:    18080,
		Ports: map[ProtoKey]int{
			ProtoVLPT: 443,
			ProtoHYPT: 8443,
		},
		Passwords: make(map[ProtoKey]string),
		Usernames: make(map[ProtoKey]string),
	}

	if err := SaveToFile(cfg); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}
	fc, err := LoadFileConfig(tmp)
	if err != nil {
		t.Fatalf("LoadFileConfig: %v", err)
	}
	if fc.Protocols["vless_reality"] != 443 || fc.Protocols["hysteria2"] != 8443 {
		t.Fatalf("unexpected protocols: %+v", fc.Protocols)
	}

	cfg2 := &Config{
		BaseDir:   tmp,
		UUID:      u,
		Ports:     make(map[ProtoKey]int),
		Passwords: make(map[ProtoKey]string),
		Usernames: make(map[ProtoKey]string),
	}
	if err := ApplyFileConfig(cfg2, fc); err != nil {
		t.Fatalf("ApplyFileConfig: %v", err)
	}
	if cfg2.Ports[ProtoVLPT] != 443 || cfg2.Ports[ProtoHYPT] != 8443 || !cfg2.SubEnabled || cfg2.SubPort != 18080 {
		t.Fatalf("ApplyFileConfig mismatch: %+v", cfg2)
	}
	if cfg2.Passwords[ProtoHYPT] == "" {
		t.Fatal("expected independent hy2 password after ApplyFileConfig")
	}
}
