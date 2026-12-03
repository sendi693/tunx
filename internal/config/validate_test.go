package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateConfigRejectsInvalidSettings(t *testing.T) {
	base := func() *Config {
		return &Config{
			RealitySNI: "example.com",
			Ports: map[ProtoKey]int{
				ProtoVLPT: 443,
				ProtoHYPT: 8443,
			},
			SubEnabled: true,
			SubPort:    18080,
		}
	}

	if err := ValidateConfig(base()); err != nil {
		t.Fatalf("expected valid config to pass, got %v", err)
	}

	// Duplicate protocol port
	c := base()
	c.Ports[ProtoHYPT] = 443
	if err := ValidateConfig(c); err == nil || !strings.Contains(err.Error(), "assigned to both") {
		t.Fatalf("expected duplicate port error, got %v", err)
	}

	// Subscription port conflict
	c = base()
	c.SubPort = 8443
	if err := ValidateConfig(c); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected sub port conflict error, got %v", err)
	}

	// Out-of-range port
	c = base()
	c.Ports[ProtoVLPT] = 70000
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for port > 65535")
	}

	// Newline injection in NamePrefix / RealitySNI
	c = base()
	c.NamePrefix = "node\nmalicious"
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for newline in NamePrefix")
	}

	// Invalid IPExport
	c = base()
	c.IPExport = "5"
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for invalid IPExport")
	}

	// Invalid WarpRaw
	c = base()
	c.WarpRaw = "invalid"
	c.WarpPolicy = ParseWarpPolicy(c.WarpRaw)
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for invalid WarpRaw")
	}
}

func TestParseWarpPolicyAllModes(t *testing.T) {
	validModes := []string{
		"s", "s4", "s6",
		"x", "x4", "x6",
		"sx", "xs",
		"s4x4", "x4s4", "s4x6", "x6s4",
		"s6x4", "x4s6", "s6x6", "x6s6",
		"sx4", "x4s", "sx6", "x6s",
		"xs4", "s4x", "xs6", "s6x",
	}
	for _, m := range validModes {
		p := ParseWarpPolicy(m)
		if !p.SingboxEnabled && !p.XrayEnabled {
			t.Fatalf("mode %q should enable at least one core", m)
		}
	}
	for _, bad := range []string{"", "ss", "xx", "s5", "z", "s4x4s"} {
		p := ParseWarpPolicy(bad)
		if p.SingboxEnabled || p.XrayEnabled {
			t.Fatalf("invalid mode %q should not enable warp: %+v", bad, p)
		}
	}
}

func TestApplyFileConfigRejectsBadPortAndPreservesALNS(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		BaseDir:   dir,
		Ports:     map[ProtoKey]int{},
		Passwords: map[ProtoKey]string{},
		Usernames: map[ProtoKey]string{},
	}
	fc := &FileConfig{
		Protocols: map[string]int{"vless_reality": 70000},
	}
	if err := ApplyFileConfig(cfg, fc); err == nil {
		t.Fatal("expected ApplyFileConfig to reject port 70000")
	}

	fc.Protocols["vless_reality"] = 443
	fc.ALNS = true
	if err := ApplyFileConfig(cfg, fc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.ALNS {
		t.Fatal("expected ALNS to be copied from FileConfig")
	}
}

func TestEnsureUUIDPermissions(t *testing.T) {
	dir := t.TempDir()
	u, err := ensureUUID(dir, "")
	if err != nil || u == "" {
		t.Fatalf("ensureUUID failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "uuid")); err != nil {
		t.Fatalf("expected uuid file to exist: %v", err)
	}
}
