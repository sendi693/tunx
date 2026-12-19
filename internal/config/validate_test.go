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

func TestValidateConfigRejectsInvalidRealitySNI(t *testing.T) {
	for _, bad := range []string{
		"1.2.3.4", "2001:db8::1", "example.com:443", "*.example.com",
		"auto", "localhost", "https://example.com", "exa mple.com", "example..com",
	} {
		cfg := &Config{
			RealitySNI: bad,
			Ports:      map[ProtoKey]int{ProtoVLPT: 443},
		}
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected RealitySNI %q to be rejected", bad)
		}
	}
	cfg := &Config{RealitySNI: "www.example.com", Ports: map[ProtoKey]int{ProtoVLPT: 443}}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("valid RealitySNI rejected: %v", err)
	}
	cfg = &Config{Ports: map[ProtoKey]int{ProtoVLPT: 443}}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected missing RealitySNI to be rejected for SNI protocols")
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

func TestCertPathUsesCustomPathOrBaseDir(t *testing.T) {
	cfg := &Config{BaseDir: "/var/lib/tunx"}
	if got := cfg.CertPath(); got != filepath.Join("/var/lib/tunx", "cert.crt") {
		t.Fatalf("CertPath() = %q", got)
	}
	if got := cfg.KeyPath(); got != filepath.Join("/var/lib/tunx", "private.key") {
		t.Fatalf("KeyPath() = %q", got)
	}
	cfg.TLSCert = " /etc/ssl/fullchain.pem "
	cfg.TLSKey = " /etc/ssl/privkey.pem "
	if got := cfg.CertPath(); got != "/etc/ssl/fullchain.pem" {
		t.Fatalf("CertPath() = %q", got)
	}
	if got := cfg.KeyPath(); got != "/etc/ssl/privkey.pem" {
		t.Fatalf("KeyPath() = %q", got)
	}
}

func TestHasNaiveDoesNotSelectSingbox(t *testing.T) {
	cfg := &Config{Ports: map[ProtoKey]int{ProtoNVPT: 11444}}
	if !cfg.HasNaive() {
		t.Fatal("expected HasNaive to be true")
	}
	if cfg.HasSingbox() {
		t.Fatal("naive must not select the sing-box core")
	}
}
