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
			SubID:      "secret-sub",
			SubPort:    18080,
		}
	}

	if err := ValidateConfig(base()); err != nil {
		t.Fatalf("expected valid config to pass, got %v", err)
	}

	c := base()
	c.Ports[ProtoHYPT] = 443
	if err := ValidateConfig(c); err == nil || !strings.Contains(err.Error(), "assigned to both") {
		t.Fatalf("expected duplicate port error, got %v", err)
	}

	c = base()
	c.SubPort = 8443
	if err := ValidateConfig(c); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected sub port conflict error, got %v", err)
	}

	c = base()
	c.Ports[ProtoVLPT] = 70000
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for port > 65535")
	}

	c = base()
	c.NamePrefix = "node\nmalicious"
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for newline in NamePrefix")
	}

	c = base()
	c.IPExport = "5"
	if err := ValidateConfig(c); err == nil {
		t.Fatal("expected error for invalid IPExport")
	}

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

func TestValidateConfigSubIDTraversal(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		".",
		"..",
		"../escape",
		"..\\escape",
		"a/b",
		"a\\b",
		"foo..bar",
		"bad\nid",
		"bad\rid",
		"bad\x00id",
	} {
		cfg := &Config{
			RealitySNI: "example.com",
			Ports:      map[ProtoKey]int{ProtoVLPT: 443},
			SubEnabled: true,
			SubID:      bad,
			SubPort:    18080,
		}
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected SubID %q to be rejected when SubEnabled=true", bad)
		}
		if bad != "" {
			cfg.SubEnabled = false
			if err := ValidateConfig(cfg); err == nil {
				t.Fatalf("expected non-empty bad SubID %q to be rejected when SubEnabled=false", bad)
			}
		}
	}
	valid := &Config{
		RealitySNI: "example.com",
		Ports:      map[ProtoKey]int{ProtoVLPT: 443},
		SubEnabled: true,
		SubID:      "token_123-abc",
		SubPort:    18080,
	}
	if err := ValidateConfig(valid); err != nil {
		t.Fatalf("valid SubID rejected: %v", err)
	}
}

func TestValidateConfigWarpV6(t *testing.T) {
	for _, mode := range []string{"s4", "x4", "sx"} {
		for _, badV6 := range []string{"", "172.16.0.2", "2606:4700:110::1/128", "not-an-ip"} {
			cfg := &Config{
				RealitySNI: "example.com",
				Ports:      map[ProtoKey]int{ProtoVLPT: 443},
				WarpRaw:    mode,
				WarpPolicy: ParseWarpPolicy(mode),
				WarpPriv:   "wg-priv-key",
				WarpV6:     badV6,
			}
			if err := ValidateConfig(cfg); err == nil {
				t.Fatalf("mode=%q bad WarpV6=%q should be rejected", mode, badV6)
			}
		}
		okCfg := &Config{
			RealitySNI: "example.com",
			Ports:      map[ProtoKey]int{ProtoVLPT: 443},
			WarpRaw:    mode,
			WarpPolicy: ParseWarpPolicy(mode),
			WarpPriv:   "wg-priv-key",
			WarpV6:     "2606:4700:110::1",
		}
		if err := ValidateConfig(okCfg); err != nil {
			t.Fatalf("mode=%q valid WarpV6 rejected: %v", mode, err)
		}

		unregCfg := &Config{
			RealitySNI: "example.com",
			Ports:      map[ProtoKey]int{ProtoVLPT: 443},
			WarpRaw:    mode,
			WarpPolicy: ParseWarpPolicy(mode),
		}
		if err := ValidateConfig(unregCfg); err != nil {
			t.Fatalf("mode=%q unregistered WARP rejected: %v", mode, err)
		}
	}
}

func TestValidateConfigUnencryptedPublicVLESS(t *testing.T) {

	for _, proto := range []ProtoKey{ProtoVHPT, ProtoVWPT, ProtoVXPT} {
		cfg := &Config{
			Ports: map[ProtoKey]int{proto: 8080},
		}
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected unencrypted public %s to be rejected", proto)
		}
		cfg.VLESSEnc = true
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("expected encrypted %s to be accepted, got %v", proto, err)
		}
	}

	for _, tc := range []struct {
		proto ProtoKey
		argo  string
	}{
		{ProtoVWPT, "vwpt"},
		{ProtoVWPT, "vless-ws"},
		{ProtoVXPT, "vxpt"},
		{ProtoVXPT, "vless-xhttp"},
	} {
		cfg := &Config{
			Ports:     map[ProtoKey]int{tc.proto: 2086},
			ArgoProto: tc.argo,
		}
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("expected Argo-backed %s (argo=%q) to pass, got %v", tc.proto, tc.argo, err)
		}
	}

	mismatch := &Config{
		Ports:     map[ProtoKey]int{ProtoVWPT: 2086},
		ArgoProto: "vmpt",
	}
	if err := ValidateConfig(mismatch); err == nil {
		t.Fatal("expected public vwpt with argo=vmpt and !VLESSEnc to be rejected")
	}

	badArgo := &Config{
		RealitySNI: "example.com",
		Ports:      map[ProtoKey]int{ProtoVLPT: 443},
		ArgoProto:  "bogus",
	}
	if err := ValidateConfig(badArgo); err == nil {
		t.Fatal("expected unsupported ArgoProto to be rejected")
	}
}

func TestValidateConfigHY2JumpPorts(t *testing.T) {
	for _, good := range []string{"", "off", "none", "-", "20000:30000", "20000-30000", "25000", "20000:25000,30000-35000"} {
		cfg := &Config{
			RealitySNI: "example.com",
			Ports:      map[ProtoKey]int{ProtoHYPT: 8443},
			HYJumpPort: good,
		}
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("expected HYJumpPort %q to pass, got %v", good, err)
		}
	}
	for _, bad := range []string{
		"30000:20000",
		"0:100",
		"1:65536",
		"abc",
		"20000:",
		":30000",
		"20000:30000:40000",
		",",
		"-100",
		"+100",
	} {
		cfg := &Config{
			RealitySNI: "example.com",
			Ports:      map[ProtoKey]int{ProtoHYPT: 8443},
			HYJumpPort: bad,
		}
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected invalid HYJumpPort %q to be rejected", bad)
		}
	}

	for _, udpProto := range []ProtoKey{ProtoTUPT, ProtoXUPT} {
		defaultOverlap := &Config{
			RealitySNI: "example.com",
			Ports: map[ProtoKey]int{
				ProtoHYPT: 8443,
				udpProto:  25000,
			},
		}
		if err := ValidateConfig(defaultOverlap); err == nil {
			t.Fatalf("expected default HY2 jump range overlap with %s:25000 to be rejected", udpProto)
		}

		explicitOverlap := &Config{
			RealitySNI: "example.com",
			HYJumpPort: "31000:32000",
			Ports: map[ProtoKey]int{
				ProtoHYPT: 8443,
				udpProto:  31500,
			},
		}
		if err := ValidateConfig(explicitOverlap); err == nil {
			t.Fatalf("expected explicit HY2 jump range overlap with %s:31500 to be rejected", udpProto)
		}

		optOut := &Config{
			RealitySNI: "example.com",
			HYJumpPort: "off",
			Ports: map[ProtoKey]int{
				ProtoHYPT: 8443,
				udpProto:  25000,
			},
		}
		if err := ValidateConfig(optOut); err != nil {
			t.Fatalf("expected HYJumpPort=off with %s:25000 to pass, got %v", udpProto, err)
		}
	}
}
