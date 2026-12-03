package snell

import (
	"strings"
	"testing"

	"tunx/internal/config"
)

func TestBuildConfigDualStackDefault(t *testing.T) {
	cfg := &config.Config{
		Ports: map[config.ProtoKey]int{
			config.ProtoSNPT: 6160,
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoSNPT: "0123456789abcdef0123456789abcdef",
		},
	}
	got, err := BuildConfig(cfg)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	want := strings.Join([]string{
		"[snell-server]",
		"listen = 0.0.0.0:6160,[::]:6160",
		"psk = 0123456789abcdef0123456789abcdef",
		"mode = default",
		"dns-ip-preference = default",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("unexpected snell.conf:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestBuildConfigOptionsAndIPExport(t *testing.T) {
	cfg := &config.Config{
		IPExport:       "4",
		SnellMode:      "unshaped",
		SnellDNSIPPref: "prefer-ipv4",
		Ports: map[config.ProtoKey]int{
			config.ProtoSNPT: 7177,
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoSNPT: "supersecretpsk123456",
		},
	}
	got, err := BuildConfig(cfg)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	if !strings.Contains(got, "listen = 0.0.0.0:7177\n") {
		t.Fatalf("expected IPv4 listen line, got:\n%s", got)
	}
	if !strings.Contains(got, "mode = unshaped\n") {
		t.Fatalf("expected unshaped mode, got:\n%s", got)
	}
	if !strings.Contains(got, "dns-ip-preference = prefer-ipv4\n") {
		t.Fatalf("expected prefer-ipv4 dns-ip-preference, got:\n%s", got)
	}

	cfg.IPExport = "6"
	gotV6, err := BuildConfig(cfg)
	if err != nil {
		t.Fatalf("BuildConfig v6 failed: %v", err)
	}
	if !strings.Contains(gotV6, "listen = [::]:7177\n") {
		t.Fatalf("expected IPv6 listen line, got:\n%s", gotV6)
	}
}

func TestBuildConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.Config
	}{
		{name: "nil config", cfg: nil},
		{name: "missing port", cfg: &config.Config{Passwords: map[config.ProtoKey]string{config.ProtoSNPT: "0123456789abcdef"}}},
		{name: "short psk", cfg: &config.Config{Ports: map[config.ProtoKey]int{config.ProtoSNPT: 6160}, Passwords: map[config.ProtoKey]string{config.ProtoSNPT: "short"}}},
		{name: "newline in psk", cfg: &config.Config{Ports: map[config.ProtoKey]int{config.ProtoSNPT: 6160}, Passwords: map[config.ProtoKey]string{config.ProtoSNPT: "0123456789ab\ncdef"}}},
		{name: "invalid mode", cfg: &config.Config{SnellMode: "bogus", Ports: map[config.ProtoKey]int{config.ProtoSNPT: 6160}, Passwords: map[config.ProtoKey]string{config.ProtoSNPT: "0123456789abcdef"}}},
		{name: "invalid dns pref", cfg: &config.Config{SnellDNSIPPref: "bogus", Ports: map[config.ProtoKey]int{config.ProtoSNPT: 6160}, Passwords: map[config.ProtoKey]string{config.ProtoSNPT: "0123456789abcdef"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildConfig(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
