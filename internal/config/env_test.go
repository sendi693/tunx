package config

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseWarpPolicy(t *testing.T) {
	p := ParseWarpPolicy("")
	if p.SingboxEnabled || p.XrayEnabled {
		t.Fatalf("expected direct-only when warp is empty, got %+v", p)
	}
	if p.SingboxStrat != "ipv4_only" || p.XrayStrat != "ForceIPv4" {
		t.Fatalf("expected IPv4-only default strategies, got %+v", p)
	}

	p6 := ParseWarpPolicy("s6")
	if !p6.SingboxEnabled || p6.SingboxStrat != "prefer_ipv6" {
		t.Fatalf("expected prefer_ipv6 for s6, got %+v", p6)
	}

	p = ParseWarpPolicy("s4x6")
	if !p.SingboxEnabled || !p.XrayEnabled {
		t.Fatalf("expected both cores enabled for s4x6")
	}
	if len(p.SingboxIPs) != 1 || p.SingboxIPs[0] != "0.0.0.0/0" {
		t.Fatalf("unexpected singbox IPs: %v", p.SingboxIPs)
	}
	if len(p.XrayIPs) != 1 || p.XrayIPs[0] != "::/0" {
		t.Fatalf("unexpected xray IPs: %v", p.XrayIPs)
	}
	if p.XrayStrat != "ForceIPv6" {
		t.Fatalf("expected ForceIPv6, got %s", p.XrayStrat)
	}
}

func TestEffectiveHY2JumpPorts(t *testing.T) {
	if got := EffectiveHY2JumpPorts(nil); got != "" {
		t.Fatalf("nil config = %q, want empty", got)
	}
	noHY2 := &Config{Ports: map[ProtoKey]int{ProtoVLPT: 443}}
	if got := EffectiveHY2JumpPorts(noHY2); got != "" {
		t.Fatalf("without hy2 = %q, want empty", got)
	}
	defHY2 := &Config{Ports: map[ProtoKey]int{ProtoHYPT: 8443}}
	if got := EffectiveHY2JumpPorts(defHY2); got != DefaultHY2JumpPorts {
		t.Fatalf("default hy2 = %q, want %q", got, DefaultHY2JumpPorts)
	}
	for _, off := range []string{"off", "OFF", "none", "-", "false", "0"} {
		cfg := &Config{
			Ports:      map[ProtoKey]int{ProtoHYPT: 8443},
			HYJumpPort: off,
		}
		if got := EffectiveHY2JumpPorts(cfg); got != "" {
			t.Fatalf("opt-out %q = %q, want empty", off, got)
		}
	}
	custom := &Config{
		Ports:      map[ProtoKey]int{ProtoHYPT: 8443},
		HYJumpPort: "30000:40000",
	}
	if got := EffectiveHY2JumpPorts(custom); got != "30000:40000" {
		t.Fatalf("custom hy2 = %q, want 30000:40000", got)
	}
}

func TestFormatSingboxPortRanges(t *testing.T) {
	got := FormatSingboxPortRanges("20000:30000, 35000 40000-41000")
	want := []string{"20000:30000", "35000", "40000:41000"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestFormatDashPortRanges(t *testing.T) {
	got := FormatDashPortRanges("20000:30000, 35000 40000-41000")
	want := []string{"20000-30000", "35000", "40000-41000"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestNormalizeArgoProto(t *testing.T) {
	cases := map[string]string{
		"":            "",
		"off":         "",
		"none":        "",
		"vless-ws":    "vwpt",
		"vwpt":        "vwpt",
		"vmess-ws":    "vmpt",
		"vmpt":        "vmpt",
		"vless-xhttp": "vxpt",
		"vxpt":        "vxpt",
	}
	for in, want := range cases {
		got, err := NormalizeArgoProto(in)
		if err != nil {
			t.Fatalf("NormalizeArgoProto(%q) error: %v", in, err)
		}
		if got != want {
			t.Fatalf("NormalizeArgoProto(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := NormalizeArgoProto("bad"); err == nil {
		t.Fatal("expected error for unsupported argo target")
	}
}

func TestResolveHY2ObfsAutoGeneratesAndPersistsSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{BaseDir: dir, HY2Obfs: "auto"}
	if err := cfg.ResolveHY2Obfs(); err != nil {
		t.Fatalf("ResolveHY2Obfs: %v", err)
	}
	if len(cfg.HY2Obfs) != 48 {
		t.Fatalf("expected 48-char hex secret, got %q", cfg.HY2Obfs)
	}
	if _, err := hex.DecodeString(cfg.HY2Obfs); err != nil {
		t.Fatalf("secret is not hex: %v", err)
	}
	if cfg.HY2Obfs == "auto" || strings.Contains(strings.ReplaceAll("11111111-1111-4111-8111-111111111111", "-", ""), cfg.HY2Obfs) {
		t.Fatal("secret must be random, not derived from UUID")
	}
	info, err := os.Stat(filepath.Join(dir, "obfs_hy2"))
	if err != nil {
		t.Fatalf("stat obfs_hy2: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("obfs_hy2 permissions = %v", info.Mode().Perm())
	}
	again := &Config{BaseDir: dir, HY2Obfs: "auto"}
	if err := again.ResolveHY2Obfs(); err != nil {
		t.Fatalf("second ResolveHY2Obfs: %v", err)
	}
	if again.HY2Obfs != cfg.HY2Obfs {
		t.Fatalf("reused secret mismatch: %q vs %q", again.HY2Obfs, cfg.HY2Obfs)
	}
}

func TestResolveHY2ObfsPreservesExplicitValue(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{BaseDir: dir, HY2Obfs: "legacy-derived-secret"}
	if err := cfg.ResolveHY2Obfs(); err != nil {
		t.Fatal(err)
	}
	if cfg.HY2Obfs != "legacy-derived-secret" {
		t.Fatalf("explicit value changed to %q", cfg.HY2Obfs)
	}
	if _, err := os.Stat(filepath.Join(dir, "obfs_hy2")); !os.IsNotExist(err) {
		t.Fatal("explicit value must not create obfs_hy2")
	}
}

func TestInitializeFromEnvLoadsWarpResAndNormalizesArgo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("warp", "")
	t.Setenv("warp_priv", "")
	t.Setenv("warp_v6", "")
	t.Setenv("warp_res", "")
	t.Setenv("argo", "vless-ws")
	t.Setenv("sub", "")
	t.Setenv("subid", "")

	baseDir := filepath.Join(home, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveWarpCredentials(baseDir, "priv-key", "2606:4700:110::1", []int{7, 8, 9}); err != nil {
		t.Fatal(err)
	}

	cfg, err := InitializeFromEnv()
	if err != nil {
		t.Fatalf("InitializeFromEnv: %v", err)
	}
	if cfg.ArgoProto != string(ProtoVWPT) {
		t.Fatalf("ArgoProto = %q, want %q", cfg.ArgoProto, ProtoVWPT)
	}
	if len(cfg.WarpRes) != 3 || cfg.WarpRes[0] != 7 || cfg.WarpRes[1] != 8 || cfg.WarpRes[2] != 9 {
		t.Fatalf("WarpRes = %v, want [7 8 9] even when warp env is unset", cfg.WarpRes)
	}

	t.Setenv("argo", "off")
	cfgOff, err := InitializeFromEnv()
	if err != nil {
		t.Fatalf("InitializeFromEnv(argo=off): %v", err)
	}
	if cfgOff.ArgoProto != "" {
		t.Fatalf("ArgoProto = %q, want empty for argo=off", cfgOff.ArgoProto)
	}

	t.Setenv("argo", "unsupported-proto")
	if _, err := InitializeFromEnv(); err == nil {
		t.Fatal("expected InitializeFromEnv to reject unsupported argo target")
	}
}
