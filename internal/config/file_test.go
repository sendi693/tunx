package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
	if fc.Protocols["vless_reality"] != 443 ||
		fc.Protocols["hysteria2"] != 8443 {
		t.Fatalf("unexpected protocols: %+v", fc.Protocols)
	}
	if fc.Argo != nil {
		t.Fatalf("expected nil Argo when unset, got: %+v", fc.Argo)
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
	if cfg2.Ports[ProtoVLPT] != 443 || cfg2.Ports[ProtoHYPT] != 8443 ||
		!cfg2.SubEnabled ||
		cfg2.SubPort != 18080 {
		t.Fatalf("ApplyFileConfig mismatch: %+v", cfg2)
	}
	if cfg2.Passwords[ProtoHYPT] == "" {
		t.Fatal("expected independent hy2 password after ApplyFileConfig")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "sample.json")

	if err := WriteFileAtomic(target, []byte("first\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic initial: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile initial: %v", err)
	}
	if string(got) != "first\n" {
		t.Fatalf("unexpected initial content: %q", string(got))
	}

	// Overwrite atomically and verify new content.
	if err := WriteFileAtomic(target, []byte("second\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic overwrite: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile overwrite: %v", err)
	}
	if string(got) != "second\n" {
		t.Fatalf("unexpected overwritten content: %q", string(got))
	}

	// Ensure no leftover temporary files remain in the directory.
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "sample.json" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("unexpected directory entries after atomic write: %v", names)
	}

	// Missing parent directory must return an error.
	missingPath := filepath.Join(tmp, "does-not-exist", "file.json")
	if err := WriteFileAtomic(missingPath, []byte("data"), 0o600); err == nil {
		t.Fatal("expected error when parent directory does not exist")
	}
}

func TestFileConfigArgoOmitEmptyAndRoundTrip(t *testing.T) {
	// Clear argo env vars so ApplyFileConfig tests aren't affected by host env.
	t.Setenv("argo", "")
	t.Setenv("agqc", "")
	t.Setenv("agn", "")
	t.Setenv("agk", "")

	// 1. Marshaling FileConfig with no Argo settings must omit "argo".
	fcEmpty := FileConfig{
		Protocols: map[string]int{"vless_reality": 443},
	}
	rawEmpty, err := json.Marshal(fcEmpty)
	if err != nil {
		t.Fatalf("marshal empty argo: %v", err)
	}
	if strings.Contains(string(rawEmpty), `"argo"`) {
		t.Fatalf(
			"expected \"argo\" to be omitted when nil, got: %s",
			string(rawEmpty),
		)
	}

	// 2. SaveToFile with no Argo settings must also omit "argo" in tunx.json.
	tmp1 := t.TempDir()
	u, err := GenerateUUIDv4()
	if err != nil {
		t.Fatalf("uuid: %v", err)
	}
	cfgNoArgo := &Config{
		BaseDir:   tmp1,
		UUID:      u,
		Ports:     map[ProtoKey]int{ProtoVLPT: 443},
		Passwords: make(map[ProtoKey]string),
		Usernames: make(map[ProtoKey]string),
	}
	if err := SaveToFile(cfgNoArgo); err != nil {
		t.Fatalf("SaveToFile(no argo): %v", err)
	}
	diskNoArgo, err := os.ReadFile(ConfigFilePath(tmp1))
	if err != nil {
		t.Fatalf("ReadFile(no argo): %v", err)
	}
	if strings.Contains(string(diskNoArgo), `"argo"`) {
		t.Fatalf(
			"expected tunx.json to omit \"argo\", got:\n%s",
			string(diskNoArgo),
		)
	}

	// 3. SaveToFile -> LoadFileConfig -> ApplyFileConfig with Argo settings round-trips cleanly.
	tmp2 := t.TempDir()
	cfgWithArgo := &Config{
		BaseDir:    tmp2,
		UUID:       u,
		Ports:      map[ProtoKey]int{ProtoVWPT: 8080},
		Passwords:  make(map[ProtoKey]string),
		Usernames:  make(map[ProtoKey]string),
		ArgoProto:  string(ProtoVWPT),
		ArgoUDP:    true,
		ArgoDomain: "ws.example.com",
		ArgoToken:  "secret-token",
	}
	if err := SaveToFile(cfgWithArgo); err != nil {
		t.Fatalf("SaveToFile(with argo): %v", err)
	}
	diskWithArgo, err := os.ReadFile(ConfigFilePath(tmp2))
	if err != nil {
		t.Fatalf("ReadFile(with argo): %v", err)
	}
	if !strings.Contains(string(diskWithArgo), `"argo"`) {
		t.Fatalf(
			"expected tunx.json to contain \"argo\", got:\n%s",
			string(diskWithArgo),
		)
	}

	loaded, err := LoadFileConfig(tmp2)
	if err != nil {
		t.Fatalf("LoadFileConfig(with argo): %v", err)
	}
	if loaded.Argo == nil {
		t.Fatal("expected non-nil loaded.Argo")
	}
	if loaded.Argo.Protocol != string(ProtoVWPT) || !loaded.Argo.UDP ||
		loaded.Argo.Domain != "ws.example.com" || loaded.Argo.Token != "secret-token" {
		t.Fatalf("unexpected loaded.Argo: %+v", loaded.Argo)
	}

	applied := &Config{
		BaseDir:   tmp2,
		UUID:      u,
		Ports:     make(map[ProtoKey]int),
		Passwords: make(map[ProtoKey]string),
		Usernames: make(map[ProtoKey]string),
	}
	if err := ApplyFileConfig(applied, loaded); err != nil {
		t.Fatalf("ApplyFileConfig(with argo): %v", err)
	}
	if applied.ArgoProto != string(ProtoVWPT) || !applied.ArgoUDP ||
		applied.ArgoDomain != "ws.example.com" || applied.ArgoToken != "secret-token" {
		t.Fatalf(
			"ApplyFileConfig argo mismatch: proto=%q udp=%v domain=%q token=%q",
			applied.ArgoProto,
			applied.ArgoUDP,
			applied.ArgoDomain,
			applied.ArgoToken,
		)
	}
}

func TestFileConfigSnellRoundTrip(t *testing.T) {
	t.Setenv("snell_mode", "")
	t.Setenv("snell_dns_ip_preference", "")
	t.Setenv("snpt_pass", "")

	tmp := t.TempDir()
	u, err := GenerateUUIDv4()
	if err != nil {
		t.Fatalf("uuid: %v", err)
	}
	cfg := &Config{
		BaseDir:        tmp,
		UUID:           u,
		SnellMode:      "unshaped",
		SnellDNSIPPref: "prefer-ipv4",
		Ports: map[ProtoKey]int{
			ProtoSNPT: 6160,
		},
		Passwords: make(map[ProtoKey]string),
		Usernames: make(map[ProtoKey]string),
	}
	if !cfg.HasSnell() {
		t.Fatal("expected HasSnell() to be true")
	}
	if err := SaveToFile(cfg); err != nil {
		t.Fatalf("SaveToFile: %v", err)
	}
	fc, err := LoadFileConfig(tmp)
	if err != nil {
		t.Fatalf("LoadFileConfig: %v", err)
	}
	if fc.Protocols["snell"] != 6160 || fc.SnellMode != "unshaped" || fc.SnellDNSIPPref != "prefer-ipv4" {
		t.Fatalf("unexpected snell file config: %+v", fc)
	}

	applied := &Config{
		BaseDir:   tmp,
		UUID:      u,
		Ports:     make(map[ProtoKey]int),
		Passwords: make(map[ProtoKey]string),
		Usernames: make(map[ProtoKey]string),
	}
	if err := ApplyFileConfig(applied, fc); err != nil {
		t.Fatalf("ApplyFileConfig: %v", err)
	}
	if applied.Ports[ProtoSNPT] != 6160 || applied.SnellMode != "unshaped" || applied.SnellDNSIPPref != "prefer-ipv4" {
		t.Fatalf("ApplyFileConfig snell mismatch: %+v", applied)
	}
	if len(applied.Passwords[ProtoSNPT]) != 32 {
		t.Fatalf("expected 32-char hex snell PSK, got %q", applied.Passwords[ProtoSNPT])
	}
}

func TestPrivateBlockDefaultsForNewAndLegacyConfigs(t *testing.T) {
	dir := t.TempDir()
	// Legacy tunx.json without the new keys keeps private blocking disabled.
	legacy := &FileConfig{Protocols: map[string]int{"hysteria2": 8443}}
	cfg := &Config{
		BaseDir:         dir,
		BlockPrivate:    true,
		HY2BlockPrivate: true,
		Ports:           map[ProtoKey]int{},
		Passwords:       map[ProtoKey]string{},
		Usernames:       map[ProtoKey]string{},
	}
	if err := ApplyFileConfig(cfg, legacy); err != nil {
		t.Fatal(err)
	}
	if cfg.BlockPrivate || cfg.HY2BlockPrivate {
		t.Fatalf("legacy config should keep private blocking disabled: %+v", cfg)
	}
	// Explicit false and true values round-trip.
	yes, no := true, false
	explicit := &FileConfig{Protocols: map[string]int{"hysteria2": 8443}, BlockPrivate: &yes, HY2BlockPrivate: &no}
	cfg2 := &Config{BaseDir: dir, Ports: map[ProtoKey]int{}, Passwords: map[ProtoKey]string{}, Usernames: map[ProtoKey]string{}}
	if err := ApplyFileConfig(cfg2, explicit); err != nil {
		t.Fatal(err)
	}
	if !cfg2.BlockPrivate || cfg2.HY2BlockPrivate {
		t.Fatalf("explicit private flags not applied: %+v", cfg2)
	}
	// SaveToFile writes both flags so legacy detection does not repeat.
	cfg2.Ports[ProtoHYPT] = 8443
	if err := SaveToFile(cfg2); err != nil {
		t.Fatal(err)
	}
	fc, err := LoadFileConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fc.BlockPrivate == nil || !*fc.BlockPrivate || fc.HY2BlockPrivate == nil || *fc.HY2BlockPrivate {
		t.Fatalf("unexpected persisted private flags: %+v", fc)
	}
}
