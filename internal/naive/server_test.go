package naive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunx/internal/config"
)

func TestBuildConfig(t *testing.T) {
	cfg := &config.Config{
		BaseDir:    "/var/lib/tunx",
		UUID:       "uuid-fallback",
		RealitySNI: "naive.example.org",
		Ports:      map[config.ProtoKey]int{config.ProtoNVPT: 11444},
		Usernames:  map[config.ProtoKey]string{config.ProtoNVPT: "user name"},
		Passwords:  map[config.ProtoKey]string{config.ProtoNVPT: `pa:ss"word`},
	}
	got, err := BuildConfig(cfg, "/etc/ssl/fullchain.pem", "/etc/ssl/privkey.pem", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"admin off",
		"auto_https off",
		"order forward_proxy before file_server",
		"https://:11444 {",
		`tls "/etc/ssl/fullchain.pem" "/etc/ssl/privkey.pem"`,
		`basic_auth "user name" "pa:ss\"word"`,
		"hide_ip",
		"hide_via",
		"probe_resistance",
		"encode gzip",
		`root "/var/lib/tunx/naive-www"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("Caddyfile missing %q:\n%s", want, got)
		}
	}
}

func TestBuildConfigRejectsUnsafeValues(t *testing.T) {
	base := func() *config.Config {
		return &config.Config{
			BaseDir:   "/var/lib/tunx",
			UUID:      "uuid",
			Ports:     map[config.ProtoKey]int{config.ProtoNVPT: 11444},
			Usernames: map[config.ProtoKey]string{config.ProtoNVPT: "user"},
			Passwords: map[config.ProtoKey]string{config.ProtoNVPT: "pass"},
		}
	}
	if _, err := BuildConfig(nil, "/cert", "/key", nil); err == nil {
		t.Fatal("expected error for nil config")
	}
	cfg := base()
	cfg.Ports[config.ProtoNVPT] = 0
	if _, err := BuildConfig(cfg, "/cert", "/key", nil); err == nil {
		t.Fatal("expected error for invalid port")
	}
	cfg = base()
	cfg.Usernames[config.ProtoNVPT] = "bad:user"
	if _, err := BuildConfig(cfg, "/cert", "/key", nil); err == nil {
		t.Fatal("expected error for colon in username")
	}
	cfg = base()
	cfg.Passwords[config.ProtoNVPT] = "line1\nline2"
	if _, err := BuildConfig(cfg, "/cert", "/key", nil); err == nil {
		t.Fatal("expected error for newline in password")
	}
	if _, err := BuildConfig(base(), "/cer\nt", "/key", nil); err == nil {
		t.Fatal("expected error for newline in certificate path")
	}
	cfg = base()
	cfg.WarpPolicy = config.ParseWarpPolicy("s")
	if _, err := BuildConfig(cfg, "/cert", "/key", nil); err == nil {
		t.Fatal("expected error when WARP is enabled without a bridge")
	}
	bridge, err := NewBridge(cfg)
	if err != nil || bridge == nil {
		t.Fatalf("NewBridge failed: %v", err)
	}
	got, err := BuildConfig(cfg, "/cert", "/key", bridge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `upstream "`+bridge.URL()+`"`) {
		t.Fatalf("Caddyfile missing WARP upstream:\n%s", got)
	}
}

func TestEnsureCoverSitePreservesExistingIndex(t *testing.T) {
	base := t.TempDir()
	if err := EnsureCoverSite(base); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(CoverDir(base), "index.html")
	content, err := os.ReadFile(index)
	if err != nil || !strings.Contains(string(content), "Welcome") {
		t.Fatalf("unexpected placeholder cover site: %q (err=%v)", content, err)
	}
	if err := os.WriteFile(index, []byte("custom site"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsureCoverSite(base); err != nil {
		t.Fatal(err)
	}
	content, err = os.ReadFile(index)
	if err != nil || string(content) != "custom site" {
		t.Fatalf("cover site was overwritten: %q (err=%v)", content, err)
	}
}
