package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tunx/internal/config"
)

func TestWriteValidatedConfigPreservesExtension(t *testing.T) {
	dir := t.TempDir()
	var validatedPath string

	dst, err := writeValidatedConfig(
		dir,
		"xr.json",
		map[string]any{"ok": true},
		func(tmpPath string) error {
			validatedPath = tmpPath
			if filepath.Ext(tmpPath) != ".json" {
				t.Fatalf(
					"expected temp config path %q to preserve .json extension",
					tmpPath,
				)
			}
			if !strings.HasPrefix(filepath.Base(tmpPath), "xr.tmp.") {
				t.Fatalf(
					"unexpected temp file name: %q",
					filepath.Base(tmpPath),
				)
			}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("writeValidatedConfig failed: %v", err)
	}
	if dst != filepath.Join(dir, "xr.json") {
		t.Fatalf("dst = %q, want %q", dst, filepath.Join(dir, "xr.json"))
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("expected destination file %q to exist: %v", dst, err)
	}
	if _, err := os.Stat(validatedPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %q to be renamed away", validatedPath)
	}
}

func TestWriteValidatedConfigCleansUpOnValidationError(t *testing.T) {
	dir := t.TempDir()
	var validatedPath string

	_, err := writeValidatedConfig(
		dir,
		"xr.json",
		map[string]any{"ok": false},
		func(tmpPath string) error {
			validatedPath = tmpPath
			return errors.New("boom")
		},
	)
	if err == nil {
		t.Fatal("expected validation error")
	}
	if _, statErr := os.Stat(validatedPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected temp file %q to be removed on error", validatedPath)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "xr.json")); !os.IsNotExist(
		statErr,
	) {
		t.Fatalf("did not expect xr.json to be created on validation failure")
	}
}

func TestNeedsAutoSNI(t *testing.T) {
	if needsAutoSNI(nil) {
		t.Fatal("expected false for nil config")
	}
	if needsAutoSNI(
		&config.Config{
			Ports: map[config.ProtoKey]int{
				config.ProtoSSPT: 8448,
				config.ProtoSOPT: 1080,
			},
		},
	) {
		t.Fatal("expected false for non-TLS/non-Reality protocols")
	}
	for _, k := range []config.ProtoKey{config.ProtoVLPT, config.ProtoHYPT, config.ProtoTUPT, config.ProtoANPT, config.ProtoNVPT} {
		if !needsAutoSNI(
			&config.Config{Ports: map[config.ProtoKey]int{k: 8443}},
		) {
			t.Fatalf("expected true for protocol %s", k)
		}
	}
}

func TestExtractQuickTunnelDomain(t *testing.T) {
	sample := `2026-12-01T00:00:01Z INF +--------------------------------------------------------------------------------------------+
2026-12-01T00:00:01Z INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |
2026-12-01T00:00:01Z INF |  https://bright-forest-1234.trycloudflare.com                                               |
2026-12-01T00:00:01Z INF +--------------------------------------------------------------------------------------------+`
	if got := extractQuickTunnelDomain(sample); got != "bright-forest-1234.trycloudflare.com" {
		t.Fatalf("got %q, want bright-forest-1234.trycloudflare.com", got)
	}
	if got := extractQuickTunnelDomain("no tunnel here"); got != "" {
		t.Fatalf("expected empty domain, got %q", got)
	}
}

func TestDeployConfigRejectsDisabledArgoBeforePhase1(t *testing.T) {
	baseDir := t.TempDir()
	cfg := &config.Config{
		BaseDir:    baseDir,
		SubDir:     filepath.Join(baseDir, "sub"),
		RealitySNI: "example.org",
		ArgoProto:  string(config.ProtoVWPT),
		Ports:      map[config.ProtoKey]int{},
	}
	err := deployConfig(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), `argo target protocol "vwpt" is not enabled`) {
		t.Fatalf("expected disabled argo error, got %v", err)
	}

	for _, artifact := range []string{"cert.crt", "private.key", "xray", "sing-box", "cloudflared"} {
		if _, statErr := os.Stat(filepath.Join(baseDir, artifact)); !os.IsNotExist(statErr) {
			t.Fatalf("expected Phase 1 artifact %s not to exist, statErr=%v", artifact, statErr)
		}
	}

	lock, lockErr := lockDeployment(baseDir)
	if lockErr != nil {
		t.Fatalf("expected .deploy.lock to be released, got %v", lockErr)
	}
	_ = lock.Close()
}

func TestRunUpRollsBackFirstTimeConfigOnDeployError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("tls_cert", "")
	t.Setenv("tls_key", "")
	t.Setenv("reym", "")

	origDeploy := runDeploy
	t.Cleanup(func() { runDeploy = origDeploy })
	runDeploy = func(context.Context, *config.Config) error {
		return errors.New("simulated deploy failure")
	}

	upCmd, upOpts := newUpCmd()
	if err := upCmd.Flags().Set("vless-reality", "443"); err != nil {
		t.Fatal(err)
	}
	if err := upCmd.Flags().Set("sni", "example.org"); err != nil {
		t.Fatal(err)
	}

	cfgPath := config.ConfigFilePath(filepath.Join(home, ".tunx"))
	if err := runUp(upCmd, upOpts); err == nil || !strings.Contains(err.Error(), "simulated deploy failure") {
		t.Fatalf("expected simulated deploy failure, got %v", err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected newly created tunx.json to be removed on first-time deploy failure, stat err=%v", err)
	}

	prevContent := []byte("{\"protocols\":{\"vless_reality\":1443},\"reality_sni\":\"keep.example.org\"}\n")
	if err := os.WriteFile(cfgPath, prevContent, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runUp(upCmd, upOpts); err == nil || !strings.Contains(err.Error(), "simulated deploy failure") {
		t.Fatalf("expected simulated deploy failure, got %v", err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read restored tunx.json: %v", err)
	}
	if string(got) != string(prevContent) {
		t.Fatalf("restored tunx.json = %q, want %q", string(got), string(prevContent))
	}
}

func TestRunUninstallMissingAndExistingBaseDir(t *testing.T) {
	t.Run("missing baseDir succeeds and cleans completions", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)

		sysPath := filepath.Join(t.TempDir(), "tunx")
		if err := os.WriteFile(sysPath, []byte("# bash completion\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		origSys := systemBashCompletionPath
		systemBashCompletionPath = sysPath
		t.Cleanup(func() { systemBashCompletionPath = origSys })

		fishPath := filepath.Join(home, ".config", "fish", "completions", "tunx.fish")
		if err := os.MkdirAll(filepath.Dir(fishPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fishPath, []byte("# fish\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		bashrc := filepath.Join(home, ".bashrc")
		if err := os.WriteFile(bashrc, []byte("export PATH=/usr/bin\n# tunx shell completion\n[ -f \"/x/.tunx/completion.bash\" ] && source \"/x/.tunx/completion.bash\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := runUninstall(true); err != nil {
			t.Fatalf("runUninstall with missing baseDir failed: %v", err)
		}
		if _, err := os.Stat(sysPath); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, err=%v", sysPath, err)
		}
		if _, err := os.Stat(fishPath); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, err=%v", fishPath, err)
		}
		gotRC, err := os.ReadFile(bashrc)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotRC) != "export PATH=/usr/bin\n" {
			t.Fatalf(".bashrc = %q, want %q", string(gotRC), "export PATH=/usr/bin\n")
		}
	})

	t.Run("existing baseDir closes lock before removal", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)

		origSys := systemBashCompletionPath
		systemBashCompletionPath = filepath.Join(t.TempDir(), "nonexistent-tunx")
		t.Cleanup(func() { systemBashCompletionPath = origSys })

		baseDir := filepath.Join(home, ".tunx")
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(baseDir, "tunx.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runUninstall(true); err != nil {
			t.Fatalf("runUninstall with existing baseDir failed: %v", err)
		}
		if _, err := os.Stat(baseDir); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, err=%v", baseDir, err)
		}
	})
}

func TestApplyPromptPort(t *testing.T) {
	cfg := &config.Config{
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 443,
			config.ProtoHYPT: 8443,
		},
	}

	var warnBuf bytes.Buffer

	applyPromptPort(cfg, "VLESS-TCP-Reality", config.ProtoVLPT, 443, "0", &warnBuf)
	if _, exists := cfg.Ports[config.ProtoVLPT]; exists {
		t.Fatalf("expected entering 0 to delete port, got %v", cfg.Ports[config.ProtoVLPT])
	}
	if warnBuf.Len() != 0 {
		t.Fatalf("unexpected warning for 0: %q", warnBuf.String())
	}

	applyPromptPort(cfg, "Hysteria2", config.ProtoHYPT, 0, "", &warnBuf)
	if _, exists := cfg.Ports[config.ProtoHYPT]; exists {
		t.Fatalf("expected empty input with defPort=0 to delete port, got %v", cfg.Ports[config.ProtoHYPT])
	}

	applyPromptPort(cfg, "TUIC v5", config.ProtoTUPT, 0, "10443", &warnBuf)
	if cfg.Ports[config.ProtoTUPT] != 10443 {
		t.Fatalf("expected TUIC port 10443, got %d", cfg.Ports[config.ProtoTUPT])
	}
	if warnBuf.Len() != 0 {
		t.Fatalf("unexpected warning for valid port: %q", warnBuf.String())
	}

	for _, bad := range []string{"abc", "-5", "65536"} {
		warnBuf.Reset()
		applyPromptPort(cfg, "TUIC v5", config.ProtoTUPT, 0, bad, &warnBuf)
		if !strings.Contains(warnBuf.String(), "[WARN]") || !strings.Contains(warnBuf.String(), bad) {
			t.Fatalf("expected warning mentioning %q, got %q", bad, warnBuf.String())
		}
		if cfg.Ports[config.ProtoTUPT] != 10443 {
			t.Fatalf("invalid input %q modified existing port to %d", bad, cfg.Ports[config.ProtoTUPT])
		}
	}
}

func TestInstallFilesPreservesPermissions(t *testing.T) {
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "cert.crt")
	keyPath := filepath.Join(dir, "private.key")
	newPath := filepath.Join(dir, "extra.txt")

	if err := os.WriteFile(pubPath, []byte("old-cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("old-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubBefore, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	keyBefore, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	files := []replacement{
		{path: pubPath, data: []byte("new-cert")},
		{path: keyPath, data: []byte("new-key")},
		{path: newPath, data: []byte("new-extra")},
	}

	calls := 0
	err = installFiles(files, func() error {
		calls++
		if calls == 1 {
			return errors.New("activate failed")
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected activate error")
	}
	if b, err := os.ReadFile(pubPath); err != nil || string(b) != "old-cert" {
		t.Fatalf("pubPath after rollback = %q, err=%v", string(b), err)
	}
	if b, err := os.ReadFile(keyPath); err != nil || string(b) != "old-key" {
		t.Fatalf("keyPath after rollback = %q, err=%v", string(b), err)
	}
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatalf("expected newPath to be removed on rollback, err=%v", err)
	}
	pubAfterRollback, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	keyAfterRollback, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if pubAfterRollback.Mode().Perm() != pubBefore.Mode().Perm() {
		t.Fatalf("pubPath rollback mode = %o, want %o", pubAfterRollback.Mode().Perm(), pubBefore.Mode().Perm())
	}
	if keyAfterRollback.Mode().Perm() != keyBefore.Mode().Perm() {
		t.Fatalf("keyPath rollback mode = %o, want %o", keyAfterRollback.Mode().Perm(), keyBefore.Mode().Perm())
	}

	if err := installFiles(files, func() error { return nil }); err != nil {
		t.Fatalf("installFiles failed: %v", err)
	}
	pubAfter, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	keyAfter, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if pubAfter.Mode().Perm() != pubBefore.Mode().Perm() {
		t.Fatalf("pubPath mode = %o, want %o", pubAfter.Mode().Perm(), pubBefore.Mode().Perm())
	}
	if keyAfter.Mode().Perm() != keyBefore.Mode().Perm() {
		t.Fatalf("keyPath mode = %o, want %o", keyAfter.Mode().Perm(), keyBefore.Mode().Perm())
	}
	if runtime.GOOS != "windows" {
		if pubAfter.Mode().Perm() != 0o644 {
			t.Fatalf("expected 0644 on pubPath, got %o", pubAfter.Mode().Perm())
		}
		if keyAfter.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on keyPath, got %o", keyAfter.Mode().Perm())
		}
	}
}
