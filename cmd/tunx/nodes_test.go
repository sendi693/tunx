package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"tunx/internal/config"
)

func TestNodePreview(t *testing.T) {
	old := &config.Config{Ports: map[config.ProtoKey]int{config.ProtoVLPT: 443, config.ProtoHYPT: 8443}, SubID: "private-token"}
	next := *old
	next.Ports = map[config.ProtoKey]int{config.ProtoVLPT: 9443, config.ProtoVMPT: 12345}
	next.SubEnabled = true
	next.SubPort = 18080
	for _, l := range []language{"en", "zh"} {
		got := nodePreview(l, old, &next)
		for _, want := range []string{l.pick("Review changes", "变更预览"), ":443 → :9443", "- Hysteria2 :8443", "+ VMess-WS :12345", "18080"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in %s", want, got)
			}
		}
		if strings.Contains(got, old.SubID) {
			t.Fatal("preview revealed subscription token")
		}
	}
}

func TestNodePortInput(t *testing.T) {
	for input, want := range map[string]int{"\n": 443, "0\n65536\nbad\n9000\n": 9000, "Q\n": 0, "": 0} {
		p, ok := askPort(bufio.NewReader(strings.NewReader(input)), "en", "node", 443)
		if p != want || ok != (want != 0) {
			t.Fatalf("input %q: %d %t", input, p, ok)
		}
	}
}

func TestSaveNodesWithoutDeploymentAndRollback(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.InitBaseConfig(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Ports[config.ProtoVLPT] = 443
	cfg.NamePrefix = "keep"
	cfg.SubEnabled = true
	cfg.SubPort = 18080
	old := runDeploy
	t.Cleanup(func() { runDeploy = old })
	failed := errors.New("deployment failed")
	calls := 0
	runDeploy = func(context.Context, *config.Config) error { calls++; return failed }
	if err := persistNodes(nil, cfg, nil, os.ErrNotExist, false, false); err != nil || calls != 0 {
		t.Fatalf("save only: %v calls %d", err, calls)
	}
	path := config.ConfigFilePath(dir)
	prev, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Ports[config.ProtoVLPT] = 9443
	if err := persistNodes(nil, cfg, prev, nil, true, false); !errors.Is(err, failed) || calls != 1 {
		t.Fatalf("deployment: %v calls %d", err, calls)
	}
	got, err := config.LoadFileConfig(dir)
	if err != nil || got.Protocols["vless_reality"] != 443 || got.NamePrefix != "keep" || got.Subscription.Port != 18080 {
		t.Fatal("failed to restore saved settings", err)
	}
}
