package hysteria

import (
	"bytes"
	"context"
	"fmt"
	"gopkg.in/yaml.v3"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"tunx/internal/config"
	"tunx/internal/core"
)

func fixture() *config.Config {
	return &config.Config{UUID: "fallback", Ports: map[config.ProtoKey]int{config.ProtoHYPT: 8443}, Passwords: map[config.ProtoKey]string{config.ProtoHYPT: "test: pass #1"}, HY2Obfs: "test-obfs-secret", RealitySNI: "example.org", HY2BlockPrivate: true}
}
func TestNative(t *testing.T) {
	cfg := fixture()
	if cfg.HasSingbox() || !cfg.HasHysteria2() {
		t.Fatal("incorrect core selection")
	}
	raw, err := BuildConfig(cfg, "cert.crt", "private.key", nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["listen"] != ":8443" || doc["ignoreClientBandwidth"] != true || doc["congestion"].(map[string]any)["type"] != "bbr" || doc["auth"].(map[string]any)["password"] != cfg.Passwords[config.ProtoHYPT] || !bytes.Contains(raw, []byte("reject(10.0.0.0/8)")) {
		t.Fatal("incorrect native configuration")
	}
	windows := doc["quic"].(map[string]any)
	for _, stage := range []string{"init", "max"} {
		if windows[stage+"StreamReceiveWindow"] != 26843545 || windows[stage+"ConnReceiveWindow"] != 67108864 {
			t.Fatalf("unexpected QUIC windows: %v", windows)
		}
	}
	cfg.WarpPolicy = config.ParseWarpPolicy("s")
	if _, err := BuildConfig(cfg, "cert", "key", nil); err == nil {
		t.Fatal("unexpected direct fallback")
	}
	bridge, err := NewBridge(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = BuildConfig(cfg, "cert", "key", bridge)
	if err != nil || !bytes.Contains(raw, []byte(bridge.Password)) || !bytes.Contains(raw, []byte(fmt.Sprintf("127.0.0.1:%d", bridge.Port))) {
		t.Fatal("missing WARP bridge")
	}
}

func TestMasqueradeAvoidsSelfProxyForACMEAndCustomTLS(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, err := core.EnsureSelfSignedCert(dir, "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}

	getProxyURL := func(t *testing.T, cfg *config.Config) string {
		t.Helper()
		raw, err := BuildConfig(cfg, certPath, keyPath, nil)
		if err != nil {
			t.Fatalf("BuildConfig: %v", err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		masq, _ := doc["masquerade"].(map[string]any)
		proxy, _ := masq["proxy"].(map[string]any)
		url, _ := proxy["url"].(string)
		return url
	}

	selfSigned := fixture()
	selfSigned.RealitySNI = "www.microsoft.com"
	if got := getProxyURL(t, selfSigned); got != "https://vpn.example.com" {
		t.Fatalf("self-signed masquerade url = %q, want https://vpn.example.com", got)
	}

	acmeCfg := fixture()
	acmeCfg.ACME = &config.ACMEConfig{Domain: "vpn.example.com", Email: "a@example.com", AgreeTOS: true}
	acmeCfg.RealitySNI = "www.microsoft.com"
	if got := getProxyURL(t, acmeCfg); got != "https://www.microsoft.com" {
		t.Fatalf("ACME masquerade url = %q, want https://www.microsoft.com", got)
	}

	acmeCfg.RealitySNI = ""
	if got := getProxyURL(t, acmeCfg); got != "https://apple.com" {
		t.Fatalf("ACME empty SNI masquerade url = %q, want https://apple.com", got)
	}
	acmeCfg.RealitySNI = "vpn.example.com"
	if got := getProxyURL(t, acmeCfg); got != "https://apple.com" {
		t.Fatalf("ACME self-domain SNI masquerade url = %q, want https://apple.com", got)
	}

	customCfg := fixture()
	customCfg.TLSCert = certPath
	customCfg.TLSKey = keyPath
	customCfg.RealitySNI = "www.microsoft.com"
	if got := getProxyURL(t, customCfg); got != "https://www.microsoft.com" {
		t.Fatalf("custom TLS masquerade url = %q, want https://www.microsoft.com", got)
	}
	customCfg.RealitySNI = ""
	if got := getProxyURL(t, customCfg); got != "https://apple.com" {
		t.Fatalf("custom TLS empty SNI masquerade url = %q, want https://apple.com", got)
	}
}

func TestOfficialHandshake(t *testing.T) {
	bin := os.Getenv("TUNX_TEST_HYSTERIA2")
	if bin == "" {
		t.Skip("set TUNX_TEST_HYSTERIA2 to the official binary")
	}
	cfg := fixture()
	dir := t.TempDir()
	cert, key, err := core.EnsureSelfSignedCert(dir, cfg.RealitySNI)
	if err != nil {
		t.Fatal(err)
	}
	pin, _, err := core.CertPinSHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := sock.LocalAddr().String()
	sock.Close()
	cfg.WarpPolicy = config.ParseWarpPolicy("s")
	bridge, err := NewBridge(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := BuildConfig(cfg, cert, key, bridge)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(":8443"), []byte(addr), 1)
	server := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(server, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, Args(server)...)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	client := filepath.Join(dir, "client.yaml")
	data, err := yaml.Marshal(map[string]any{"server": addr, "auth": cfg.Passwords[config.ProtoHYPT], "tls": map[string]any{"sni": cfg.RealitySNI, "pinSHA256": pin, "ca": cert}, "obfs": map[string]any{"type": "salamander", "salamander": map[string]string{"password": cfg.HY2Obfs}}, "socks5": map[string]string{"listen": "127.0.0.1:0"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client, data, 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	cctx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	output, _ := exec.CommandContext(cctx, bin, "client", "--disable-update-check", "-c", client).CombinedOutput()
	if !strings.Contains(string(output), "connected to server") {
		t.Fatalf("no authentication confirmation: %s", output)
	}
}
