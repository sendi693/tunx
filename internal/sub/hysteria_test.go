package sub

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
	"tunx/internal/hysteria"
)

// Exercise the generated proxy with only loopback sockets. The destination
// is deliberately rejected by the server ACL after QUIC authentication.
func TestMihomoNativeHY2(t *testing.T) {
	hy, mihomo := os.Getenv("TUNX_TEST_HYSTERIA2"), os.Getenv("TUNX_TEST_MIHOMO")
	if hy == "" || mihomo == "" {
		t.Skip("set TUNX_TEST_HYSTERIA2 and TUNX_TEST_MIHOMO")
	}
	dir := t.TempDir()
	cert, key, err := core.EnsureSelfSignedCert(dir, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	pin, b64, err := core.CertPinSHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	cfg := &config.Config{UUID: "test-password", Ports: map[config.ProtoKey]int{config.ProtoHYPT: port}, HYJumpPort: "off", HY2Obfs: "test-obfs-secret"}
	data, err := hysteria.BuildConfig(cfg, cert, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := filepath.Join(dir, "hy2.yaml")
	data = bytes.Replace(data, []byte("listen: :"), []byte("listen: 127.0.0.1:"), 1)
	if !bytes.Contains(data, []byte("listen: 127.0.0.1:")) {
		t.Fatal("expected loopback")
	}
	if err := os.WriteFile(server, data, 0600); err != nil {
		t.Fatal(err)
	}
	out := nodeOutputs{}
	out.addSingboxHysteria2(cfg, "127.0.0.1", "127.0.0.1", "", pin, b64, "example.org")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local := listener.Addr().(*net.TCPAddr)
	listener.Close()
	client := filepath.Join(dir, "mihomo.yaml")
	data, err = yaml.Marshal(map[string]any{"port": local.Port, "allow-lan": false, "proxies": out.clashProxies, "rules": []string{"MATCH,hysteria2"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var serverLog, clientLog bytes.Buffer
	srv := exec.CommandContext(ctx, hy, hysteria.Args(server)...)
	cli := exec.CommandContext(ctx, mihomo, "-d", dir, "-f", client)
	srv.Stdout, srv.Stderr = &serverLog, &serverLog
	cli.Stdout, cli.Stderr = &clientLog, &clientLog
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(); err != nil {
		cancel()
		srv.Wait()
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	conn, err := net.DialTimeout("tcp", local.String(), time.Second)
	if err == nil {
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(conn, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
		conn.Read(make([]byte, 512))
		time.Sleep(time.Second)
		conn.Close()
	}
	cancel()
	cli.Wait()
	srv.Wait()
	if !strings.Contains(serverLog.String(), "client connected") {
		t.Fatalf("no client authenticated: %v\n%s\n%s", err, serverLog.String(), clientLog.String())
	}
}
