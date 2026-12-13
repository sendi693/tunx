package sub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/singbox"
)

func TestNaiveSubscriptions(t *testing.T) {
	dir := t.TempDir()
	cert, key, err := core.EnsureSelfSignedCert(dir, "naive.example.org")
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	public := read(cert)
	if err := os.WriteFile(cert, append(bytes.Clone(public), read(key)...), 0600); err != nil {
		t.Fatal(err)
	}
	const user, pass, ip = "user", "pa:ss@/ ?#", "2001:db8::1"
	cfg := &config.Config{BaseDir: dir, SubDir: filepath.Join(dir, "sub"), SubEnabled: true, SubID: "test", NamePrefix: "test name",
		Ports:     map[config.ProtoKey]int{config.ProtoNVPT: 11444},
		Usernames: map[config.ProtoKey]string{config.ProtoNVPT: user}, Passwords: map[config.ProtoKey]string{config.ProtoNVPT: pass}}
	if _, err := Generate(cfg, nil, nil, ip); err != nil {
		t.Fatal(err)
	}
	get := func(name string) []byte { return read(filepath.Join(cfg.SubDir, cfg.SubID, name)) }
	decode := func(name string) string {
		t.Helper()
		data, err := base64.StdEncoding.DecodeString(string(get(name)))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}
	u, err := url.Parse(decode("sub"))
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	if u.Scheme != "naive+https" || u.Hostname() != ip || u.Port() != "11444" || u.User.Username() != user || pw != pass || u.Query().Get("sni") != "naive.example.org" || u.Fragment != "test name-naive" {
		t.Fatal("incorrect Naive sharing link")
	}
	auth, query, ok := strings.Cut(strings.TrimPrefix(decode("sr"), "http2://"), "?")
	decoded, err := base64.RawStdEncoding.DecodeString(auth)
	if !ok || err != nil || string(decoded) != user+":"+pass+"@[2001:db8::1]:11444" || query != "peer=naive.example.org&uot=1#test%20name-naive" {
		t.Fatal("incorrect Shadowrocket link")
	}
	raw := get("singbox.json")
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("private key in subscription")
	}
	var doc sbClientConfig
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ob := range doc.Outbounds {
		if ob.Type != "naive" {
			continue
		}
		found = true
		if ob.Server != ip || ob.ServerPort != 11444 || ob.Username != user || ob.Password != pass || !ob.UDPOverTCP || ob.TLS == nil || !ob.TLS.Enabled || ob.TLS.Insecure || ob.TLS.ServerName != "naive.example.org" || ob.TLS.Certificate != string(public) || len(ob.TLS.CertificatePublicKeySHA256) != 0 {
			t.Fatal("incorrect Naive outbound or trust settings")
		}
	}
	if !found || !strings.Contains(strings.Join(doc.Outbounds[0].Outbounds, ","), "test name-naive") {
		t.Fatal("missing Naive selector entry")
	}
	if bytes.Contains(get("clash.yaml"), []byte("test name-naive")) {
		t.Fatal("Naive leaked into Clash")
	}
}

// TestNaiveLoopback requires a Cronet-enabled client build. Only the generated
// node and inbound are exercised, without downloading external routing data.
func TestNaiveLoopback(t *testing.T) {
	bin := os.Getenv("TUNX_NAIVE_BIN")
	if bin == "" {
		t.Skip("set TUNX_NAIVE_BIN to a Cronet-enabled sing-box build")
	}
	dir := t.TempDir()
	cert, key, err := core.EnsureSelfSignedCert(dir, "naive.example.org")
	if err != nil {
		t.Fatal(err)
	}
	port := func() int {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	cfg := &config.Config{BaseDir: dir, SubDir: filepath.Join(dir, "sub"), SubID: "test", SubEnabled: true, UUID: "test-credential", Ports: map[config.ProtoKey]int{config.ProtoNVPT: port()}}
	if _, err := Generate(cfg, nil, nil, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.SubDir, "test", "singbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc sbClientConfig
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var naive sbOutbound
	for _, o := range doc.Outbounds {
		if o.Type == "naive" {
			naive = o
		}
	}
	if naive.Type == "" {
		t.Fatal("no Naive outbound")
	}
	server := singbox.BuildConfig(cfg, &singbox.Keys{}, cert, key).Inbounds[0]
	server.Listen = "127.0.0.1"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	launch := func(name string, profile any, port int) {
		t.Helper()
		data, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, bin, "run", "-c", path)
		cmd.Dir = dir
		var log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cancel()
			cmd.Wait()
			if t.Failed() {
				t.Log(log.String())
			}
		})
		for i := 0; i < 50; i++ {
			c, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}).String(), 100*time.Millisecond)
			if err == nil {
				c.Close()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal(name + " did not start")
	}
	launch("server", map[string]any{"inbounds": []singbox.Inbound{server}}, server.ListenPort)
	local := port()
	launch("client", map[string]any{"inbounds": []sbInbound{{Type: "http", Listen: "127.0.0.1", ListenPort: local}}, "outbounds": []sbOutbound{naive}}, local)
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "naive-ok") }))
	defer dst.Close()
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: local}).String()})}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 6 * time.Second}).Get(dst.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "naive-ok" {
		t.Fatalf("unexpected proxy response %d: %v", resp.StatusCode, err)
	}
}
