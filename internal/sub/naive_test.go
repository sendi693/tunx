package sub

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/naive"
)

func TestNaiveTLSPreflight(t *testing.T) {
	cert := &x509.Certificate{DNSNames: []string{"*.example.org"}}
	for _, name := range []string{"", "*.example.org", "other.example.net"} {
		if err := ValidateNaiveTLS(cert, name); err == nil {
			t.Errorf("accepted unusable name %q", name)
		}
	}
	if err := ValidateNaiveTLS(cert, "test.example.org"); err != nil {
		t.Fatal(err)
	}
}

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
		Usernames: map[config.ProtoKey]string{config.ProtoNVPT: " " + user}, Passwords: map[config.ProtoKey]string{config.ProtoNVPT: pass + " "}}
	if _, err := Generate(cfg, config.PublicMaterials{}, ip); err != nil {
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

func TestNaiveUsesCustomCertificateAndConcreteWildcardSNI(t *testing.T) {
	customDir := t.TempDir()
	certPath, keyPath, err := core.EnsureSelfSignedCert(customDir, "*.custom.example")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	baseDir := t.TempDir()
	cfg := &config.Config{
		BaseDir:    baseDir,
		SubDir:     filepath.Join(baseDir, "sub"),
		SubID:      "test",
		SubEnabled: true,
		RealitySNI: "www.custom.example",
		TLSCert:    certPath,
		TLSKey:     keyPath,
		Ports:      map[config.ProtoKey]int{config.ProtoNVPT: 11444},
		Usernames:  map[config.ProtoKey]string{config.ProtoNVPT: "user"},
		Passwords:  map[config.ProtoKey]string{config.ProtoNVPT: "pass"},
	}
	if _, err := Generate(cfg, config.PublicMaterials{}, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.SubDir, cfg.SubID, "singbox.json"))
	if err != nil {
		t.Fatal(err)
	}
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
		if ob.TLS == nil || ob.TLS.ServerName != "www.custom.example" ||
			ob.TLS.Certificate != string(certPEM) {
			t.Fatalf("Naive did not use the custom certificate or concrete SNI: %#v", ob)
		}
	}
	if !found {
		t.Fatal("no Naive outbound")
	}

	cfg.RealitySNI = ""
	cfg.SubID = "wildcard"
	if _, err := Generate(cfg, config.PublicMaterials{}, "203.0.113.10"); err == nil ||
		!strings.Contains(err.Error(), "concrete hostname") {
		t.Fatalf("expected wildcard SNI error, got %v", err)
	}
}

func TestNaiveSystemTrustedCertOmitsEmbeddedPEM(t *testing.T) {
	orig := certificateTrustedBySystem
	certificateTrustedBySystem = func(_, _ string) bool { return true }
	t.Cleanup(func() { certificateTrustedBySystem = orig })

	dir := t.TempDir()
	if _, _, err := core.EnsureSelfSignedCert(dir, "acme.example.org"); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		BaseDir:    dir,
		SubDir:     filepath.Join(dir, "sub"),
		SubID:      "acme-naive",
		SubEnabled: true,
		RealitySNI: "acme.example.org",
		Ports:      map[config.ProtoKey]int{config.ProtoNVPT: 11444},
		Usernames:  map[config.ProtoKey]string{config.ProtoNVPT: "user"},
		Passwords:  map[config.ProtoKey]string{config.ProtoNVPT: "pass"},
	}
	if _, err := Generate(cfg, config.PublicMaterials{}, "203.0.113.10"); err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.SubDir, cfg.SubID, "singbox.json"))
	if err != nil {
		t.Fatal(err)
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
		if ob.TLS == nil || !ob.TLS.Enabled || ob.TLS.ServerName != "acme.example.org" {
			t.Fatalf("unexpected Naive TLS config: %#v", ob.TLS)
		}
		if ob.TLS.Certificate != "" || len(ob.TLS.CertificatePublicKeySHA256) != 0 {
			t.Fatalf("system-trusted ACME cert must not embed leaf PEM or pin: %#v", ob.TLS)
		}
	}
	if !found {
		t.Fatal("missing Naive outbound")
	}
}

func TestNaiveLoopback(t *testing.T) {
	clientBin := os.Getenv("TUNX_NAIVE_BIN")
	caddyBin := os.Getenv("TUNX_CADDY_BIN")
	if caddyBin == "" {
		t.Skip("set TUNX_CADDY_BIN to a Caddy forwardproxy build")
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
	if _, err := Generate(cfg, config.PublicMaterials{}, "127.0.0.1"); err != nil {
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
	var naiveOutbound sbOutbound
	for _, o := range doc.Outbounds {
		if o.Type == "naive" {
			naiveOutbound = o
		}
	}
	if naiveOutbound.Type == "" {
		t.Fatal("no Naive outbound")
	}
	if err := naive.EnsureCoverSite(dir); err != nil {
		t.Fatal(err)
	}
	serverText, err := naive.BuildConfig(cfg, cert, key, nil)
	if err != nil {
		t.Fatal(err)
	}

	serverText = strings.Replace(
		serverText,
		"\t\tprobe_resistance\n",
		"\t\tprobe_resistance\n\t\tacl {\n\t\t\tallow 127.0.0.1\n\t\t}\n",
		1,
	)
	serverText = strings.Replace(serverText, "\ttls ", "\tbind 127.0.0.1\n\ttls ", 1)
	serverPath := filepath.Join(dir, naive.ConfigFileName)
	if err := os.WriteFile(serverPath, []byte(serverText), 0o600); err != nil {
		t.Fatal(err)
	}
	clientPath := filepath.Join(dir, "client.json")
	clientProfile := map[string]any{
		"outbounds": []sbOutbound{naiveOutbound},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	launch := func(name, binPath string, args []string, port int) {
		t.Helper()
		cmd := exec.CommandContext(ctx, binPath, args...)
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
	launch("server", caddyBin, naive.Args(serverPath), cfg.Ports[config.ProtoNVPT])
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "naive-ok") }))
	defer dst.Close()
	t.Run("authentication", func(t *testing.T) {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(naiveOutbound.TLS.Certificate)) {
			t.Fatal("missing subscription certificate")
		}

		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			io.WriteString(w, "naive-ok")
		}))
		origin.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		origin.StartTLS()
		defer origin.Close()
		for _, tc := range []struct {
			name, password string
			allow          bool
		}{
			{"valid", naiveOutbound.Password, true},
			{"wrong-password", naiveOutbound.Password + "-invalid", false},
			{"anonymous", "", false},
			{"valid-again", naiveOutbound.Password, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				proxy := &url.URL{Scheme: "https", Host: fmt.Sprintf("127.0.0.1:%d", cfg.Ports[config.ProtoNVPT])}
				if tc.password != "" {
					proxy.User = url.UserPassword(naiveOutbound.Username, tc.password)
				}
				tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{
					RootCAs: roots, ServerName: naiveOutbound.TLS.ServerName,
				}}
				defer tr.CloseIdleConnections()
				before := hits.Load()
				resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get(origin.URL)
				if resp != nil {
					defer resp.Body.Close()
				}
				if !tc.allow {

					if err == nil || hits.Load() != before {
						t.Fatal("unauthorized request succeeded")
					}
					if ctx.Err() != nil || os.IsTimeout(err) {
						t.Fatal("inconclusive authentication timeout")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil || string(body) != "naive-ok" || hits.Load() != before+1 {
					t.Fatal("authenticated request did not reach the test origin")
				}
			})
		}
	})
	if clientBin == "" {
		t.Run("Cronet", func(t *testing.T) { t.Skip("set TUNX_NAIVE_BIN to a Cronet-enabled sing-box build") })
		return
	}
	local := port()
	clientProfile["inbounds"] = []sbInbound{{Type: "http", Listen: "127.0.0.1", ListenPort: local}}
	clientData, err := json.Marshal(clientProfile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientPath, clientData, 0o600); err != nil {
		t.Fatal(err)
	}
	launch("client", clientBin, []string{"run", "-c", clientPath}, local)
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
