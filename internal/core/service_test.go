package core

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestCertPinSHA256(t *testing.T) {
	dir := t.TempDir()
	certPath, _, err := EnsureSelfSignedCert(dir, "example.com")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}

	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("expected valid PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	wantCertSum := sha256.Sum256(block.Bytes)
	wantHex := hex.EncodeToString(wantCertSum[:])
	wantCertB64 := base64.StdEncoding.EncodeToString(wantCertSum[:])

	wantSPKISum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	wantSPKIB64 := base64.StdEncoding.EncodeToString(wantSPKISum[:])

	gotHex, gotB64, err := CertPinSHA256(certPath)
	if err != nil {
		t.Fatalf("CertPinSHA256: %v", err)
	}
	if gotHex != wantHex {
		t.Errorf("hexPin = %q, want %q", gotHex, wantHex)
	}
	if gotB64 != wantSPKIB64 {
		t.Errorf("b64Pin = %q, want SPKI sha256 %q", gotB64, wantSPKIB64)
	}
	if gotB64 == wantCertB64 {
		t.Errorf(
			"b64Pin unexpectedly equals full cert DER sha256 instead of SPKI sha256",
		)
	}
}

func TestCertPinSHA256InvalidInputs(t *testing.T) {
	dir := t.TempDir()

	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CertPinSHA256(badPEM); err == nil {
		t.Error("expected error for invalid PEM")
	}

	badDER := filepath.Join(dir, "bad_der.pem")
	pemBytes := pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")},
	)
	if err := os.WriteFile(badDER, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CertPinSHA256(badDER); err == nil {
		t.Error("expected error for invalid x509 DER")
	}
}

func TestEnsureSelfSignedCertRegeneratesOnCNChange(t *testing.T) {
	dir := t.TempDir()

	certPath, _, err := EnsureSelfSignedCert(dir, "apple.com")
	if err != nil {
		t.Fatalf("initial EnsureSelfSignedCert: %v", err)
	}
	firstPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read first cert: %v", err)
	}

	// Same CN should reuse the existing certificate without rewriting it.
	if _, _, err := EnsureSelfSignedCert(dir, "apple.com"); err != nil {
		t.Fatalf("reuse EnsureSelfSignedCert: %v", err)
	}
	secondPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read reused cert: %v", err)
	}
	if string(secondPEM) != string(firstPEM) {
		t.Fatal(
			"expected existing certificate to be reused when CN is unchanged",
		)
	}

	// Empty CN should also preserve the existing valid certificate.
	if _, _, err := EnsureSelfSignedCert(dir); err != nil {
		t.Fatalf("empty CN EnsureSelfSignedCert: %v", err)
	}
	thirdPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read preserved cert: %v", err)
	}
	if string(thirdPEM) != string(firstPEM) {
		t.Fatal(
			"expected existing certificate to be preserved when CN is omitted",
		)
	}

	// Changing CN should regenerate cert.crt with the new domain.
	if _, _, err := EnsureSelfSignedCert(dir, "updated.example.org"); err != nil {
		t.Fatalf("updated CN EnsureSelfSignedCert: %v", err)
	}
	updatedPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read updated cert: %v", err)
	}
	if string(updatedPEM) == string(firstPEM) {
		t.Fatal("expected certificate to regenerate when CN changed")
	}
	block, _ := pem.Decode(updatedPEM)
	if block == nil {
		t.Fatal("expected valid PEM block after regeneration")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse updated cert: %v", err)
	}
	if cert.Subject.CommonName != "updated.example.org" {
		t.Fatalf(
			"CommonName = %q, want updated.example.org",
			cert.Subject.CommonName,
		)
	}
}

func TestStopAllProcessMatchingExcludesSelfAndTunx(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(
			"process discovery reads a synthetic /proc tree and Unix-style paths",
		)
	}
	procRoot := t.TempDir()
	baseDir := "/home/user/.tunx"

	writeProc := func(pid, cmdline string) {
		t.Helper()
		pdir := filepath.Join(procRoot, pid)
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeProc("101", baseDir+"/xray\x00run\x00-c\x00"+baseDir+"/xr.json\x00")
	writeProc(
		"102",
		baseDir+"/sing-box\x00run\x00-c\x00"+baseDir+"/sb.json\x00",
	)
	writeProc("103", baseDir+"/cloudflared\x00tunnel\x00run\x00")
	writeProc("104", baseDir+"/tunx\x00serve-sub\x00")
	writeProc("105", baseDir+"/tunx\x00ui\x00--listen\x00127.0.0.1:18081\x00")
	writeProc("106", baseDir+"/tunx\x00down\x00")
	writeProc(
		"107",
		baseDir+"/xray\x00run\x00-c\x00"+baseDir+"/xr.json\x00",
	) // selfPID
	writeProc(
		"108",
		baseDir+"/snell-server\x00-c\x00"+baseDir+"/snell.conf\x00",
	)
	writeProc(
		"109",
		baseDir+"/caddy\x00run\x00--config\x00"+baseDir+"/naive.caddyfile\x00"+
			"--adapter\x00caddyfile\x00",
	)

	var matched []int
	for _, pat := range stopProcessPatterns(baseDir) {
		pids, err := findMatchingPIDs(procRoot, pat, 107)
		if err != nil {
			t.Fatalf("findMatchingPIDs(%q): %v", pat, err)
		}
		matched = append(matched, pids...)
	}
	sort.Ints(matched)

	want := []int{101, 102, 103, 104, 108, 109}
	if !reflect.DeepEqual(matched, want) {
		t.Fatalf("matched PIDs = %v, want %v", matched, want)
	}

	wantServices := []string{"tunx-renew", "xr", "sb", "tunx-hy2", "snell", "tunx-naive", "argo", "tunx-sub"}
	if !reflect.DeepEqual(managedServices, wantServices) {
		t.Fatalf("managedServices = %v, want %v", managedServices, wantServices)
	}
}

func TestRenderSystemdUnit(t *testing.T) {
	unit, err := renderSystemdUnit(serviceSpec{
		Name:    "xr",
		BinPath: "/root/.tunx/xray",
		Args:    []string{"run", "-c", "/root/.tunx/xr.json"},
		HomeDir: "/root",
	})
	if err != nil {
		t.Fatalf("renderSystemdUnit: %v", err)
	}
	for _, want := range []string{
		"Description=xr service\n",
		"Environment=HOME=/root\n",
		"ExecStart=/root/.tunx/xray run -c /root/.tunx/xr.json\n",
		"WantedBy=multi-user.target\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}

	// Default HomeDir and empty Args (no trailing space on ExecStart).
	noArgsUnit, err := renderSystemdUnit(serviceSpec{
		Name:    "tunx-sub",
		BinPath: "/usr/local/bin/tunx",
	})
	if err != nil {
		t.Fatalf("renderSystemdUnit no-args: %v", err)
	}
	if !strings.Contains(noArgsUnit, "Environment=HOME=/root\n") {
		t.Errorf("expected default HOME=/root:\n%s", noArgsUnit)
	}
	if !strings.Contains(noArgsUnit, "ExecStart=/usr/local/bin/tunx\n") {
		t.Errorf(
			"expected clean ExecStart without trailing space:\n%s",
			noArgsUnit,
		)
	}
}

func TestRenderSystemdUnitQuoting(t *testing.T) {
	unit, err := renderSystemdUnit(serviceSpec{
		Name:    "argo",
		BinPath: "/opt/my bin/cloudflared",
		Args: []string{
			"tunnel",
			"--logfile",
			`/var/log/argo "test"\dir/a$b%c;d.log`,
			"--empty",
			"",
		},
		HomeDir: "/home/my user",
	})
	if err != nil {
		t.Fatalf("renderSystemdUnit quoting: %v", err)
	}

	wantHome := `Environment="HOME=/home/my user"` + "\n"
	if !strings.Contains(unit, wantHome) {
		t.Errorf("expected quoted HomeEnv %q in:\n%s", wantHome, unit)
	}
	wantExec := `ExecStart="/opt/my bin/cloudflared" tunnel --logfile "/var/log/argo \"test\"\\dir/a$$b%%c;d.log" --empty ""` + "\n"
	if !strings.Contains(unit, wantExec) {
		t.Errorf("expected quoted ExecStart %q in:\n%s", wantExec, unit)
	}
}

func TestRenderOpenRCScript(t *testing.T) {
	rc, err := renderOpenRCScript(serviceSpec{
		Name:    "sb",
		BinPath: "/root/.tunx/sing-box",
		Args:    []string{"run", "-c", "/root/.tunx/sb.json"},
	})
	if err != nil {
		t.Fatalf("renderOpenRCScript: %v", err)
	}
	for _, want := range []string{
		"#!/sbin/openrc-run\n",
		`description="sb service"` + "\n",
		`command="/root/.tunx/sing-box"` + "\n",
		`command_args="run -c /root/.tunx/sb.json"` + "\n",
		`pidfile="/run/sb.pid"` + "\n",
	} {
		if !strings.Contains(rc, want) {
			t.Errorf("openrc script missing %q:\n%s", want, rc)
		}
	}
}

func TestRenderOpenRCScriptQuoting(t *testing.T) {
	rc, err := renderOpenRCScript(serviceSpec{
		Name:    "argo",
		BinPath: `/opt/my dir/cloudflared$1`,
		Args: []string{
			"tunnel",
			"--token",
			`a$(id)` + "`whoami`" + `$HOME'"\b`,
			"--path",
			"/tmp/with space/argo.log",
			"",
		},
	})
	if err != nil {
		t.Fatalf("renderOpenRCScript quoting: %v", err)
	}

	wantCmd := `command="/opt/my dir/cloudflared\$1"` + "\n"
	if !strings.Contains(rc, wantCmd) {
		t.Errorf("expected escaped command %q in:\n%s", wantCmd, rc)
	}
	wantArgs := `command_args="tunnel --token 'a\$(id)\` + "`whoami\\`" + `\$HOME'\\''\"\\b' --path '/tmp/with space/argo.log' ''"` + "\n"
	if !strings.Contains(rc, wantArgs) {
		t.Errorf("expected escaped command_args %q in:\n%s", wantArgs, rc)
	}
}

func TestRenderServiceValidation(t *testing.T) {
	badSpecs := []serviceSpec{
		{Name: "", BinPath: "/usr/bin/xray"},
		{Name: "../evil", BinPath: "/usr/bin/xray"},
		{Name: "xr;id", BinPath: "/usr/bin/xray"},
		{Name: "xr\nExecStart=/bin/sh", BinPath: "/usr/bin/xray"},
		{Name: "xr", BinPath: ""},
		{Name: "xr", BinPath: "/usr/bin/xray\nExecStart=/bin/sh"},
		{Name: "xr", BinPath: "/usr/bin/xray", HomeDir: "/root\nUser=nobody"},
		{
			Name:    "xr",
			BinPath: "/usr/bin/xray",
			Args:    []string{"run", "bad\x00arg"},
		},
	}
	for _, spec := range badSpecs {
		if _, err := renderSystemdUnit(spec); err == nil {
			t.Errorf("renderSystemdUnit(%+v): expected error, got nil", spec)
		}
		if _, err := renderOpenRCScript(spec); err == nil {
			t.Errorf("renderOpenRCScript(%+v): expected error, got nil", spec)
		}
	}
}

func TestReusedPrivateKey(t *testing.T) {
	dir := t.TempDir()
	_, key, err := EnsureSelfSignedCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureSelfSignedCert(dir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("key permissions %v", info.Mode())
	}
	if err := os.WriteFile(key, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureSelfSignedCert(dir); err == nil {
		t.Fatal("accepted invalid private key")
	}
}

func TestResolveTLSCertCustomAndFallback(t *testing.T) {
	customDir := t.TempDir()
	customCert, customKey, err := EnsureSelfSignedCert(customDir, "custom.example.org")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert(custom): %v", err)
	}

	baseDir := t.TempDir()
	certPath, keyPath, err := ResolveTLSCert(baseDir, customCert, customKey, "")
	if err != nil {
		t.Fatalf("ResolveTLSCert(custom): %v", err)
	}
	if certPath != customCert || keyPath != customKey {
		t.Fatalf("ResolveTLSCert(custom) = (%q, %q), want (%q, %q)", certPath, keyPath, customCert, customKey)
	}

	if _, _, err := ResolveTLSCert(baseDir, customCert, "", ""); err == nil {
		t.Fatal("expected error when only tls_cert is configured")
	}
	otherDir := t.TempDir()
	_, otherKey, err := EnsureSelfSignedCert(otherDir, "other.example.org")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert(other): %v", err)
	}
	if _, _, err := ResolveTLSCert(baseDir, customCert, otherKey, ""); err == nil {
		t.Fatal("expected error for a mismatched custom certificate/key pair")
	}

	certPath, keyPath, err = ResolveTLSCert(baseDir, "", "", "fallback.example.org")
	if err != nil {
		t.Fatalf("ResolveTLSCert(fallback): %v", err)
	}
	if certPath != filepath.Join(baseDir, "cert.crt") || keyPath != filepath.Join(baseDir, "private.key") {
		t.Fatalf("ResolveTLSCert(fallback) = (%q, %q)", certPath, keyPath)
	}
}

func TestHysteriaRealtimeUnit(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		unit, err := renderSystemdUnit(serviceSpec{Name: "tunx-hy2", BinPath: "/opt/hysteria2", Realtime: enabled})
		if err != nil {
			t.Fatal(err)
		}
		for _, setting := range []string{"CPUSchedulingPolicy=rr", "CPUSchedulingPriority=99"} {
			if strings.Contains(unit, setting) != enabled {
				t.Fatalf("unexpected %s in unit %s", setting, unit)
			}
		}
	}
}

func TestRenderServicePreStartHook(t *testing.T) {
	pre := []string{"/usr/local/bin/tunx", "hy2-hop-sync", "8443", "20000:30000"}
	unit, err := renderSystemdUnit(serviceSpec{
		Name:     "tunx-hy2",
		BinPath:  "/opt/hysteria2",
		Args:     []string{"server", "-c", "/root/.tunx/hy2.yaml"},
		PreStart: pre,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "ExecStartPre=-/usr/local/bin/tunx hy2-hop-sync 8443 20000:30000\n") {
		t.Fatalf("systemd unit missing pre-start hook:\n%s", unit)
	}
	rc, err := renderOpenRCScript(serviceSpec{
		Name:     "tunx-hy2",
		BinPath:  "/opt/hysteria2",
		Args:     []string{"server", "-c", "/root/.tunx/hy2.yaml"},
		PreStart: pre,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rc, "pre_start() {") ||
		!strings.Contains(rc, "hy2-hop-sync 8443 20000:30000 || true") {
		t.Fatalf("openrc script missing pre_start hook:\n%s", rc)
	}
}

func TestCertificateTrustedBySystemRejectsSelfSigned(t *testing.T) {
	dir := t.TempDir()
	cert, _, err := EnsureSelfSignedCert(dir, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	if CertificateTrustedBySystem(cert, "example.org") {
		t.Fatal("self-signed certificate must not be system trusted")
	}
}
