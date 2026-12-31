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
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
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
	)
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
	wantArgs := `command_args="tunnel --token a\$(id)\` + "`whoami\\`" + `\$HOME'\"\\b --path /tmp/with space/argo.log "` + "\n"
	if !strings.Contains(rc, wantArgs) {
		t.Errorf("expected escaped command_args %q in:\n%s", wantArgs, rc)
	}
	if strings.Contains(rc, `'\''`) || strings.Contains(rc, `'/tmp/with space/argo.log'`) {
		t.Errorf("command_args must not wrap arguments in literal single quotes:\n%s", rc)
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

func TestDetachedStopPatternCoversAllManagedServices(t *testing.T) {
	baseDir := "/home/user/.tunx"
	cases := []struct {
		name    string
		binPath string
		args    []string
		want    string
	}{
		{"tunx-renew", "/usr/local/bin/tunx", []string{"renew-daemon", baseDir}, "tunx renew-daemon " + baseDir},
		{"xr", baseDir + "/xray", []string{"run", "-c", baseDir + "/xr.json"}, baseDir + "/xray run -c "},
		{"sb", baseDir + "/sing-box", []string{"run", "-c", baseDir + "/sb.json"}, baseDir + "/sing-box run -c "},
		{"tunx-hy2", baseDir + "/hysteria2", []string{"server", "-c", baseDir + "/hy2.yaml"}, baseDir + "/hysteria2 server "},
		{"snell", baseDir + "/snell-server", []string{"-c", baseDir + "/snell.conf"}, baseDir + "/snell-server -c "},
		{"tunx-naive", baseDir + "/caddy", []string{"run", "--config", baseDir + "/naive.caddyfile"}, baseDir + "/caddy run --config "},
		{"argo", baseDir + "/cloudflared", []string{"tunnel", "run"}, baseDir + "/cloudflared tunnel "},
		{"tunx-sub", "/usr/local/bin/tunx", []string{"serve-sub"}, "tunx serve-sub"},
	}
	for _, tc := range cases {
		got, err := detachedStopPattern(tc.name, tc.binPath, tc.args)
		if err != nil {
			t.Fatalf("detachedStopPattern(%q): unexpected err %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("detachedStopPattern(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
	if _, err := detachedStopPattern("tunx-renew", "/usr/local/bin/tunx", []string{"renew-daemon"}); err == nil {
		t.Fatal("expected error for tunx-renew without directory arg")
	}
}

func TestWaitPIDsExitTreatsZombieAsExited(t *testing.T) {
	procRoot := t.TempDir()
	zombieDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(zombieDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(zombieDir, "stat"), []byte("4242 (tunx (sub)) Z 1 4242 4242 0 -1 4194304\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	waitPIDsExit(procRoot, []int{4242}, 2*time.Second)
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("waitPIDsExit stalled %v on zombie process", elapsed)
	}

	aliveDir := filepath.Join(procRoot, "4243")
	if err := os.MkdirAll(aliveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aliveDir, "stat"), []byte("4243 (xray) S 1 4243 4243 0 -1 4194304\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !isProcPIDAlive(procRoot, 4243) {
		t.Fatal("expected sleeping process state 'S' to be considered alive")
	}
	if isProcPIDAlive(procRoot, 4242) {
		t.Fatal("expected zombie process state 'Z' to be considered exited")
	}
	if isProcPIDAlive(procRoot, 99999) {
		t.Fatal("expected missing /proc/<pid> to be considered exited")
	}
}

func TestAnchoredProcessMatchingAndPgrepArgs(t *testing.T) {
	baseDir := "/home/user/.tunx"
	procRoot := t.TempDir()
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

	writeProc("201", baseDir+"/tunx\x00serve-sub\x00")
	writeProc("202", "/usr/local/bin/tunx\x00serve-sub\x00")
	writeProc("203", "tunx\x00serve-sub\x00")
	writeProc("204", "/usr/bin/vim\x00serve-sub\x00")
	writeProc("205", "/bin/sh\x00-c\x00"+baseDir+"/tunx serve-sub\x00")
	writeProc("206", baseDir+"/tunx\x00serve-sub\x00--extra\x00")
	writeProc("207", baseDir+"/tunx\x00renew-daemon\x00"+baseDir+"\x00")
	writeProc("208", "/usr/local/bin/tunx\x00renew-daemon\x00"+baseDir+"\x00")
	writeProc("209", baseDir+"/tunx\x00renew-daemon\x00"+baseDir+"-other\x00")
	writeProc("210", baseDir+"/tunx\x00renew-daemon\x00"+baseDir+"/sub\x00")
	writeProc("211", "/usr/bin/grep\x00renew-daemon\x00"+baseDir+"\x00")

	for _, pat := range []string{serveSubPattern(), "serve-sub"} {
		got, err := findMatchingPIDs(procRoot, pat, 1)
		if err != nil {
			t.Fatalf("findMatchingPIDs(%q): %v", pat, err)
		}
		sort.Ints(got)
		if want := []int{201, 202, 203}; !reflect.DeepEqual(got, want) {
			t.Errorf("findMatchingPIDs(%q) = %v, want %v", pat, got, want)
		}
	}

	for _, pat := range []string{renewDaemonPattern(baseDir), " renew-daemon " + baseDir} {
		got, err := findMatchingPIDs(procRoot, pat, 1)
		if err != nil {
			t.Fatalf("findMatchingPIDs(%q): %v", pat, err)
		}
		sort.Ints(got)
		if want := []int{207, 208}; !reflect.DeepEqual(got, want) {
			t.Errorf("findMatchingPIDs(%q) = %v, want %v", pat, got, want)
		}
	}

	args := pgrepArgs(renewDaemonPattern(baseDir))
	if len(args) != 3 || args[0] != "-f" || args[1] != "--" {
		t.Fatalf("unexpected pgrepArgs prefix: %v", args)
	}
	renewRe := regexp.MustCompile(args[2])
	for _, match := range []string{
		baseDir + "/tunx renew-daemon " + baseDir,
		"tunx renew-daemon " + baseDir,
	} {
		if !renewRe.MatchString(match) {
			t.Errorf("renew pgrep regex %q failed to match %q", args[2], match)
		}
	}
	for _, noMatch := range []string{
		baseDir + "/tunx renew-daemon /home/user/Xtunx",
		baseDir + "/tunx renew-daemon " + baseDir + "-other",
		"bash -c " + baseDir + "/tunx renew-daemon " + baseDir,
	} {
		if renewRe.MatchString(noMatch) {
			t.Errorf("renew pgrep regex %q unexpectedly matched %q", args[2], noMatch)
		}
	}

	subArgs := pgrepArgs(serveSubPattern())
	if len(subArgs) != 3 || subArgs[0] != "-f" || subArgs[1] != "--" {
		t.Fatalf("unexpected serve-sub pgrepArgs: %v", subArgs)
	}
	subRe := regexp.MustCompile(subArgs[2])
	if !subRe.MatchString(baseDir+"/tunx serve-sub") || !subRe.MatchString("tunx serve-sub") {
		t.Errorf("serve-sub pgrep regex %q failed to match valid cmdlines", subArgs[2])
	}
	for _, noMatch := range []string{
		"vim serve-sub",
		"bash -c " + baseDir + "/tunx serve-sub",
		baseDir + "/tunx serve-sub --extra",
	} {
		if subRe.MatchString(noMatch) {
			t.Errorf("serve-sub pgrep regex %q unexpectedly matched %q", subArgs[2], noMatch)
		}
	}

	pathArgs := pgrepArgs("/home/user/.tunx+1/xray")
	if pathArgs[0] != "-f" || pathArgs[1] != "--" {
		t.Fatalf("unexpected path pgrepArgs: %v", pathArgs)
	}
	pathRe := regexp.MustCompile(pathArgs[2])
	if !pathRe.MatchString("/home/user/.tunx+1/xray run -c /home/user/.tunx+1/xr.json") {
		t.Errorf("path pgrep regex %q failed to match literal path", pathArgs[2])
	}
	if pathRe.MatchString("/home/user/Xtunx1/xray run -c x") {
		t.Errorf("path pgrep regex %q failed to escape regex metacharacters", pathArgs[2])
	}
}
