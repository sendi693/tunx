package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
	"time"

	"tunx/internal/platform"
)

// EnsureSelfSignedCert generates a local ECDSA self-signed certificate using Go crypto/x509
// (eliminating external openssl dependency), regenerating when missing, expiring, or mismatched.
func EnsureSelfSignedCert(
	baseDir string,
	commonName ...string,
) (certPath, keyPath string, err error) {
	certPath = filepath.Join(baseDir, "cert.crt")
	keyPath = filepath.Join(baseDir, "private.key")
	wantCN := ""
	if len(commonName) > 0 {
		wantCN = strings.TrimSpace(commonName[0])
	}
	if _, e1 := os.Stat(certPath); e1 == nil {
		if _, e2 := os.Stat(keyPath); e2 == nil {
			if certValidForCN(certPath, wantCN, time.Now()) {
				return certPath, keyPath, nil
			}
		}
	}

	cn := "www.apple.com"
	if wantCN != "" {
		cn = wantCN
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		&tmpl,
		&tmpl,
		&priv.PublicKey,
		priv,
	)
	if err != nil {
		return "", "", err
	}
	certOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	keyOut := pem.EncodeToMemory(
		&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes},
	)

	if err := os.WriteFile(certPath, certOut, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyOut, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func certValidForCN(certPath, wantCN string, now time.Time) bool {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !now.Add(24*time.Hour).Before(cert.NotAfter) {
		return false
	}
	if wantCN == "" {
		return true
	}
	if cert.Subject.CommonName == wantCN {
		return true
	}
	for _, d := range cert.DNSNames {
		if d == wantCN {
			return true
		}
	}
	return false
}

// CertPinSHA256 computes the leaf certificate's SHA-256 fingerprint as lowercase hex
// (for Hysteria2 pinSHA256 / Mihomo fingerprint) and the leaf certificate's SPKI
// SHA-256 as standard base64 (for sing-box certificate_public_key_sha256).
func CertPinSHA256(certPath string) (hexPin, b64Pin string, err error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", "", err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return "", "", fmt.Errorf("invalid PEM in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("parse certificate %s: %w", certPath, err)
	}
	certSum := sha256.Sum256(block.Bytes)
	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(
			certSum[:],
		), base64.StdEncoding.EncodeToString(
			spkiSum[:],
		), nil
}

// ValidateConfig checks xray / sing-box configs before launching services.
func ValidateConfig(binPath, cfgPath, kind string) error {
	var cmd *exec.Cmd
	switch kind {
	case "xray":
		cmd = exec.Command(binPath, "run", "-test", "-c", cfgPath)
	case "sing-box":
		cmd = exec.Command(binPath, "check", "-c", cfgPath)
	default:
		return fmt.Errorf("unknown core kind: %s", kind)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf(
			"%s config check failed: %w\n%s",
			kind,
			err,
			string(out),
		)
	}
	return nil
}

type serviceSpec struct {
	Name    string
	BinPath string
	Args    []string
	HomeDir string
}

var systemdUnitTmpl = template.Must(template.New("systemd").Parse(`[Unit]
Description={{.Name}} service
After=network.target

[Service]
Type=simple
NoNewPrivileges=yes
TimeoutStartSec=0
Environment={{.HomeEnv}}
ExecStart={{.ExecStart}}
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`))

var openRCScriptTmpl = template.Must(
	template.New("openrc").Parse(`#!/sbin/openrc-run
description="{{.Description}}"
command="{{.Command}}"
command_args="{{.CommandArgs}}"
command_background=yes
pidfile="/run/{{.Name}}.pid"
depend() {
  need net
}
`),
)

func validateServiceSpec(spec serviceSpec) error {
	if spec.Name == "" {
		return fmt.Errorf("service name must not be empty")
	}
	if strings.Contains(spec.Name, "..") {
		return fmt.Errorf("invalid service name %q", spec.Name)
	}
	for _, r := range spec.Name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '@') {
			return fmt.Errorf("invalid service name %q", spec.Name)
		}
	}
	if spec.BinPath == "" || strings.ContainsAny(spec.BinPath, "\x00\r\n") {
		return fmt.Errorf("invalid service binary path %q", spec.BinPath)
	}
	if strings.ContainsAny(spec.HomeDir, "\x00\r\n") {
		return fmt.Errorf("invalid service home directory %q", spec.HomeDir)
	}
	for _, a := range spec.Args {
		if strings.ContainsRune(a, '\x00') {
			return fmt.Errorf("service argument must not contain NUL byte")
		}
	}
	return nil
}

func isSimpleArg(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '.' || r == '_' || r == '-' || r == ':' || r == '=' || r == '+' || r == '@' || r == ',') {
			return false
		}
	}
	return true
}

func quoteSystemdArg(s string) string {
	if isSimpleArg(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '%':
			b.WriteString(`%%`)
		case '$':
			b.WriteString(`$$`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func quoteShellArg(s string) string {
	if isSimpleArg(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func escapeDoubleQuotedShell(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for _, r := range s {
		switch r {
		case '\\', '"', '$', '`':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func renderSystemdUnit(spec serviceSpec) (string, error) {
	if err := validateServiceSpec(spec); err != nil {
		return "", err
	}
	homeDir := spec.HomeDir
	if homeDir == "" {
		homeDir = "/root"
	}
	execParts := make([]string, 0, 1+len(spec.Args))
	execParts = append(execParts, quoteSystemdArg(spec.BinPath))
	for _, a := range spec.Args {
		execParts = append(execParts, quoteSystemdArg(a))
	}
	data := struct {
		Name      string
		HomeEnv   string
		ExecStart string
	}{
		Name:      spec.Name,
		HomeEnv:   quoteSystemdArg("HOME=" + homeDir),
		ExecStart: strings.Join(execParts, " "),
	}
	var buf bytes.Buffer
	if err := systemdUnitTmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func renderOpenRCScript(spec serviceSpec) (string, error) {
	if err := validateServiceSpec(spec); err != nil {
		return "", err
	}
	quotedArgs := make([]string, 0, len(spec.Args))
	for _, a := range spec.Args {
		quotedArgs = append(quotedArgs, quoteShellArg(a))
	}
	data := struct {
		Name        string
		Description string
		Command     string
		CommandArgs string
	}{
		Name:        spec.Name,
		Description: escapeDoubleQuotedShell(spec.Name + " service"),
		Command:     escapeDoubleQuotedShell(spec.BinPath),
		CommandArgs: escapeDoubleQuotedShell(strings.Join(quotedArgs, " ")),
	}
	var buf bytes.Buffer
	if err := openRCScriptTmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func startDetached(binPath string, args []string) error {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()

	cmd := exec.Command(binPath, args...)
	cmd.Stdin = nil
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = platform.DetachedProcAttr()
	return cmd.Start()
}

// StartService starts a core daemon via systemd (root), OpenRC (root), or detached background process.
func StartService(name, binPath string, args []string) error {
	spec := serviceSpec{
		Name:    name,
		BinPath: binPath,
		Args:    args,
	}
	if platform.IsRoot() && hasSystemd() {
		homeDir, err := os.UserHomeDir()
		if err != nil || homeDir == "" {
			homeDir = "/root"
		}
		spec.HomeDir = homeDir
		unit, err := renderSystemdUnit(spec)
		if err != nil {
			return err
		}
		unitPath := fmt.Sprintf("/etc/systemd/system/%s.service", name)
		if err := os.WriteFile(unitPath, []byte(unit), 0o600); err != nil {
			return err
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "enable", name).Run()
		return exec.Command("systemctl", "restart", name).Run()
	}

	if platform.IsRoot() && hasOpenRC() {
		rc, err := renderOpenRCScript(spec)
		if err != nil {
			return err
		}
		rcPath := fmt.Sprintf("/etc/init.d/%s", name)
		if err := os.WriteFile(rcPath, []byte(rc), 0o755); err != nil {
			return err
		}
		_ = exec.Command("rc-update", "add", name, "default").Run()
		return exec.Command("rc-service", name, "restart").Run()
	}

	return startDetached(binPath, args)
}

var managedServices = []string{"xr", "sb", "snell", "argo", "tunx-sub"}

// StopService stops a single managed service across systemd, OpenRC, and background processes.
func StopService(svcName, procPattern string) {
	if svcName != "" {
		stopSystemdUnit(svcName)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		stopOpenRCService(svcName)
	}
	if procPattern != "" {
		killProcessesByPattern(procPattern, os.Getpid())
	}
}

// StopAll stops running tunx services and background processes without self-killing tunx.
func StopAll(baseDir string) {
	for _, svc := range managedServices {
		stopSystemdUnit(svc)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	for _, svc := range managedServices {
		stopOpenRCService(svc)
	}
	selfPID := os.Getpid()
	for _, pattern := range stopProcessPatterns(baseDir) {
		killProcessesByPattern(pattern, selfPID)
	}
}

func stopSystemdUnit(svc string) {
	_ = exec.Command("systemctl", "stop", svc).Run()
	_ = exec.Command("systemctl", "disable", svc).Run()
	_ = os.Remove(fmt.Sprintf("/etc/systemd/system/%s.service", svc))
}

func stopOpenRCService(svc string) {
	_ = exec.Command("rc-service", svc, "stop").Run()
	_ = exec.Command("rc-update", "del", svc, "default").Run()
	_ = os.Remove(fmt.Sprintf("/etc/init.d/%s", svc))
}

func stopProcessPatterns(baseDir string) []string {
	return []string{
		filepath.Join(baseDir, "xray"),
		filepath.Join(baseDir, "sing-box"),
		filepath.Join(baseDir, "snell-server"),
		filepath.Join(baseDir, "cloudflared"),
		"serve-sub",
	}
}

func killProcessesByPattern(pattern string, selfPID int) {
	if pattern == "" {
		return
	}
	pids, err := findMatchingPIDs("/proc", pattern, selfPID)
	if err != nil {
		pids = findMatchingPIDsViaPgrep(pattern, selfPID)
	}
	for _, pid := range pids {
		_ = platform.TerminatePID(pid)
	}
}

func findMatchingPIDs(procRoot, pattern string, selfPID int) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		raw, err := os.ReadFile(
			filepath.Join(procRoot, entry.Name(), "cmdline"),
		)
		if err != nil || len(raw) == 0 {
			continue
		}
		cmdline := strings.TrimSpace(
			strings.ReplaceAll(string(raw), "\x00", " "),
		)
		if strings.Contains(cmdline, pattern) {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

func findMatchingPIDsViaPgrep(pattern string, selfPID int) []int {
	out, err := exec.Command("pgrep", "-f", pattern).Output()
	if err != nil {
		return nil
	}
	var pids []int
	for _, field := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

// IsServiceRunning checks whether a service or process is currently active.
func IsServiceRunning(svcName, procPattern string) bool {
	if platform.IsRoot() && hasSystemd() {
		if exec.Command("systemctl", "is-active", "--quiet", svcName).
			Run() ==
			nil {
			return true
		}
	}
	if procPattern != "" {
		if exec.Command("pgrep", "-f", procPattern).Run() == nil {
			return true
		}
	}
	return false
}

func hasSystemd() bool {
	return exec.Command("pidof", "systemd").Run() == nil
}

func hasOpenRC() bool {
	_, err := exec.LookPath("rc-service")
	return err == nil
}
