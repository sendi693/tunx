package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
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

	"tunx/internal/config"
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
				info, err := os.Lstat(keyPath)
				if err != nil {
					return "", "", err
				}
				if !info.Mode().IsRegular() {
					return "", "", fmt.Errorf("private key must be a regular file")
				}
				if err := os.Chmod(keyPath, 0600); err != nil {
					return "", "", err
				}
				if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
					return "", "", fmt.Errorf("validate TLS key pair: %w", err)
				}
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

	if err := config.WriteFileAtomic(certPath, certOut, 0o644); err != nil {
		return "", "", err
	}
	if err := config.WriteFileAtomic(keyPath, keyOut, 0o600); err != nil {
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

// ResolveTLSCert validates and returns custom TLS certificate/key paths when configured,
// or falls back to EnsureSelfSignedCert using realitySNI.
func ResolveTLSCert(
	baseDir, customCert, customKey, realitySNI string,
) (certPath, keyPath string, err error) {
	customCert = strings.TrimSpace(customCert)
	customKey = strings.TrimSpace(customKey)
	if customCert == "" && customKey == "" {
		return EnsureSelfSignedCert(baseDir, realitySNI)
	}
	if customCert == "" || customKey == "" {
		return "", "", fmt.Errorf("tls_cert and tls_key must both be set")
	}
	if _, err := LoadCertificate(customCert); err != nil {
		return "", "", fmt.Errorf("load custom TLS certificate: %w", err)
	}
	info, err := os.Stat(customKey)
	if err != nil {
		return "", "", fmt.Errorf("stat custom TLS private key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("custom TLS private key %s must be a regular file", customKey)
	}
	if _, err := tls.LoadX509KeyPair(customCert, customKey); err != nil {
		return "", "", fmt.Errorf("validate custom TLS key pair: %w", err)
	}
	return customCert, customKey, nil
}

// LoadCertificate reads and validates the public leaf certificate.
func LoadCertificate(certPath string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid PEM in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate %s: %w", certPath, err)
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, fmt.Errorf("certificate outside its validity period")
	}
	return cert, nil
}

// CertPinSHA256 computes the leaf certificate's SHA-256 fingerprint as lowercase hex
// (for Hysteria2 pinSHA256 / Mihomo fingerprint) and the leaf certificate's SPKI
// SHA-256 as standard base64 (for sing-box certificate_public_key_sha256).
func CertPinSHA256(certPath string) (hexPin, b64Pin string, err error) {
	cert, err := LoadCertificate(certPath)
	if err != nil {
		return "", "", err
	}
	hexPin, b64Pin = CertificatePins(cert)
	return hexPin, b64Pin, nil
}

// CertificateTrustedBySystem reports whether the leaf certificate at certPath
// chains to a system-trusted root for serverName. Publicly trusted certificates
// can use normal CA verification in subscriptions; self-signed or private-CA
// certificates still require an explicit leaf pin.
func CertificateTrustedBySystem(certPath, serverName string) bool {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	rest := raw
	block, rest := pem.Decode(rest)
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	intermediates := x509.NewCertPool()
	for {
		next, trailing := pem.Decode(rest)
		if next == nil {
			break
		}
		rest = trailing
		if next.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(next.Bytes); err == nil {
				intermediates.AddCert(c)
			}
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err = leaf.Verify(opts)
	return err == nil
}

// CertificatePins computes both pins from the same leaf used for subscription TLS.
func CertificatePins(cert *x509.Certificate) (string, string) {
	certSum := sha256.Sum256(cert.Raw)
	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(
			certSum[:],
		), base64.StdEncoding.EncodeToString(
			spkiSum[:],
		)
}

// ValidateConfig checks xray / sing-box configs before launching services.
func ValidateConfig(binPath, cfgPath, kind string) error {
	var cmd *exec.Cmd
	switch kind {
	case "xray":
		cmd = exec.Command(binPath, "run", "-test", "-c", cfgPath)
	case "sing-box":
		cmd = exec.Command(binPath, "check", "-c", cfgPath)
	case "caddy":
		cmd = exec.Command(binPath, "validate", "--config", cfgPath, "--adapter", "caddyfile")
	default:
		return fmt.Errorf("unknown core kind: %s", kind)
	}
	// Core diagnostics can echo credentials from the generated configuration.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s config check failed: %w", kind, err)
	}
	return nil
}

type serviceSpec struct {
	Realtime bool
	Name     string
	BinPath  string
	Args     []string
	PreStart []string
	HomeDir  string
	ExtraEnv []string
}

var systemdUnitTmpl = template.Must(template.New("systemd").Parse(`[Unit]
Description={{.Name}} service
After=network.target

[Service]
Type=simple{{if .Realtime}}
CPUSchedulingPolicy=rr
CPUSchedulingPriority=99{{end}}
NoNewPrivileges=yes
TimeoutStartSec=0
Environment={{.HomeEnv}}{{range .ExtraEnvs}}
Environment={{.}}{{end}}{{if .PreStart}}
ExecStartPre=-{{.PreStart}}{{end}}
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
pidfile="/run/{{.Name}}.pid"{{range .ExtraEnvs}}
export {{.}}{{end}}{{if .PreStart}}
pre_start() {
  {{.PreStart}} || true
}
{{end}}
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
	for _, a := range spec.PreStart {
		if strings.ContainsRune(a, '\x00') {
			return fmt.Errorf("service pre-start argument must not contain NUL byte")
		}
	}
	for _, e := range spec.ExtraEnv {
		if strings.ContainsAny(e, "\x00\r\n") || !strings.Contains(e, "=") {
			return fmt.Errorf("invalid service environment entry")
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
	extraEnvs := make([]string, 0, len(spec.ExtraEnv))
	for _, e := range spec.ExtraEnv {
		extraEnvs = append(extraEnvs, quoteSystemdArg(e))
	}
	preStart := make([]string, 0, len(spec.PreStart))
	for _, a := range spec.PreStart {
		preStart = append(preStart, quoteSystemdArg(a))
	}
	data := struct {
		Name      string
		HomeEnv   string
		ExtraEnvs []string
		PreStart  string
		ExecStart string
		Realtime  bool
	}{
		Name:      spec.Name,
		HomeEnv:   quoteSystemdArg("HOME=" + homeDir),
		ExtraEnvs: extraEnvs,
		PreStart:  strings.Join(preStart, " "),
		ExecStart: strings.Join(execParts, " "),
		Realtime:  spec.Realtime,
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
	extraEnvs := make([]string, 0, len(spec.ExtraEnv))
	for _, e := range spec.ExtraEnv {
		k, v, ok := strings.Cut(e, "=")
		if ok {
			extraEnvs = append(extraEnvs, k+"="+quoteShellArg(v))
		}
	}
	preStart := make([]string, 0, len(spec.PreStart))
	for _, a := range spec.PreStart {
		preStart = append(preStart, quoteShellArg(a))
	}
	data := struct {
		Name        string
		Description string
		Command     string
		CommandArgs string
		PreStart    string
		ExtraEnvs   []string
	}{
		Name:        spec.Name,
		Description: escapeDoubleQuotedShell(spec.Name + " service"),
		Command:     escapeDoubleQuotedShell(spec.BinPath),
		CommandArgs: escapeDoubleQuotedShell(strings.Join(quotedArgs, " ")),
		PreStart:    strings.Join(preStart, " "),
		ExtraEnvs:   extraEnvs,
	}
	var buf bytes.Buffer
	if err := openRCScriptTmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func startDetached(binPath string, args, extraEnv []string) error {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()

	cmd := exec.Command(binPath, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	cmd.Stdin = nil
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = platform.DetachedProcAttr()
	return cmd.Start()
}

// StartService starts a core daemon via systemd (root), OpenRC (root), or detached background process.
func StartService(name, binPath string, args []string) error {
	return StartServiceWithEnv(name, binPath, args, nil)
}

// StartServiceWithEnv starts a core daemon with additional environment variables (e.g. secrets).
func StartServiceWithEnv(name, binPath string, args, extraEnv []string) error {
	return startService(name, binPath, args, extraEnv, false, nil)
}

// StartHysteria2Service starts the Hysteria2 daemon. When hopRanges is non-empty,
// a pre-start hook restores the port-hopping NAT rules on every service start
// (including after reboot) by invoking "tunx hy2-hop-sync".
func StartHysteria2Service(binPath string, args []string, realtime bool, hy2Port int, hopRanges string) error {
	var preStart []string
	if hy2Port > 0 && strings.TrimSpace(hopRanges) != "" {
		if exe, err := os.Executable(); err == nil && exe != "" {
			preStart = []string{exe, "hy2-hop-sync", strconv.Itoa(hy2Port), strings.TrimSpace(hopRanges)}
		}
	}
	return startService("tunx-hy2", binPath, args, nil, realtime, preStart)
}

func startService(name, binPath string, args, extraEnv []string, realtime bool, preStart []string) error {
	spec := serviceSpec{
		Realtime: realtime,
		Name:     name,
		BinPath:  binPath,
		Args:     args,
		PreStart: preStart,
		ExtraEnv: extraEnv,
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
		if err := config.WriteFileAtomic(unitPath, []byte(unit), 0o600); err != nil {
			return err
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "enable", name).Run()
		return exec.Command("systemctl", "restart", name).Run()
	}

	if realtime {
		chrt, err := exec.LookPath("chrt")
		if err != nil || exec.Command(chrt, "-r", "99", "true").Run() != nil {
			fmt.Fprintln(os.Stderr, "[WARN] Hysteria2 RR scheduling unavailable, using normal priority")
		} else {
			spec.Args = append([]string{"-r", "99", binPath}, args...)
			spec.BinPath = chrt
		}
	}
	if platform.IsRoot() && hasOpenRC() {
		rc, err := renderOpenRCScript(spec)
		if err != nil {
			return err
		}
		rcPath := fmt.Sprintf("/etc/init.d/%s", name)
		if err := config.WriteFileAtomic(rcPath, []byte(rc), 0o700); err != nil {
			return err
		}
		_ = exec.Command("rc-update", "add", name, "default").Run()
		return exec.Command("rc-service", name, "restart").Run()
	}

	// Detached services lack a service manager to release the old UDP listener
	// during a sing-box to native Hysteria2 migration or a repeated deploy.
	switch name {
	case "tunx-renew":
		if len(args) != 2 || args[1] == "" {
			return fmt.Errorf("missing renewal directory")
		}
		killProcessesByPattern(" renew-daemon "+args[1], os.Getpid())
	case "sb", "xr":
		killProcessesByPattern(binPath+" run -c ", os.Getpid())
	case "tunx-hy2":
		killProcessesByPattern(binPath+" server ", os.Getpid())
	case "tunx-naive":
		killProcessesByPattern(binPath+" run --config ", os.Getpid())
	}
	return startDetached(spec.BinPath, spec.Args, extraEnv)
}

var managedServices = []string{"tunx-renew", "xr", "sb", "tunx-hy2", "snell", "tunx-naive", "argo", "tunx-sub"}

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
		" renew-daemon " + baseDir,
		filepath.Join(baseDir, "xray"),
		filepath.Join(baseDir, "sing-box"),
		filepath.Join(baseDir, "hysteria2"),
		filepath.Join(baseDir, "snell-server"),
		filepath.Join(baseDir, "caddy"),
		filepath.Join(baseDir, "cloudflared"),
		"serve-sub",
	}
}

func killProcessesByPattern(pattern string, selfPID int) {
	if pattern == "" {
		return
	}
	pids, err := findMatchingPIDs("/proc", pattern, selfPID)
	usedProc := err == nil
	if err != nil {
		pids = findMatchingPIDsViaPgrep(pattern, selfPID)
	}
	if len(pids) == 0 {
		return
	}
	for _, pid := range pids {
		_ = platform.TerminatePID(pid)
	}
	if usedProc {
		waitPIDsExit("/proc", pids, 2*time.Second)
	}
}

func waitPIDsExit(procRoot string, pids []int, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		alive := false
		for _, pid := range pids {
			if _, err := os.Stat(filepath.Join(procRoot, strconv.Itoa(pid))); err == nil {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		time.Sleep(25 * time.Millisecond)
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

// ServiceDescriptor defines a tunx-managed background service.
type ServiceDescriptor struct {
	Key     string // short UI/status key (e.g. "xray", "singbox", "snell", "cloudflared", "sub")
	Label   string // display label for CLI status
	Unit    string // systemd/openrc service name
	Pattern string // process cmdline pattern
}

// ManagedServiceDescriptors returns the canonical list of tunx services for baseDir.
func ManagedServiceDescriptors(baseDir string) []ServiceDescriptor {
	return []ServiceDescriptor{
		{Key: "renew", Label: "cert-renew", Unit: "tunx-renew", Pattern: " renew-daemon " + baseDir},
		{Key: "xray", Label: "xray", Unit: "xr", Pattern: filepath.Join(baseDir, "xray")},
		{Key: "singbox", Label: "sing-box", Unit: "sb", Pattern: filepath.Join(baseDir, "sing-box")},
		{Key: "hysteria2", Label: "hysteria2", Unit: "tunx-hy2", Pattern: filepath.Join(baseDir, "hysteria2")},
		{Key: "snell", Label: "snell", Unit: "snell", Pattern: filepath.Join(baseDir, "snell-server")},
		{Key: "naive", Label: "naive", Unit: "tunx-naive", Pattern: filepath.Join(baseDir, "caddy")},
		{Key: "cloudflared", Label: "cloudflared", Unit: "argo", Pattern: filepath.Join(baseDir, "cloudflared")},
		{Key: "sub", Label: "sub-server", Unit: "tunx-sub", Pattern: "serve-sub"},
	}
}

// ServiceStatuses checks all managed services in a single /proc pass (0 forks when /proc is available).
func ServiceStatuses(baseDir string) map[string]bool {
	descs := ManagedServiceDescriptors(baseDir)
	statuses := make(map[string]bool, len(descs))

	selfPID := os.Getpid()
	cmdlines, procErr := readAllProcCmdlines("/proc", selfPID)
	useSystemd := platform.IsRoot() && hasSystemd()

	for _, d := range descs {
		if procErr == nil {
			for _, cmd := range cmdlines {
				if strings.Contains(cmd, d.Pattern) {
					statuses[d.Key] = true
					break
				}
			}
			if statuses[d.Key] {
				continue
			}
		}
		if useSystemd {
			if exec.Command("systemctl", "is-active", "--quiet", d.Unit).Run() == nil {
				statuses[d.Key] = true
				continue
			}
		}
		if procErr != nil && d.Pattern != "" {
			if len(findMatchingPIDsViaPgrep(d.Pattern, selfPID)) > 0 {
				statuses[d.Key] = true
			}
		}
	}
	return statuses
}

func readAllProcCmdlines(procRoot string, selfPID int) ([]string, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries)/4)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		out = append(out, strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " ")))
	}
	return out, nil
}

// IsServiceRunning checks whether a service or process is currently active.
func IsServiceRunning(svcName, procPattern string) bool {
	if procPattern != "" {
		if pids, err := findMatchingPIDs("/proc", procPattern, os.Getpid()); err == nil {
			if len(pids) > 0 {
				return true
			}
		} else if len(findMatchingPIDsViaPgrep(procPattern, os.Getpid())) > 0 {
			return true
		}
	}
	if platform.IsRoot() && hasSystemd() {
		if exec.Command("systemctl", "is-active", "--quiet", svcName).Run() == nil {
			return true
		}
	}
	return false
}

func hasSystemd() bool {
	if info, err := os.Stat("/run/systemd/system"); err == nil && info.IsDir() {
		return true
	}
	return false
}

func hasOpenRC() bool {
	_, err := exec.LookPath("rc-service")
	return err == nil
}
