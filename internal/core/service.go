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
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"

	"tunx/internal/config"
	"tunx/internal/platform"
)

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

func CertPinSHA256(certPath string) (hexPin, b64Pin string, err error) {
	cert, err := LoadCertificate(certPath)
	if err != nil {
		return "", "", err
	}
	hexPin, b64Pin = CertificatePins(cert)
	return hexPin, b64Pin, nil
}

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

func CertificatePins(cert *x509.Certificate) (string, string) {
	certSum := sha256.Sum256(cert.Raw)
	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(
			certSum[:],
		), base64.StdEncoding.EncodeToString(
			spkiSum[:],
		)
}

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
	escapedArgs := make([]string, 0, len(spec.Args))
	for _, a := range spec.Args {
		escapedArgs = append(escapedArgs, escapeDoubleQuotedShell(a))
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
		CommandArgs: strings.Join(escapedArgs, " "),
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
	if err := cmd.Start(); err != nil {
		return err
	}

	go func() { _ = cmd.Wait() }()
	return nil
}

func StartService(name, binPath string, args []string) error {
	return StartServiceWithEnv(name, binPath, args, nil)
}

func StartServiceWithEnv(name, binPath string, args, extraEnv []string) error {
	return startService(name, binPath, args, extraEnv, false, nil)
}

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

	stopPattern, err := detachedStopPattern(name, binPath, args)
	if err != nil {
		return err
	}
	if stopPattern != "" {
		killProcessesByPattern(stopPattern, os.Getpid())
	}
	return startDetached(spec.BinPath, spec.Args, extraEnv)
}

func detachedStopPattern(name, binPath string, args []string) (string, error) {
	switch name {
	case "tunx-renew":
		if len(args) != 2 || args[1] == "" {
			return "", fmt.Errorf("missing renewal directory")
		}
		return renewDaemonPattern(args[1]), nil
	case "sb", "xr":
		return binPath + " run -c ", nil
	case "tunx-hy2":
		return binPath + " server ", nil
	case "snell":
		return binPath + " -c ", nil
	case "tunx-naive":
		return binPath + " run --config ", nil
	case "argo":
		return binPath + " tunnel ", nil
	case "tunx-sub":
		return serveSubPattern(), nil
	default:
		return "", nil
	}
}

var managedServices = []string{"tunx-renew", "xr", "sb", "tunx-hy2", "snell", "tunx-naive", "argo", "tunx-sub"}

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

func renewDaemonPattern(baseDir string) string {
	return "tunx renew-daemon " + baseDir
}

func serveSubPattern() string {
	return "tunx serve-sub"
}

func parseRenewDaemonPattern(pattern string) (string, bool) {
	if dir, ok := strings.CutPrefix(pattern, "tunx renew-daemon "); ok && dir != "" {
		return dir, true
	}
	if dir, ok := strings.CutPrefix(pattern, " renew-daemon "); ok && dir != "" {
		return dir, true
	}
	return "", false
}

func isServeSubPattern(pattern string) bool {
	return pattern == "serve-sub" || pattern == "tunx serve-sub"
}

func isTunxBinary(arg0 string) bool {
	base := filepath.Base(arg0)
	return base == "tunx" || base == "tunx.exe"
}

func parseProcArgv(raw []byte) []string {
	trimmed := bytes.TrimRight(raw, "\x00")
	if len(trimmed) == 0 {
		return nil
	}
	return strings.Split(string(trimmed), "\x00")
}

func matchProcArgv(argv []string, pattern string) bool {
	if len(argv) == 0 || pattern == "" {
		return false
	}
	if dir, ok := parseRenewDaemonPattern(pattern); ok {
		return len(argv) == 3 && isTunxBinary(argv[0]) && argv[1] == "renew-daemon" && argv[2] == dir
	}
	if isServeSubPattern(pattern) {
		return len(argv) == 2 && isTunxBinary(argv[0]) && argv[1] == "serve-sub"
	}
	cmdline := strings.TrimSpace(strings.Join(argv, " "))
	return strings.Contains(cmdline, pattern)
}

func pgrepPattern(pattern string) string {
	if dir, ok := parseRenewDaemonPattern(pattern); ok {
		return `^([^ ]*/)?tunx renew-daemon ` + regexp.QuoteMeta(dir) + `$`
	}
	if isServeSubPattern(pattern) {
		return `^([^ ]*/)?tunx serve-sub$`
	}
	return regexp.QuoteMeta(pattern)
}

func pgrepArgs(pattern string) []string {
	return []string{"-f", "--", pgrepPattern(pattern)}
}

func stopProcessPatterns(baseDir string) []string {
	return []string{
		renewDaemonPattern(baseDir),
		filepath.Join(baseDir, "xray"),
		filepath.Join(baseDir, "sing-box"),
		filepath.Join(baseDir, "hysteria2"),
		filepath.Join(baseDir, "snell-server"),
		filepath.Join(baseDir, "caddy"),
		filepath.Join(baseDir, "cloudflared"),
		serveSubPattern(),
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
			if isProcPIDAlive(procRoot, pid) {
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

func isProcPIDAlive(procRoot string, pid int) bool {
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if _, err := os.Stat(pidDir); err != nil {
		return false
	}
	statBytes, err := os.ReadFile(filepath.Join(pidDir, "stat"))
	if err != nil {
		_, statErr := os.Stat(pidDir)
		return statErr == nil
	}
	if state, ok := parseProcStatState(string(statBytes)); ok && (state == 'Z' || state == 'X' || state == 'x') {
		return false
	}
	return true
}

func parseProcStatState(stat string) (byte, bool) {
	idx := strings.LastIndexByte(stat, ')')
	if idx < 0 || idx+1 >= len(stat) {
		return 0, false
	}
	rest := strings.TrimSpace(stat[idx+1:])
	if len(rest) == 0 {
		return 0, false
	}
	return rest[0], true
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
		if matchProcArgv(parseProcArgv(raw), pattern) {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

func findMatchingPIDsViaPgrep(pattern string, selfPID int) []int {
	if pattern == "" {
		return nil
	}
	out, err := exec.Command("pgrep", pgrepArgs(pattern)...).Output()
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

type ServiceDescriptor struct {
	Key     string
	Label   string
	Unit    string
	Pattern string
}

func ManagedServiceDescriptors(baseDir string) []ServiceDescriptor {
	return []ServiceDescriptor{
		{Key: "renew", Label: "cert-renew", Unit: "tunx-renew", Pattern: renewDaemonPattern(baseDir)},
		{Key: "xray", Label: "xray", Unit: "xr", Pattern: filepath.Join(baseDir, "xray")},
		{Key: "singbox", Label: "sing-box", Unit: "sb", Pattern: filepath.Join(baseDir, "sing-box")},
		{Key: "hysteria2", Label: "hysteria2", Unit: "tunx-hy2", Pattern: filepath.Join(baseDir, "hysteria2")},
		{Key: "snell", Label: "snell", Unit: "snell", Pattern: filepath.Join(baseDir, "snell-server")},
		{Key: "naive", Label: "naive", Unit: "tunx-naive", Pattern: filepath.Join(baseDir, "caddy")},
		{Key: "cloudflared", Label: "cloudflared", Unit: "argo", Pattern: filepath.Join(baseDir, "cloudflared")},
		{Key: "sub", Label: "sub-server", Unit: "tunx-sub", Pattern: serveSubPattern()},
	}
}

func ServiceStatuses(baseDir string) map[string]bool {
	descs := ManagedServiceDescriptors(baseDir)
	statuses := make(map[string]bool, len(descs))

	selfPID := os.Getpid()
	argvs, procErr := readAllProcArgvs("/proc", selfPID)
	useSystemd := platform.IsRoot() && hasSystemd()

	for _, d := range descs {
		if procErr == nil {
			for _, argv := range argvs {
				if matchProcArgv(argv, d.Pattern) {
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

func readAllProcArgvs(procRoot string, selfPID int) ([][]string, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	out := make([][]string, 0, len(entries)/4)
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
		if argv := parseProcArgv(raw); len(argv) > 0 {
			out = append(out, argv)
		}
	}
	return out, nil
}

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
