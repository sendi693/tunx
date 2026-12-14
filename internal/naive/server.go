// Package naive builds server profiles for the official Caddy forwardproxy
// implementation used by NaiveProxy.
package naive

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"tunx/internal/config"
)

// Bridge is a loopback SOCKS5 inbound provided by sing-box when the sing-box
// WARP policy is enabled. Caddy forwards Naive tunnels through it.
type Bridge struct {
	Port     int
	Password string
}

// BridgeUsername is the SOCKS5 username used for the Naive WARP bridge.
const BridgeUsername = "tunx-naive"

// NewBridge allocates a loopback WARP bridge when both Naive and the sing-box
// WARP policy are enabled.
func NewBridge(cfg *config.Config) (*Bridge, error) {
	if !cfg.HasNaive() || !cfg.WarpPolicy.SingboxEnabled {
		return nil, nil
	}
	pass, err := config.GenerateUUIDv4()
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer l.Close()
	return &Bridge{Port: l.Addr().(*net.TCPAddr).Port, Password: pass}, nil
}

// URL returns the SOCKS5 URL used as Caddy's forward_proxy upstream.
func (b *Bridge) URL() string {
	if b == nil {
		return ""
	}
	return (&url.URL{
		Scheme: "socks5",
		User:   url.UserPassword(BridgeUsername, b.Password),
		Host:   net.JoinHostPort("127.0.0.1", strconv.Itoa(b.Port)),
	}).String()
}

const (
	// ConfigFileName is the generated Caddyfile stored under the deployment directory.
	ConfigFileName = "naive.caddyfile"
	// CoverDirName is the directory served as the unauthenticated cover site.
	CoverDirName = "naive-www"
)

const coverPage = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Welcome</title>
</head>
<body>
  <h1>Welcome</h1>
  <p>This site is served normally.</p>
</body>
</html>
`

// ConfigPath returns the generated Caddyfile path.
func ConfigPath(baseDir string) string {
	return filepath.Join(baseDir, ConfigFileName)
}

// CoverDir returns the cover-site directory path.
func CoverDir(baseDir string) string {
	return filepath.Join(baseDir, CoverDirName)
}

// Args returns the Caddy run arguments for a generated Caddyfile.
func Args(configPath string) []string {
	return []string{"run", "--config", configPath, "--adapter", "caddyfile"}
}

// EnsureCoverSite creates the cover-site directory and a placeholder index page
// without overwriting an existing site.
func EnsureCoverSite(baseDir string) error {
	dir := CoverDir(baseDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	index := filepath.Join(dir, "index.html")
	if _, err := os.Lstat(index); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return config.WriteFileAtomic(index, []byte(coverPage), 0o644)
}

// BuildConfig renders the Caddyfile for the NaiveProxy forward proxy server.
// Authentication and certificate paths must be safe to embed as Caddyfile tokens.
func BuildConfig(cfg *config.Config, cert, key string, bridge *Bridge) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("naive config is nil")
	}
	port := cfg.Ports[config.ProtoNVPT]
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid naive port: %d", port)
	}
	user, pass := Credentials(cfg)
	if user == "" || pass == "" {
		return "", fmt.Errorf("naive username and password must not be empty")
	}
	if strings.Contains(user, ":") {
		return "", fmt.Errorf("naive username must not contain ':'")
	}
	cert = strings.TrimSpace(cert)
	key = strings.TrimSpace(key)
	if cert == "" || key == "" {
		return "", fmt.Errorf("invalid naive TLS certificate or key path")
	}
	for name, value := range map[string]string{
		"username":         user,
		"password":         pass,
		"certificate path": cert,
		"key path":         key,
	} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return "", fmt.Errorf("naive %s must not contain control characters or newlines", name)
		}
	}
	if strings.TrimSpace(cfg.BaseDir) == "" {
		return "", fmt.Errorf("naive base directory is empty")
	}
	if cfg.WarpPolicy.SingboxEnabled && bridge == nil {
		return "", fmt.Errorf("missing Naive WARP bridge")
	}

	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("\tadmin off\n")
	b.WriteString("\tauto_https off\n")
	b.WriteString("\torder forward_proxy before file_server\n")
	b.WriteString("}\n\n")
	fmt.Fprintf(&b, "https://:%d {\n", port)
	fmt.Fprintf(&b, "\ttls %s %s\n", caddyQuote(filepath.ToSlash(cert)), caddyQuote(filepath.ToSlash(key)))
	b.WriteString("\tforward_proxy {\n")
	fmt.Fprintf(&b, "\t\tbasic_auth %s %s\n", caddyQuote(user), caddyQuote(pass))
	b.WriteString("\t\thide_ip\n")
	b.WriteString("\t\thide_via\n")
	b.WriteString("\t\tprobe_resistance\n")
	if bridge != nil {
		fmt.Fprintf(&b, "\t\tupstream %s\n", caddyQuote(bridge.URL()))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tencode gzip\n")
	b.WriteString("\tfile_server {\n")
	fmt.Fprintf(&b, "\t\troot %s\n", caddyQuote(filepath.ToSlash(CoverDir(cfg.BaseDir))))
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// Credentials keeps exported client credentials aligned with Caddy's values.
func Credentials(cfg *config.Config) (string, string) {
	value := func(s string) string {
		if s = strings.TrimSpace(s); s == "" {
			return cfg.UUID
		}
		return s
	}
	return value(cfg.Usernames[config.ProtoNVPT]), value(cfg.Passwords[config.ProtoNVPT])
}

func caddyQuote(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
