// Package hysteria builds server profiles for the official Hysteria 2 CLI.
package hysteria

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"tunx/internal/config"
)

// Bridge is only used when the existing sing-box WARP policy is enabled.
type Bridge struct {
	Port     int
	Password string
}

const Username = "tunx-hy2"

func NewBridge(cfg *config.Config) (*Bridge, error) {
	if !cfg.HasHysteria2() || !cfg.WarpPolicy.SingboxEnabled {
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

func BuildConfig(cfg *config.Config, cert, key string, bridge *Bridge) ([]byte, error) {
	port := cfg.Ports[config.ProtoHYPT]
	pass := cfg.Passwords[config.ProtoHYPT]
	if pass == "" {
		pass = cfg.UUID
	}
	if port < 1 || port > 65535 || pass == "" || cert == "" || key == "" {
		return nil, fmt.Errorf("invalid Hysteria2 port, credentials or TLS paths")
	}
	if cfg.WarpPolicy.SingboxEnabled && bridge == nil {
		return nil, fmt.Errorf("missing Hysteria2 WARP bridge")
	}
	if strings.EqualFold(strings.TrimSpace(cfg.HY2Obfs), "auto") {
		return nil, fmt.Errorf("Hysteria2 obfs is still set to 'auto'; resolve it to a random secret first")
	}
	acl := []string{"reject(127.0.0.0/8)", "reject(::1/128)", "reject(169.254.0.0/16)", "reject(fe80::/10)"}
	if cfg.HY2BlockPrivate {
		acl = append(acl, "reject(0.0.0.0/8)", "reject(10.0.0.0/8)", "reject(172.16.0.0/12)", "reject(192.168.0.0/16)", "reject(100.64.0.0/10)", "reject(fc00::/7)")
	}
	doc := map[string]any{
		"listen":                fmt.Sprintf(":%d", port),
		"tls":                   map[string]string{"cert": cert, "key": key},
		"auth":                  map[string]string{"type": "password", "password": pass},
		"ignoreClientBandwidth": true,
		// Keep stream and connection credit at the upstream 2:5 ratio.
		"quic": map[string]int{
			"initStreamReceiveWindow": 26843545,
			"maxStreamReceiveWindow":  26843545,
			"initConnReceiveWindow":   67108864,
			"maxConnReceiveWindow":    67108864,
		},
		"congestion": map[string]string{"type": "bbr"},
		"acl":        map[string]any{"inline": acl},
	}
	if cfg.HY2Obfs != "" {
		doc["obfs"] = map[string]any{"type": "salamander", "salamander": map[string]string{"password": cfg.HY2Obfs}}
	}
	host := certificateServerName(cert, cfg.RealitySNI)
	if host != "" {
		doc["masquerade"] = map[string]any{"type": "proxy", "proxy": map[string]any{"url": "https://" + host, "rewriteHost": true}}
	} else {
		doc["masquerade"] = map[string]any{
			"type": "string",
			"string": map[string]any{
				"content":    "<!doctype html><html><body>It works!</body></html>",
				"headers":    map[string]string{"content-type": "text/html; charset=utf-8"},
				"statusCode": 200,
			},
		}
	}
	if bridge != nil {
		acl = append(acl, "warp(all)")
		doc["acl"] = map[string]any{"inline": acl}
		doc["outbounds"] = []map[string]any{{"name": "warp", "type": "socks5", "socks5": map[string]string{
			"addr": fmt.Sprintf("127.0.0.1:%d", bridge.Port), "username": Username, "password": bridge.Password,
		}}}
	}
	return yaml.Marshal(doc)
}

// certificateServerName picks a concrete hostname covered by the served TLS
// certificate so the HTTP/3 masquerade matches the certificate identity.
func certificateServerName(certPath, fallback string) string {
	fallback = strings.TrimSpace(fallback)
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return fallback
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return fallback
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fallback
	}
	if fallback != "" && !strings.Contains(fallback, "*") && cert.VerifyHostname(fallback) == nil {
		return fallback
	}
	for _, d := range cert.DNSNames {
		d = strings.TrimSpace(d)
		if d != "" && !strings.Contains(d, "*") && cert.VerifyHostname(d) == nil {
			return d
		}
	}
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" && !strings.Contains(cn, "*") && cert.VerifyHostname(cn) == nil {
		return cn
	}
	return fallback
}

func Args(path string) []string { return []string{"server", "--disable-update-check", "-c", path} }
