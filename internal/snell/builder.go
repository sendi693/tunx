package snell

import (
	"fmt"
	"strings"

	"tunx/internal/config"
)

// BuildConfig renders a Snell v6 server configuration (snell.conf) from cfg.
func BuildConfig(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("snell config is nil")
	}
	port := cfg.Ports[config.ProtoSNPT]
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid snell port: %d", port)
	}
	psk := strings.TrimSpace(cfg.Passwords[config.ProtoSNPT])
	if psk == "" {
		return "", fmt.Errorf("snell psk must not be empty")
	}
	if strings.ContainsAny(psk, "\r\n") {
		return "", fmt.Errorf("snell psk must not contain newlines")
	}
	if len(psk) < 12 || len(psk) > 255 {
		return "", fmt.Errorf("snell psk length must be between 12 and 255 bytes")
	}

	mode, err := config.NormalizeSnellMode(cfg.SnellMode)
	if err != nil {
		return "", err
	}
	dnsPref, err := config.NormalizeSnellDNSIPPref(cfg.SnellDNSIPPref)
	if err != nil {
		return "", err
	}

	listen := fmt.Sprintf("0.0.0.0:%d,[::]:%d", port, port)
	switch strings.TrimSpace(cfg.IPExport) {
	case "4":
		listen = fmt.Sprintf("0.0.0.0:%d", port)
	case "6":
		listen = fmt.Sprintf("[::]:%d", port)
	}

	var b strings.Builder
	b.WriteString("[snell-server]\n")
	fmt.Fprintf(&b, "listen = %s\n", listen)
	fmt.Fprintf(&b, "psk = %s\n", psk)
	fmt.Fprintf(&b, "mode = %s\n", mode)
	fmt.Fprintf(&b, "dns-ip-preference = %s\n", dnsPref)
	return b.String(), nil
}
