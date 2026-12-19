package sub

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/singbox"
	"tunx/internal/xray"
)

type vmessLink struct {
	V    string `json:"v"`
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port string `json:"port"`
	ID   string `json:"id"`
	Aid  string `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni,omitempty"`
	FP   string `json:"fp,omitempty"`
}

type shadowTLSPluginOpts struct {
	Host     string `json:"host"`
	Password string `json:"password"`
	Version  string `json:"version"`
}

// Generate creates jh.txt and subscription files (Base64, Shadowrocket, Clash/Mihomo YAML, Sing-box JSON).
func Generate(
	cfg *config.Config,
	xrKeys *xray.Keys,
	sbKeys *singbox.Keys,
	serverIP string,
) (string, error) {
	host := formatHost(serverIP)
	prefix := ""
	if cfg.NamePrefix != "" {
		prefix = cfg.NamePrefix + "-"
	}

	encVal := "none"
	if xrKeys != nil && xrKeys.Encryption != "" {
		encVal = xrKeys.Encryption
	}
	certPath := cfg.CertPath()
	var hexPin, b64Pin, naiveCert string
	var cert *x509.Certificate
	for _, proto := range []config.ProtoKey{
		config.ProtoHYPT, config.ProtoTUPT, config.ProtoANPT, config.ProtoNVPT,
		config.ProtoVMST, config.ProtoTRPT, config.ProtoHTPT,
		config.ProtoXUPT, config.ProtoXCPT, config.ProtoVWST,
	} {
		if cfg.Ports[proto] <= 0 {
			continue
		}
		var err error
		cert, err = core.LoadCertificate(certPath)
		if err != nil {
			return "", fmt.Errorf("generate TLS subscription for %s: %w", proto, err)
		}
		hexPin, b64Pin = core.CertificatePins(cert)
		break
	}
	tlsSNI := CertificateServerName(cert, cfg.RealitySNI)
	if hexPin != "" && core.CertificateTrustedBySystem(certPath, tlsSNI) {
		// Publicly trusted certificates renew without changing client trust;
		// PINNING ACME leaves would break cached subscriptions on every renewal.
		hexPin, b64Pin = "", ""
	}
	if cfg.Ports[config.ProtoNVPT] > 0 {
		if err := ValidateNaiveTLS(cert, cfg.RealitySNI); err != nil {
			return "", err
		}
		// Never embed the source file: it may also contain a private key.
		naiveCert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)

	p := buildParams{
		cfg:       cfg,
		xrKeys:    xrKeys,
		sbKeys:    sbKeys,
		serverIP:  serverIP,
		host:      host,
		prefix:    prefix,
		encVal:    encVal,
		hexPin:    hexPin,
		b64Pin:    b64Pin,
		tlsSNI:    tlsSNI,
		naiveCert: naiveCert,
		argoProto: argoProto,
	}

	out := nodeOutputs{}
	out.addXray(p)
	out.addSingbox(p)
	out.addSnell(p)
	appendArgoNodes(p, &out)

	return renderAndSave(
		cfg,
		host,
		out.allLinks,
		out.srLinks,
		out.surgeLines,
		out.clashProxies,
		out.clashNames,
		out.sbOutbounds,
		out.sbTags,
	)
}

// buildParams bundles the derived values shared by every per-protocol builder.
// The builder functions take the individual fields they need instead of the
// struct so the code that emits a config reads the same as the config itself.
type buildParams struct {
	cfg       *config.Config
	xrKeys    *xray.Keys
	sbKeys    *singbox.Keys
	serverIP  string
	host      string
	prefix    string
	encVal    string
	hexPin    string
	b64Pin    string
	tlsSNI    string
	naiveCert string
	argoProto string
}

type nodeOutputs struct {
	allLinks     []string
	srLinks      []string
	surgeLines   []string
	clashProxies []clashProxy
	clashNames   []string
	sbOutbounds  []sbOutbound
	sbTags       []string
}

func sbTLS(sni, b64Pin string, alpn []string) *sbTLSConfig {
	t := &sbTLSConfig{
		Enabled:    true,
		ServerName: sni,
		ALPN:       alpn,
	}
	if b64Pin != "" {
		t.CertificatePublicKeySHA256 = []string{b64Pin}
	}
	return t
}

// ValidateNaiveTLS checks the same identity before service startup and subscription export.
func ValidateNaiveTLS(cert *x509.Certificate, fallback string) error {
	if cert == nil {
		return fmt.Errorf("missing Naive TLS certificate")
	}
	name := CertificateServerName(cert, fallback)
	if strings.Contains(name, "*") {
		return fmt.Errorf("Naive TLS server name %q must be a concrete hostname covered by the certificate; set --sni", name)
	}
	if err := cert.VerifyHostname(name); err != nil {
		return fmt.Errorf("Naive TLS server name: %w", err)
	}
	return nil
}

// CertificateServerName selects the server identity exported to TLS clients.
func CertificateServerName(cert *x509.Certificate, fallback string) string {
	fallback = strings.TrimSpace(fallback)
	if cert != nil {
		// Prefer an explicitly configured concrete name that the certificate
		// actually covers. This keeps wildcard certificates usable when --sni
		// selects one of the hosts they protect.
		if fallback != "" && !strings.Contains(fallback, "*") &&
			cert.VerifyHostname(fallback) == nil {
			return fallback
		}
		for _, d := range cert.DNSNames {
			if d = strings.TrimSpace(d); d != "" &&
				!strings.Contains(d, "*") &&
				cert.VerifyHostname(d) == nil {
				return d
			}
		}
		if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" &&
			!strings.Contains(cn, "*") &&
			cert.VerifyHostname(cn) == nil {
			return cn
		}
	}
	if sni := fallback; sni != "" {
		return sni
	}
	if cert != nil {
		for _, d := range cert.DNSNames {
			if d = strings.TrimSpace(d); d != "" {
				return d
			}
		}
		if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
			return cn
		}
	}
	return "www.bing.com"
}

func formatHost(ip string) string {
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		return "[" + ip + "]"
	}
	return ip
}

func cred(
	m map[config.ProtoKey]string,
	k config.ProtoKey,
	fallback string,
) string {
	if v := m[k]; v != "" {
		return v
	}
	return fallback
}

func boolPtr(v bool) *bool { return &v }

func intPtr(v int) *int { return &v }

func applyClashTLS(p *clashProxy, hexPin string) {
	if hexPin != "" {
		var fingerprint strings.Builder
		for i := 0; i < len(hexPin); i++ {
			if i > 0 && i%2 == 0 {
				fingerprint.WriteByte(':')
			}
			fingerprint.WriteByte(hexPin[i])
		}
		p.Fingerprint = fingerprint.String()
	}
}

func vlessEncryptionValue(encVal string) string {
	if encVal != "" && encVal != "none" {
		return encVal
	}
	return ""
}
