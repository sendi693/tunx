package config

import (
	"fmt"
	"net"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"
)

type ACMEConfig struct {
	Domain   string `json:"domain"`
	Email    string `json:"email"`
	Webroot  string `json:"webroot,omitempty"`
	AgreeTOS bool   `json:"agree_tos"`
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func (c *Config) ValidateACME() error {
	a := c.ACME
	if a == nil {
		return nil
	}
	if c.TLSCert != "" || c.TLSKey != "" {
		return fmt.Errorf("ACME conflicts with manual TLS paths; clear them with --tls-cert off or use --acme-domain off")
	}
	if !a.AgreeTOS {
		return fmt.Errorf("review Let's Encrypt terms and pass --acme-agree-tos to enable ACME")
	}
	if len(a.Domain) > 240 || !strings.Contains(a.Domain, ".") || net.ParseIP(a.Domain) != nil {
		return fmt.Errorf("ACME requires a concrete DNS name")
	}
	for _, label := range strings.Split(a.Domain, ".") {
		if !dnsLabel.MatchString(label) {
			return fmt.Errorf("invalid ACME DNS label")
		}
	}
	if addr, err := mail.ParseAddress(a.Email); err != nil || addr.Address != a.Email || strings.HasPrefix(a.Email, "-") {
		return fmt.Errorf("set a valid --acme-email")
	}
	if a.Webroot != "" && (!filepath.IsAbs(a.Webroot) || strings.ContainsAny(a.Webroot, "\x00\r\n")) {
		return fmt.Errorf("--acme-webroot must be an absolute directory path")
	}
	return nil
}

func (c *Config) ManagedTLS() bool {
	return c.TLSCert == "" && c.TLSKey == "" && c.UsesTLSCertificate()
}

// UsesTLSCertificate includes deployments with externally managed certificates.
func (c *Config) UsesTLSCertificate() bool {
	for _, p := range []ProtoKey{ProtoHYPT, ProtoTUPT, ProtoANPT, ProtoNVPT, ProtoVMST, ProtoTRPT, ProtoHTPT, ProtoXUPT, ProtoXCPT, ProtoVWST} {
		if c.Ports[p] > 0 {
			return true
		}
	}
	return false
}
