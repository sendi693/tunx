package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
)

func certbotArgs(dir string, a *config.ACMEConfig) []string {
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--keep-until-expiring", "--email", a.Email,
		"--cert-name", a.Domain, "-d", a.Domain, "--config-dir", filepath.Join(dir, "config"), "--work-dir", filepath.Join(dir, "work"), "--logs-dir", filepath.Join(dir, "logs")}
	if a.Webroot != "" {
		return append(args, "--webroot", "--webroot-path", a.Webroot)
	}
	return append(args, "--standalone")
}

func obtainACME(ctx context.Context, c *config.Config) (string, string, error) {
	if err := c.ValidateACME(); err != nil {
		return "", "", err
	}
	dir := filepath.Join(c.BaseDir, "acme")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "certbot", certbotArgs(dir, c.ACME)...)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", "", fmt.Errorf("certbot: %w (see %s)", err, filepath.Join(dir, "logs"))
	}
	live := filepath.Join(dir, "config", "live", c.ACME.Domain)
	return filepath.Join(live, "fullchain.pem"), filepath.Join(live, "privkey.pem"), nil
}

func validatePair(cert, key []byte, domain string) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("candidate certificate outside validity period")
	}
	if domain != "" {
		chain := x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			intermediate, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, err
			}
			chain.AddCert(intermediate)
		}
		if _, err = leaf.Verify(x509.VerifyOptions{DNSName: domain, Intermediates: chain}); err != nil {
			return nil, fmt.Errorf("verify ACME chain: %w", err)
		}
	}
	return leaf, nil
}

type replacement struct {
	path string
	data []byte
}

func installFiles(files []replacement, activate func() error) error {
	originals := make([][]byte, len(files))
	existed := make([]bool, len(files))
	modes := make([]os.FileMode, len(files))
	for i, f := range files {
		modes[i] = 0o600
		info, err := os.Lstat(f.path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace non-regular file %s", f.path)
		}
		existed[i] = true
		modes[i] = info.Mode().Perm()
		originals[i], err = os.ReadFile(f.path)
		if err != nil {
			return err
		}
	}
	rollback := func(n int) error {
		var result error
		for i := n - 1; i >= 0; i-- {
			var err error
			if !existed[i] {
				err = os.Remove(files[i].path)
			} else {
				err = config.WriteFileAtomic(files[i].path, originals[i], modes[i])
			}
			result = errors.Join(result, err)
		}
		return result
	}
	for i, f := range files {
		if err := config.WriteFileAtomic(f.path, f.data, modes[i]); err != nil {
			return errors.Join(err, rollback(i))
		}
	}
	if err := activate(); err != nil {
		if restore := rollback(len(files)); restore != nil {
			return errors.Join(err, fmt.Errorf("restore files: %w", restore))
		}
		return errors.Join(err, activate())
	}
	return nil
}

func candidate(c *config.Config, certPath, keyPath string) ([]replacement, error) {
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	domain := ""
	if c.ACME != nil {
		domain = c.ACME.Domain
	}
	leaf, err := validatePair(cert, key, domain)
	if err != nil {
		return nil, err
	}
	if current, err := core.LoadCertificate(c.CertPath()); err == nil && bytes.Equal(current.Raw, leaf.Raw) {
		if _, err = tls.LoadX509KeyPair(c.CertPath(), c.KeyPath()); err == nil {
			return nil, nil
		}
	}
	return []replacement{{c.KeyPath(), key}, {c.CertPath(), cert}}, nil
}

func deploymentTLS(ctx context.Context, c *config.Config) (string, string, error) {
	if c.ACME == nil {
		return core.ResolveTLSCert(c.BaseDir, c.TLSCert, c.TLSKey, c.TLSServerName())
	}
	if err := c.ValidateACME(); err != nil {
		return "", "", err
	}
	if !c.ManagedTLS() {
		return "", "", fmt.Errorf("ACME requires a TLS protocol")
	}
	cert, key, err := obtainACME(ctx, c)
	if err != nil {
		return "", "", err
	}
	files, err := candidate(c, cert, key)
	if err != nil {
		return "", "", err
	}
	if err = installFiles(files, func() error { return nil }); err != nil {
		return "", "", err
	}
	return c.CertPath(), c.KeyPath(), nil
}
