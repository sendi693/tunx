package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"tunx/internal/config"
	"tunx/internal/sub"
)

// Only public metadata is persisted. Reopen both paths on every check so
// Certbot's live/ symlink rotations are visible even when timestamps match.
type externalIdentity struct {
	SHA256 string
	Name   string
}

func readExternal(c *config.Config) (*externalIdentity, error) {
	if c.TLSCert == "" || c.TLSKey == "" || c.ACME != nil {
		return nil, fmt.Errorf("expected external certificate and key paths")
	}
	pair, err := tls.LoadX509KeyPair(c.CertPath(), c.KeyPath())
	if err != nil {
		return nil, fmt.Errorf("external TLS key pair: %w", err)
	}
	h := sha256.New()
	var name string
	now := time.Now()
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("external TLS certificate %d: %w", i, err)
		}
		if i == 0 {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, fmt.Errorf("external TLS leaf outside validity period")
			}
			name = sub.CertificateServerName(cert, c.RealitySNI)
			if cert.VerifyHostname(name) != nil {
				if c.HasNaive() {
					return nil, fmt.Errorf("external TLS certificate does not cover %q", name)
				}
				name = ""
			}
		}
		h.Write(der)
	}
	return &externalIdentity{SHA256: fmt.Sprintf("%x", h.Sum(nil)), Name: name}, nil
}

func (s *renewalState) syncExternal(ctx context.Context, plan func(*config.Config) (func() error, error)) error {
	if s.External == nil || s.External.SHA256 == "" {
		return fmt.Errorf("missing external TLS baseline; run tunx up")
	}
	c := &s.Config
	next, err := readExternal(c)
	if err != nil {
		return err
	}
	if next.SHA256 == s.External.SHA256 {
		fmt.Println("[OK] External TLS certificate unchanged")
		return nil
	}
	if s.External.Name != "" && next.Name != s.External.Name {
		return fmt.Errorf("external TLS server name changed from %q to %q; verify and run tunx up to accept", s.External.Name, next.Name)
	}
	stage, err := os.MkdirTemp(c.BaseDir, ".renew-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	return s.publish(ctx, plan, stage, c.CertPath(), c.KeyPath(), nil, next)
}

func (s *renewalState) activateExternal(next *externalIdentity, files []replacement, reload func() error) error {
	// The external issuer owns both files. Only publish the staged subscriptions
	// and new baseline once activation succeeds with a stable pair.
	check := func() error {
		current, err := readExternal(&s.Config)
		if err != nil {
			return err
		}
		if *current != *next {
			return fmt.Errorf("external TLS files changed during synchronization; retry")
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	updated := *s
	updated.External = next
	data, err := json.Marshal(updated)
	if err != nil {
		return err
	}
	files = append(files, replacement{filepath.Join(s.Config.BaseDir, renewalFile), data})
	if err = reload(); err != nil {
		return err
	}
	if err = check(); err != nil {
		return err
	}
	if err = installFiles(files, func() error { return nil }); err != nil {
		return err
	}
	s.External = next
	fmt.Println("[OK] External TLS certificate synchronized. Refresh client subscriptions.")
	return nil
}
