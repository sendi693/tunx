package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/sub"
)

func TestRenewalLifecycle(t *testing.T) {
	dir := t.TempDir()
	s := renewalRunner{RenewalSnapshot: config.RenewalSnapshot{IP: "192.0.2.5", Config: config.Config{BaseDir: dir, SubDir: filepath.Join(dir, "sub"), SubID: "demo", SubEnabled: true, SubPort: 18080, UUID: "private-credential", RealitySNI: "naive.example.org", Ports: map[config.ProtoKey]int{config.ProtoNVPT: 11444}}}}
	c := &s.Config
	cert, key, err := deploymentTLS(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sub.Generate(c, config.PublicMaterials{}, s.IP); err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	profile := filepath.Join(c.SubDir, c.SubID, "singbox.json")
	before := map[string][]byte{}
	for _, path := range []string{cert, key, profile, filepath.Join(dir, "jh.txt")} {
		before[path] = read(path)
	}
	unchanged := func() {
		t.Helper()
		for p, b := range before {
			if !bytes.Equal(b, read(p)) {
				t.Fatalf("unexpected change: %s", p)
			}
		}
	}
	leaf, err := core.LoadCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	due := leaf.NotAfter.Add(-14 * 24 * time.Hour)
	attempts := 0
	fail := true
	plan := func(*config.Config) (func() error, error) {
		return func() error {
			attempts++
			if fail && attempts == 1 {
				return errors.New("simulated failed restart")
			}
			return nil
		}, nil
	}
	if err = s.renew(context.Background(), due.Add(-time.Second), plan); err != nil || attempts != 0 {
		t.Fatalf("premature renewal: %v", err)
	}
	unchanged()
	if err = s.renew(context.Background(), due, plan); err == nil || attempts != 2 {
		t.Fatalf("rollback: %v, attempts %d", err, attempts)
	}
	unchanged()
	fail = false
	if err = s.renew(context.Background(), due, plan); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 || bytes.Equal(read(cert), before[cert]) || bytes.Equal(read(key), before[key]) {
		t.Fatal("certificate and key were not rotated")
	}
	if _, _, err = core.ResolveTLSCert(dir, cert, key, ""); err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(string(read(cert)))
	if !bytes.Contains(read(profile), quoted) || !bytes.Contains(read(profile), []byte(c.UUID)) || !bytes.Contains(read(profile), []byte(s.IP)) {
		t.Fatal("subscription lost its certificate, account or IP")
	}
}

func TestManagedTLSModes(t *testing.T) {
	dir := t.TempDir()
	c := &config.Config{BaseDir: dir, Ports: map[config.ProtoKey]int{config.ProtoNVPT: 443}, TLSCert: "custom.pem", TLSKey: "manual.key"}
	if c.ManagedTLS() {
		t.Fatal("manual pair would be rotated")
	}
	a := &config.ACMEConfig{Domain: "test.example.org", Email: "admin@example.org", AgreeTOS: true}
	c.ACME = a
	if c.ValidateACME() == nil {
		t.Fatal("manual pair conflicts with ACME")
	}
	c.TLSCert, c.TLSKey = "", ""
	if err := c.ValidateACME(); err != nil {
		t.Fatal(err)
	}
	if !c.ManagedTLS() || filepath.Base(c.CertPath()) == "cert.crt" {
		t.Fatal("expected isolated ACME files")
	}
	args := certbotArgs(dir, a)
	if !slices.Contains(args, "--standalone") || !slices.Contains(args, "--keep-until-expiring") {
		t.Fatal(args)
	}
	a.Webroot = dir
	args = certbotArgs(dir, a)
	if !slices.Contains(args, "--webroot") || slices.Contains(args, "--standalone") {
		t.Fatal(args)
	}
	c.DisableRenewal = true
	if err := config.SaveToFile(c); err != nil {
		t.Fatal(err)
	}
	fc, err := config.LoadFileConfig(dir)
	if err != nil || fc.ACME == nil || *fc.ACME != *a || !fc.DisableRenewal {
		t.Fatal("lost renewal preferences", err)
	}
	a.AgreeTOS = false
	if c.ValidateACME() == nil {
		t.Fatal("implicit agreement")
	}
	a.AgreeTOS = true
	for _, d := range []string{"*.example.org", "127.0.0.1", "../../other", "example.org/../key"} {
		a.Domain = d
		if c.ValidateACME() == nil {
			t.Fatal(d)
		}
	}
}

func TestACMEFailurePreservesFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	c := &config.Config{BaseDir: dir, Ports: map[config.ProtoKey]int{config.ProtoNVPT: 443}, ACME: &config.ACMEConfig{Domain: "test.example.org", Email: "admin@example.org", AgreeTOS: true}}
	for _, path := range []string{c.CertPath(), c.KeyPath()} {
		if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := deploymentTLS(context.Background(), c); err == nil {
		t.Fatal("missing certbot should fail")
	}
	for _, path := range []string{c.CertPath(), c.KeyPath()} {
		if b, err := os.ReadFile(path); err != nil || string(b) != "existing" {
			t.Fatal("ACME failure modified deployment")
		}
	}
}
