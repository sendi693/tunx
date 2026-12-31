package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/sub"
)

func TestExternalTLSRotation(t *testing.T) {
	dir, live := t.TempDir(), t.TempDir()
	const name = "node.example.org"
	s := renewalRunner{RenewalSnapshot: config.RenewalSnapshot{IP: "192.0.2.8", Config: config.Config{
		BaseDir: dir, SubDir: filepath.Join(dir, "sub"), SubEnabled: true, SubID: "test", SubPort: 18080, UUID: "test-secret",
		Ports: map[config.ProtoKey]int{config.ProtoNVPT: 11444}, RealitySNI: "other.example.org",
		TLSCert: filepath.Join(live, "fullchain.pem"), TLSKey: filepath.Join(live, "privkey.pem"),
	}}}
	c := &s.Config
	if c.ManagedTLS() || !c.UsesTLSCertificate() {
		t.Fatal("external TLS must be observed but not issued")
	}
	pair := func(host string) (string, string) {
		t.Helper()
		cert, key, err := core.EnsureSelfSignedCert(t.TempDir(), host)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	link := func(target, path string) {
		t.Helper()
		if runtime.GOOS == "windows" {
			if err := config.WriteFileAtomic(path, read(target), 0600); err != nil {
				t.Fatal(err)
			}
			return
		}
		if err := os.Symlink(target, path+".next"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".next", path); err != nil {
			t.Fatal(err)
		}
	}
	oldCert, oldKey := pair(name)
	link(oldCert, c.TLSCert)
	link(oldKey, c.TLSKey)
	var err error
	s.External, err = readExternal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sub.Generate(c, config.PublicMaterials{}, s.IP); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(c.SubDir, c.SubID, "singbox.json")
	state := config.StateFilePath(dir)
	if err = saveRenewalSnapshot(dir, &s.RenewalSnapshot); err != nil {
		t.Fatal(err)
	}
	data := read(state)
	original := read(profile)
	attempts := 0
	fail := false
	run := func() error {
		return s.renew(context.Background(), time.Now(), func(*config.Config) (func() error, error) {
			return func() error {
				attempts++
				if fail {
					return errors.New("restart failed")
				}
				return nil
			}, nil
		})
	}
	if err := checkRenewal(context.Background(), dir, true); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil || attempts != 0 {
		t.Fatal("unchanged", err)
	}
	wrongCert, wrongKey := pair("unexpected.example.org")
	link(wrongCert, c.TLSCert)
	link(wrongKey, c.TLSKey)
	if err := run(); err == nil || attempts != 0 {
		t.Fatal("accepted changed domain")
	}
	cert, key := pair(name)
	link(cert, c.TLSCert)
	if err := run(); err == nil || attempts != 0 {
		t.Fatal("accepted partial rotation")
	}
	link(key, c.TLSKey)
	fail = true
	if err := run(); err == nil || attempts != 1 {
		t.Fatal("expected activation failure")
	}
	if !bytes.Equal(read(profile), original) || !bytes.Equal(read(state), data) {
		t.Fatal("failed activation advanced subscription or fingerprint")
	}
	fail = false
	if err := run(); err != nil || attempts != 2 {
		t.Fatal("retry failed", err)
	}
	quoted, _ := json.Marshal(string(read(cert)))
	if !bytes.Contains(read(profile), quoted) || bytes.Contains(read(state), []byte("PRIVATE KEY")) {
		t.Fatal("incorrect subscription or private key copied")
	}
	if !bytes.Equal(read(c.TLSCert), read(cert)) || !bytes.Equal(read(c.TLSKey), read(key)) {
		t.Fatal("external files modified")
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{c.TLSCert, c.TLSKey} {
			if _, err := os.Readlink(p); err != nil {
				t.Fatal("symlink replaced", err)
			}
		}
	}
	snap, err := loadRenewalSnapshot(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.RenewalSnapshot = *snap
	if err := run(); err != nil || attempts != 2 {
		t.Fatal("duplicate restart after successful sync", err)
	}
	for _, path := range []string{"cert.crt", "private.key", "acme"} {
		if _, err := os.Stat(filepath.Join(dir, path)); !os.IsNotExist(err) {
			t.Fatal("unexpected managed certificate output", path)
		}
	}
}
