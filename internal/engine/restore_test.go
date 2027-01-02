package engine

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"tunx/internal/config"
	"tunx/internal/core"
)

func TestRestoreDeployment(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".tunx")
	cfg, err := config.InitBaseConfig(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Ports[config.ProtoVLPT] = 443
	if err := config.SaveToFile(cfg); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("tunx", "old program")
	backup, err := core.BackupDeployment(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	write("tunx", "new program")
	cfg.Ports[config.ProtoVLPT] = 9443
	if err := config.SaveToFile(cfg); err != nil {
		t.Fatal(err)
	}
	safety, err := RestoreDeployment(dir, backup)
	if err != nil {
		t.Fatal(err)
	}
	check := func(port int) {
		t.Helper()
		fc, err := config.LoadFileConfig(dir)
		if err != nil || fc.Protocols["vless_reality"] != port {
			t.Fatal("wrong restored port", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "tunx"))
		if err != nil || string(data) != "new program" {
			t.Fatal("program replaced")
		}
	}
	check(443)
	if _, err := RestoreDeployment(dir, safety); err != nil {
		t.Fatal(err)
	}
	check(9443)
	b, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, b[:len(b)-4], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreDeployment(dir, backup); err == nil {
		t.Fatal("accepted truncated archive")
	}
	check(9443)
}

func TestRejectUnsafeBackup(t *testing.T) {
	for _, name := range []string{"../escape", "uuid"} {
		f, err := os.CreateTemp(t.TempDir(), "bad")
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		h := &tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: "outside"}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Close()
		gz.Close()
		f.Close()
		if _, err := readSnapshot(f.Name()); err == nil || err.Error() == "oversized or incomplete deployment backup" {
			t.Fatal("unsafe entry not rejected")
		}
	}
}
