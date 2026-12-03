package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestBaseDirDoesNotInitializeDeployment(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir, err := BaseDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".tunx"); dir != want {
		t.Fatalf("BaseDir() = %q, want %q", dir, want)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("deployment must remain uninitialized, stat error = %v", err)
	}
}

func TestReadSubscriptionPortDoesNotCreatePortFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("sub", "y")
	t.Setenv("subpt", "")
	port, err := ReadSubscriptionPort(dir)
	if err != nil || port != 18080 {
		t.Fatalf("got port %d, error %v", port, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "subport.log")); !errors.Is(
		err,
		fs.ErrNotExist,
	) {
		t.Fatalf("expected no port file, got %v", err)
	}
}
