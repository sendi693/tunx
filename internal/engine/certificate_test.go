package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInstallFilesPreservesPermissions(t *testing.T) {
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "cert.crt")
	keyPath := filepath.Join(dir, "private.key")
	newPath := filepath.Join(dir, "extra.txt")

	if err := os.WriteFile(pubPath, []byte("old-cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("old-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubBefore, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	keyBefore, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	files := []replacement{
		{path: pubPath, data: []byte("new-cert")},
		{path: keyPath, data: []byte("new-key")},
		{path: newPath, data: []byte("new-extra")},
	}

	calls := 0
	err = installFiles(files, func() error {
		calls++
		if calls == 1 {
			return errors.New("activate failed")
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected activate error")
	}
	if b, err := os.ReadFile(pubPath); err != nil || string(b) != "old-cert" {
		t.Fatalf("pubPath after rollback = %q, err=%v", string(b), err)
	}
	if b, err := os.ReadFile(keyPath); err != nil || string(b) != "old-key" {
		t.Fatalf("keyPath after rollback = %q, err=%v", string(b), err)
	}
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatalf("expected newPath to be removed on rollback, err=%v", err)
	}
	pubAfterRollback, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	keyAfterRollback, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if pubAfterRollback.Mode().Perm() != pubBefore.Mode().Perm() {
		t.Fatalf("pubPath rollback mode = %o, want %o", pubAfterRollback.Mode().Perm(), pubBefore.Mode().Perm())
	}
	if keyAfterRollback.Mode().Perm() != keyBefore.Mode().Perm() {
		t.Fatalf("keyPath rollback mode = %o, want %o", keyAfterRollback.Mode().Perm(), keyBefore.Mode().Perm())
	}

	if err := installFiles(files, func() error { return nil }); err != nil {
		t.Fatalf("installFiles failed: %v", err)
	}
	pubAfter, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	keyAfter, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if pubAfter.Mode().Perm() != pubBefore.Mode().Perm() {
		t.Fatalf("pubPath mode = %o, want %o", pubAfter.Mode().Perm(), pubBefore.Mode().Perm())
	}
	if keyAfter.Mode().Perm() != keyBefore.Mode().Perm() {
		t.Fatalf("keyPath mode = %o, want %o", keyAfter.Mode().Perm(), keyBefore.Mode().Perm())
	}
	if runtime.GOOS != "windows" {
		if pubAfter.Mode().Perm() != 0o644 {
			t.Fatalf("expected 0644 on pubPath, got %o", pubAfter.Mode().Perm())
		}
		if keyAfter.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on keyPath, got %o", keyAfter.Mode().Perm())
		}
	}
}
