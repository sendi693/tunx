package core

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestSelfUpdateAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(
			"self-update smoke-tests shell-script binaries; exercised on Unix runners",
		)
	}
	baseDir := t.TempDir()
	targetBin := filepath.Join(baseDir, "tunx")

	oldBin := []byte("#!/bin/sh\necho tunx v1\nexit 0\n")
	newBin := []byte("#!/bin/sh\necho tunx v2\nexit 0\n")
	badBin := []byte("#!/bin/sh\necho broken >&2\nexit 1\n")

	if err := os.WriteFile(targetBin, oldBin, 0o700); err != nil {
		t.Fatal(err)
	}

	var currentPayload []byte
	var currentSHA string
	var serveSHA bool

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/tunx-linux":
				_, _ = w.Write(currentPayload)
			case "/tunx-linux.sha256":
				if !serveSHA {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte(currentSHA + "  tunx-linux\n"))
			default:
				http.NotFound(w, r)
			}
		}),
	)
	defer srv.Close()

	// 1. Missing TUNX_REPO and TUNX_BIN_URL must fail clearly.
	t.Setenv("TUNX_BIN_URL", "")
	t.Setenv("TUNX_REPO", "")
	t.Setenv("TUNX_BIN_SHA256", "")
	t.Setenv("TUNX_ALLOW_UNVERIFIED", "")
	if _, err := SelfUpdate(baseDir, targetBin); err == nil {
		t.Fatal("expected error when neither TUNX_BIN_URL nor TUNX_REPO is set")
	}

	t.Setenv("TUNX_BIN_URL", srv.URL+"/tunx-linux")

	// 2. Checksum mismatch rejected without modifying targetBin.
	currentPayload = newBin
	currentSHA = strings.Repeat("0", 64)
	serveSHA = true
	if updated, err := SelfUpdate(baseDir, targetBin); err == nil || updated {
		t.Fatalf(
			"expected checksum mismatch error, got updated=%v err=%v",
			updated,
			err,
		)
	}
	if got, _ := os.ReadFile(targetBin); string(got) != string(oldBin) {
		t.Fatalf("targetBin modified on checksum mismatch")
	}

	// 3. Bad binary (fails `version` smoke check) rejected even with valid checksum.
	currentPayload = badBin
	currentSHA = sha256Hex(badBin)
	if updated, err := SelfUpdate(baseDir, targetBin); err == nil || updated {
		t.Fatalf(
			"expected smoke check error for bad binary, got updated=%v err=%v",
			updated,
			err,
		)
	}
	if got, _ := os.ReadFile(targetBin); string(got) != string(oldBin) {
		t.Fatalf("targetBin modified on smoke check failure")
	}

	// 4. Valid update via .sha256 sidecar succeeds and saves .previous.
	currentPayload = newBin
	currentSHA = sha256Hex(newBin)
	updated, err := SelfUpdate(baseDir, targetBin)
	if err != nil {
		t.Fatalf("SelfUpdate failed: %v", err)
	}
	if !updated {
		t.Fatal("expected updated=true on first upgrade")
	}
	if got, _ := os.ReadFile(targetBin); string(got) != string(newBin) {
		t.Fatalf("targetBin = %q, want %q", got, newBin)
	}
	if got, _ := os.ReadFile(targetBin + ".previous"); string(
		got,
	) != string(
		oldBin,
	) {
		t.Fatalf("targetBin.previous = %q, want %q", got, oldBin)
	}

	// 5. Re-running with identical binary is a no-op and preserves .previous.
	updated, err = SelfUpdate(baseDir, targetBin)
	if err != nil {
		t.Fatalf("second SelfUpdate failed: %v", err)
	}
	if updated {
		t.Fatal("expected updated=false when already up to date")
	}
	if got, _ := os.ReadFile(targetBin + ".previous"); string(
		got,
	) != string(
		oldBin,
	) {
		t.Fatalf("targetBin.previous overwritten on no-op update")
	}

	// 6. SelfRollback restores oldBin.
	if err := SelfRollback(baseDir, targetBin); err != nil {
		t.Fatalf("SelfRollback failed: %v", err)
	}
	if got, _ := os.ReadFile(targetBin); string(got) != string(oldBin) {
		t.Fatalf("after rollback targetBin = %q, want %q", got, oldBin)
	}

	// 7. SelfRollback fails when .previous no longer exists.
	if err := SelfRollback(baseDir, targetBin); err == nil {
		t.Fatal("expected SelfRollback to fail when .previous is missing")
	}

	// 8. SelfRollback rejects a broken .previous binary without clobbering targetBin.
	if err := os.WriteFile(targetBin+".previous", badBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SelfRollback(baseDir, targetBin); err == nil {
		t.Fatal("expected SelfRollback to reject broken .previous binary")
	}
	if got, _ := os.ReadFile(targetBin); string(got) != string(oldBin) {
		t.Fatalf("targetBin modified after rejected rollback")
	}
}

func TestBackupDeployment(t *testing.T) {
	parent := t.TempDir()
	baseDir := filepath.Join(parent, ".tunx")
	if err := os.MkdirAll(filepath.Join(baseDir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Files that should be included.
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(baseDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("tunx.json", `{"ok":true}`)
	mustWrite("sub/nodes.txt", "vless://example")

	// Transient files and directories that must be excluded.
	mustWrite("ui-login-123.txt", "temporary token")
	mustWrite("xr.pid", "12345")
	mustWrite(".tunx.lock", "")
	mustWrite("other.lock", "")
	mustWrite(".update.abc123/tunx", "temp")
	mustWrite(".tunx-upgrade-999/tunx", "temp")
	mustWrite(".xray-upgrade-111/xray", "temp")

	archivePath, err := BackupDeployment(baseDir, "")
	if err != nil {
		t.Fatalf("BackupDeployment failed: %v", err)
	}
	if filepath.Dir(filepath.Dir(archivePath)) != parent {
		t.Fatalf("expected backup under %s, got %s", parent, archivePath)
	}
	if filepath.Base(archivePath) != "deployment.tar.gz" {
		t.Fatalf("unexpected archive name: %s", archivePath)
	}

	info, err := os.Stat(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	// Windows does not model POSIX permission bits; the mode is only
	// meaningful on the Unix hosts tunx deploys to.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode = %o, want 0600", info.Mode().Perm())
	}

	// Inspect tar.gz entries.
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()

	entries := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			entries[hdr.Name] = string(b)
		} else {
			entries[hdr.Name] = ""
		}
	}

	if entries["tunx.json"] != `{"ok":true}` {
		t.Fatalf("missing or wrong tunx.json in archive: %#v", entries)
	}
	if entries["sub/nodes.txt"] != "vless://example" {
		t.Fatalf("missing or wrong sub/nodes.txt in archive: %#v", entries)
	}
	for name := range entries {
		if name == "ui-login-123.txt" || strings.HasSuffix(name, ".pid") ||
			strings.HasSuffix(name, ".lock") ||
			strings.Contains(name, ".update.") ||
			strings.Contains(name, "-upgrade-") {
			t.Fatalf("unexpected excluded entry found in archive: %s", name)
		}
	}
}
