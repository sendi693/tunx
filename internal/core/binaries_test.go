package core

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCoreUpgradeAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(
			"fake core binaries are shell scripts; the upgrade flow is exercised on Unix runners",
		)
	}
	base_dir := t.TempDir()
	active := filepath.Join(base_dir, "xray")
	old_bin := "#!/bin/sh\n# old\nexit 0\n"
	new_bin := "#!/bin/sh\n# new\nexit 0\n"
	bad_bin := "#!/bin/sh\nexit 1\n"
	for name, content := range map[string]string{"xray": old_bin, "xr.json": "{}"} {
		if err := os.WriteFile(filepath.Join(base_dir, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	upgrade := func(content string) error {
		return install_core_binary(
			base_dir,
			"xray",
			"xr.json",
			func(path string) error {
				return os.WriteFile(path, []byte(content), 0o700)
			},
		)
	}
	expect_binary := func(path, want string) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("read %s: got %q, error %v, want %q", path, got, err, want)
		}
	}
	if err := upgrade(bad_bin); err == nil {
		t.Fatal("expected invalid candidate to be rejected")
	}
	expect_binary(active, old_bin)
	for i := 0; i < 2; i++ {
		if err := upgrade(new_bin); err != nil {
			t.Fatal(err)
		}
	}
	expect_binary(active, new_bin)
	expect_binary(active+".previous", old_bin)
	if err := RestorePreviousCore(base_dir, "xray"); err != nil {
		t.Fatal(err)
	}
	expect_binary(active, old_bin)
}

func TestParseChecksumText(t *testing.T) {
	want := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cases := []struct {
		name  string
		text  string
		asset string
	}{
		{
			name:  "xray dgst",
			text:  "MD5= deadbeef\nSHA1= deadbeef\nSHA2-256= " + want + "\n",
			asset: "Xray-linux-64.zip",
		},
		{
			name:  "sha256sums",
			text:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.tar.gz\n" + want + "  sing-box-1.12.0-linux-amd64.tar.gz\n",
			asset: "sing-box-1.12.0-linux-amd64.tar.gz",
		},
		{
			name:  "cloudflared release body",
			text:  "### SHA256 Checksums:\ncloudflared-linux-amd64: " + want + "\n",
			asset: "cloudflared-linux-amd64",
		},
		{
			name:  "bare sha256",
			text:  want + "\n",
			asset: "tunx-linux-amd64",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseChecksumText(tc.text, tc.asset); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}

func TestVerifyDownloadChecksum(t *testing.T) {
	payload := []byte("verified-binary-payload")
	sum := sha256.Sum256(payload)
	goodHex := hex.EncodeToString(sum[:])

	if err := verifyDownloadChecksum("xray", "TUNX_XRAY_SHA256", payload, "sha256:"+goodHex); err != nil {
		t.Fatalf("expected valid checksum to pass, got %v", err)
	}
	if err := verifyDownloadChecksum("xray", "TUNX_XRAY_SHA256", payload, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("expected mismatched checksum to fail")
	}
	t.Setenv("TUNX_ALLOW_UNVERIFIED", "")
	if err := verifyDownloadChecksum("xray", "TUNX_XRAY_SHA256", payload, ""); err == nil {
		t.Fatal("expected missing checksum to fail closed")
	}
	t.Setenv("TUNX_ALLOW_UNVERIFIED", "1")
	if err := verifyDownloadChecksum("xray", "TUNX_XRAY_SHA256", payload, ""); err != nil {
		t.Fatalf(
			"expected TUNX_ALLOW_UNVERIFIED=1 to allow missing checksum, got %v",
			err,
		)
	}
}
