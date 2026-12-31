package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

func useTestDLClient(t *testing.T, srv *httptest.Server) {
	t.Helper()
	prev := dlHTTPClient
	client := srv.Client()
	client.CheckRedirect = checkHTTPSRedirect
	dlHTTPClient = client
	t.Cleanup(func() { dlHTTPClient = prev })
}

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
		return installCoreBinary(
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

func TestEnsureSnellAndRollback(t *testing.T) {
	makeZip := func(content string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("snell-server")
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("zip close: %v", err)
		}
		return buf.Bytes()
	}

	zipV1 := makeZip("snell-v6-bin-1")
	sumV1 := sha256.Sum256(zipV1)
	hexV1 := hex.EncodeToString(sumV1[:])

	zipV2 := makeZip("snell-v6-bin-2")
	sumV2 := sha256.Sum256(zipV2)
	hexV2 := hex.EncodeToString(sumV2[:])

	currentZip := zipV1
	currentSHA := hexV1
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/snell-server-v6.0.0-linux-amd64.zip":
			_, _ = w.Write(currentZip)
		case "/snell-server-v6.0.0-linux-amd64.zip.sha256":
			_, _ = w.Write([]byte(currentSHA + "  snell-server-v6.0.0-linux-amd64.zip\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	useTestDLClient(t, srv)

	baseDir := t.TempDir()
	t.Setenv("TUNX_SNELL_URL", srv.URL+"/snell-server-v6.0.0-linux-amd64.zip")
	t.Setenv("TUNX_SNELL_SHA256", "")
	t.Setenv("TUNX_ALLOW_UNVERIFIED", "")

	binPath, err := EnsureSnell(baseDir, false)
	if err != nil {
		t.Fatalf("EnsureSnell v1 failed: %v", err)
	}
	got, err := os.ReadFile(binPath)
	if err != nil || string(got) != "snell-v6-bin-1" {
		t.Fatalf("got %q (err=%v), want snell-v6-bin-1", string(got), err)
	}

	currentZip = zipV2
	currentSHA = hexV2
	if _, err := EnsureSnell(baseDir, true); err != nil {
		t.Fatalf("EnsureSnell v2 failed: %v", err)
	}
	got, err = os.ReadFile(binPath)
	if err != nil || string(got) != "snell-v6-bin-2" {
		t.Fatalf("got %q (err=%v), want snell-v6-bin-2", string(got), err)
	}

	if err := RestorePreviousCore(baseDir, "snell"); err != nil {
		t.Fatalf("RestorePreviousCore snell failed: %v", err)
	}
	got, err = os.ReadFile(binPath)
	if err != nil || string(got) != "snell-v6-bin-1" {
		t.Fatalf("after rollback got %q (err=%v), want snell-v6-bin-1", string(got), err)
	}
}

func TestPinnedSnellChecksumsValid(t *testing.T) {
	for _, asset := range []string{
		"snell-server-v6.0.0-linux-amd64.zip",
		"snell-server-v6.0.0-linux-aarch64.zip",
	} {
		if sha := normalizeSHA256(pinnedSnellSHA256[asset]); sha == "" {
			t.Fatalf("missing or invalid pinned SHA-256 for %s", asset)
		}
	}
}

func TestHysteria2InstallAndRollback(t *testing.T) {
	dir := t.TempDir()
	body := "official-binary-fixture"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	useTestDLClient(t, srv)
	t.Setenv("TUNX_HYSTERIA2_URL", srv.URL+"/hysteria-linux-amd64")
	t.Setenv("TUNX_HYSTERIA2_SHA256", string(bytes.Repeat([]byte("0"), 64)))
	if _, err := EnsureHysteria2(dir, false); err == nil {
		t.Fatal("accepted incorrect digest")
	}
	sum := sha256.Sum256([]byte(body))
	t.Setenv("TUNX_HYSTERIA2_SHA256", hex.EncodeToString(sum[:]))
	path := filepath.Join(dir, "hysteria2")
	if err := os.WriteFile(path, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureHysteria2(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := RestorePreviousCore(dir, "hysteria2"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "old" {
		t.Fatal("rollback failed")
	}
}

func TestEnsureCaddyExtractsTarXz(t *testing.T) {
	content := "#!/bin/sh\n# caddy fixture\n"
	var archive bytes.Buffer
	xw, err := xz.NewWriter(&archive)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(xw)
	if err := tw.WriteHeader(&tar.Header{
		Name: "caddy-forwardproxy-naive/caddy",
		Mode: 0o755,
		Size: int64(len(content)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(archive.Bytes())
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive.Bytes())
	}))
	defer srv.Close()
	useTestDLClient(t, srv)
	baseDir := t.TempDir()
	t.Setenv("TUNX_CADDY_URL", srv.URL+"/caddy-forwardproxy-naive.tar.xz")
	t.Setenv("TUNX_CADDY_SHA256", hex.EncodeToString(sum[:]))
	t.Setenv("TUNX_ALLOW_UNVERIFIED", "")

	binPath, err := EnsureCaddy(baseDir, false)
	if err != nil {
		t.Fatalf("EnsureCaddy failed: %v", err)
	}
	if binPath != filepath.Join(baseDir, "caddy") {
		t.Fatalf("binary path = %q", binPath)
	}
	got, err := os.ReadFile(binPath)
	if err != nil || string(got) != content {
		t.Fatalf("extracted Caddy binary = %q (err=%v)", got, err)
	}
}

func TestFetchLatestGitHubTagChecksStatusAndUserAgent(t *testing.T) {
	var gotWebUA, gotAPIUA string
	apiStatus := http.StatusForbidden
	apiBody := `{"message":"API rate limit exceeded"}`

	webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotWebUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer webSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIUA = r.Header.Get("User-Agent")
		w.WriteHeader(apiStatus)
		_, _ = w.Write([]byte(apiBody))
	}))
	defer apiSrv.Close()

	prevWeb, prevAPI := githubWebBase, githubAPIBase
	githubWebBase, githubAPIBase = webSrv.URL, apiSrv.URL
	t.Cleanup(func() {
		githubWebBase, githubAPIBase = prevWeb, prevAPI
	})

	if _, err := fetchLatestGitHubTag("owner/repo"); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP 403 error, got %v", err)
	}
	if gotWebUA != "tunx" || gotAPIUA != "tunx" {
		t.Fatalf("expected User-Agent=tunx on both requests, got web=%q api=%q", gotWebUA, gotAPIUA)
	}

	apiStatus = http.StatusOK
	apiBody = `{"tag_name":"v1.12.3"}`
	tag, err := fetchLatestGitHubTag("owner/repo")
	if err != nil {
		t.Fatalf("fetchLatestGitHubTag: %v", err)
	}
	if tag != "v1.12.3" {
		t.Fatalf("tag = %q, want v1.12.3", tag)
	}
}

func TestEnsureCloudflaredLockBackupAndRollback(t *testing.T) {
	body := "cloudflared-v1"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	useTestDLClient(t, srv)

	baseDir := t.TempDir()
	sum1 := sha256.Sum256([]byte(body))
	t.Setenv("TUNX_CF_URL", srv.URL+"/cloudflared-linux-amd64")
	t.Setenv("TUNX_CF_SHA256", hex.EncodeToString(sum1[:]))
	t.Setenv("TUNX_ALLOW_UNVERIFIED", "")

	binPath, err := EnsureCloudflared(baseDir, false)
	if err != nil {
		t.Fatalf("EnsureCloudflared v1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, ".cloudflared.lock")); err != nil {
		t.Fatalf("expected .cloudflared.lock to be created: %v", err)
	}

	body = "cloudflared-v2"
	sum2 := sha256.Sum256([]byte(body))
	t.Setenv("TUNX_CF_SHA256", hex.EncodeToString(sum2[:]))
	if _, err := EnsureCloudflared(baseDir, true); err != nil {
		t.Fatalf("EnsureCloudflared v2: %v", err)
	}
	if prev, err := os.ReadFile(binPath + ".previous"); err != nil || string(prev) != "cloudflared-v1" {
		t.Fatalf("previous backup = %q (err=%v), want cloudflared-v1", prev, err)
	}
	if err := RestorePreviousCore(baseDir, "cloudflared"); err != nil {
		t.Fatalf("RestorePreviousCore(cloudflared): %v", err)
	}
	if got, err := os.ReadFile(binPath); err != nil || string(got) != "cloudflared-v1" {
		t.Fatalf("restored cloudflared = %q (err=%v), want cloudflared-v1", got, err)
	}
}

func TestRollbackCoreMissingBackupReturnsClearError(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "xr.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := RestorePreviousCore(baseDir, "xray")
	if err == nil || !strings.Contains(err.Error(), "no previous xray binary available") {
		t.Fatalf("expected clear missing-backup error, got %v", err)
	}
}

func TestHTTPDownloadEnforcesHTTPSAndSizeLimits(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("insecure"))
	}))
	defer httpSrv.Close()

	if _, err := httpGetBytes(httpSrv.URL + "/a.sha256"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected httpGetBytes to reject http:// URL, got %v", err)
	}
	if _, _, err := downloadToTempWithSHA256(t.TempDir(), httpSrv.URL+"/bin"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected downloadToTempWithSHA256 to reject http:// URL, got %v", err)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downgrade":
			http.Redirect(w, r, httpSrv.URL+"/insecure", http.StatusFound)
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte("a"), 128))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer tlsSrv.Close()
	useTestDLClient(t, tlsSrv)

	if _, err := httpGetBytes(tlsSrv.URL + "/downgrade"); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("expected HTTPS->HTTP redirect to be rejected, got %v", err)
	}

	prevBytesCap, prevDLCap := maxHTTPBytesSize, maxDownloadSize
	maxHTTPBytesSize, maxDownloadSize = 32, 32
	t.Cleanup(func() {
		maxHTTPBytesSize, maxDownloadSize = prevBytesCap, prevDLCap
	})

	if _, err := httpGetBytes(tlsSrv.URL + "/big"); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("expected httpGetBytes size limit error, got %v", err)
	}
	dlDir := t.TempDir()
	if _, _, err := downloadToTempWithSHA256(dlDir, tlsSrv.URL+"/big"); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("expected downloadToTempWithSHA256 size limit error, got %v", err)
	}
	entries, err := os.ReadDir(dlDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected oversized temp download to be cleaned up, found %d entries", len(entries))
	}
}
