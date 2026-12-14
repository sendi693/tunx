package core

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ulikunitz/xz"

	"tunx/internal/platform"
)

var (
	metaHTTPClient = &http.Client{Timeout: 15 * time.Second}
	dlHTTPClient   = &http.Client{Timeout: 90 * time.Second}
	noRedirClient  = &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
)

// Arch returns normalized cpu architecture ("amd64" or "arm64").
func Arch() (string, error) {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH, nil
	default:
		return "", fmt.Errorf("unsupported architecture: %s", runtime.GOARCH)
	}
}

type coreDownloadSpec struct {
	kind           string
	configName     string
	shaEnv         string
	urlEnv         string
	checksumSuffix string
	resolve        func(arch string) (url, assetName, expectedSHA string, err error)
	extract        func(archivePath, dstPath string) error
	directInstall  bool // true for cloudflared (no config validation/backup)
}

func ensureCoreBinary(baseDir string, force bool, spec coreDownloadSpec) (string, error) {
	binPath := filepath.Join(baseDir, spec.kind)
	if !force {
		if _, err := os.Stat(binPath); err == nil {
			return binPath, nil
		}
	}
	arch, err := Arch()
	if err != nil {
		return "", err
	}

	expectedSHA := strings.TrimSpace(os.Getenv(spec.shaEnv))
	url := strings.TrimSpace(os.Getenv(spec.urlEnv))
	var assetName string
	if url != "" {
		assetName = filepath.Base(url)
	} else {
		var resolvedSHA string
		url, assetName, resolvedSHA, err = spec.resolve(arch)
		if err != nil {
			return "", err
		}
		if expectedSHA == "" {
			expectedSHA = resolvedSHA
		}
	}

	// Stream download directly to a temp file while computing SHA-256 in a single pass.
	tmpFile, actualSHA, err := downloadToTempWithSHA256(baseDir, url)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", spec.kind, err)
	}
	defer os.Remove(tmpFile)

	if expectedSHA == "" && spec.checksumSuffix != "" {
		if shaBytes, shaErr := httpGetBytes(url + spec.checksumSuffix); shaErr == nil {
			expectedSHA = parseChecksumText(string(shaBytes), assetName)
		}
	}
	if err := verifyHexChecksum(spec.kind, spec.shaEnv, actualSHA, expectedSHA); err != nil {
		return "", err
	}

	if spec.directInstall {
		if err := spec.extract(tmpFile, binPath); err != nil {
			return "", err
		}
		return binPath, nil
	}
	if err := installCoreBinary(baseDir, spec.kind, spec.configName, func(path string) error {
		return spec.extract(tmpFile, path)
	}); err != nil {
		return "", fmt.Errorf("extract %s: %w", spec.kind, err)
	}
	return binPath, nil
}

// EnsureXray downloads official Xray-core binary if missing or force=true.
func EnsureXray(baseDir string, force bool) (string, error) {
	return ensureCoreBinary(baseDir, force, coreDownloadSpec{
		kind:           "xray",
		configName:     "xr.json",
		shaEnv:         "TUNX_XRAY_SHA256",
		urlEnv:         "TUNX_XRAY_URL",
		checksumSuffix: ".dgst",
		resolve: func(arch string) (string, string, string, error) {
			xrayArch := map[string]string{"amd64": "64", "arm64": "arm64-v8a"}[arch]
			asset := fmt.Sprintf("Xray-linux-%s.zip", xrayArch)
			if ghURL, ghSHA, err := fetchGitHubAsset("XTLS/Xray-core", func(name string) bool { return name == asset }); err == nil {
				return ghURL, asset, ghSHA, nil
			}
			return fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/latest/download/%s", asset), asset, "", nil
		},
		extract: func(archivePath, dstPath string) error {
			return extractZipBinaryFile(archivePath, "xray", dstPath)
		},
	})
}

// EnsureSingbox downloads official sing-box binary if missing or force=true.
func EnsureSingbox(baseDir string, force bool) (string, error) {
	return ensureCoreBinary(baseDir, force, coreDownloadSpec{
		kind:           "sing-box",
		configName:     "sb.json",
		shaEnv:         "TUNX_SINGBOX_SHA256",
		urlEnv:         "TUNX_SINGBOX_URL",
		checksumSuffix: ".sha256",
		resolve: func(arch string) (string, string, string, error) {
			suffix := fmt.Sprintf("-linux-%s.tar.gz", arch)
			if ghURL, ghSHA, err := fetchGitHubAsset("SagerNet/sing-box", func(name string) bool {
				return strings.HasPrefix(name, "sing-box-") && strings.HasSuffix(name, suffix)
			}); err == nil {
				return ghURL, filepath.Base(ghURL), ghSHA, nil
			}
			tag, err := fetchLatestGitHubTag("SagerNet/sing-box")
			if err != nil {
				return "", "", "", fmt.Errorf("resolve sing-box version: %w", err)
			}
			ver := strings.TrimPrefix(tag, "v")
			asset := fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", ver, arch)
			url := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/%s", tag, asset)
			var sha string
			sumsURL := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/SHA256SUMS", tag)
			if sumsBytes, sumsErr := httpGetBytes(sumsURL); sumsErr == nil {
				sha = parseChecksumText(string(sumsBytes), asset)
			}
			return url, asset, sha, nil
		},
		extract: func(archivePath, dstPath string) error {
			return extractTarGzBinaryFile(archivePath, "sing-box", dstPath)
		},
	})
}

const defaultSnellVersion = "v6.0.0"

var pinnedSnellSHA256 = map[string]string{
	"snell-server-v6.0.0-linux-amd64.zip":   "8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2",
	"snell-server-v6.0.0-linux-aarch64.zip": "a0b2915cbc77dc3baf8fa069e741c20808d8a10c3a8a93e709a0a580645c3bd7",
}

// EnsureSnell downloads the official Snell v6 server binary if missing or force=true.
func EnsureSnell(baseDir string, force bool) (string, error) {
	return ensureCoreBinary(baseDir, force, coreDownloadSpec{
		kind:           "snell-server",
		configName:     "",
		shaEnv:         "TUNX_SNELL_SHA256",
		urlEnv:         "TUNX_SNELL_URL",
		checksumSuffix: ".sha256",
		resolve: func(arch string) (string, string, string, error) {
			snellArch := map[string]string{"amd64": "amd64", "arm64": "aarch64"}[arch]
			ver := strings.TrimSpace(os.Getenv("TUNX_SNELL_VERSION"))
			if ver == "" {
				ver = defaultSnellVersion
			}
			asset := fmt.Sprintf("snell-server-%s-linux-%s.zip", ver, snellArch)
			return fmt.Sprintf("https://dl.nssurge.com/snell/%s", asset), asset, pinnedSnellSHA256[asset], nil
		},
		extract: func(archivePath, dstPath string) error {
			return extractZipBinaryFile(archivePath, "snell-server", dstPath)
		},
	})
}

const (
	defaultCaddyVersion = "v2.11.7-naive2"
	caddyAssetName      = "caddy-forwardproxy-naive.tar.xz"
	pinnedCaddySHA256   = "c273dc07dd79c5919f97639cbdcb559d40ce90475dbd8aac80641b0a8c8065ff"
)

// EnsureCaddy downloads the official Caddy forwardproxy/NaiveProxy server build.
func EnsureCaddy(baseDir string, force bool) (string, error) {
	return ensureCoreBinary(baseDir, force, coreDownloadSpec{
		kind:       "caddy",
		configName: "naive.caddyfile",
		shaEnv:     "TUNX_CADDY_SHA256",
		urlEnv:     "TUNX_CADDY_URL",
		resolve: func(arch string) (string, string, string, error) {
			if arch != "amd64" {
				return "", "", "", fmt.Errorf(
					"official Caddy forwardproxy builds support linux/amd64 only; for %s set TUNX_CADDY_URL and TUNX_CADDY_SHA256 to a build with the http.forwardproxy module",
					arch,
				)
			}
			if ghURL, ghSHA, err := fetchGitHubAsset("klzgrad/forwardproxy", func(name string) bool {
				return name == caddyAssetName
			}); err == nil && normalizeSHA256(ghSHA) != "" {
				return ghURL, caddyAssetName, ghSHA, nil
			}
			url := fmt.Sprintf(
				"https://github.com/klzgrad/forwardproxy/releases/download/%s/%s",
				defaultCaddyVersion,
				caddyAssetName,
			)
			return url, caddyAssetName, pinnedCaddySHA256, nil
		},
		extract: func(archivePath, dstPath string) error {
			return extractTarXzBinaryFile(archivePath, "caddy", dstPath)
		},
	})
}

// EnsureCloudflared downloads official cloudflared binary if missing or force=true.
func EnsureCloudflared(baseDir string, force bool) (string, error) {
	return ensureCoreBinary(baseDir, force, coreDownloadSpec{
		kind:           "cloudflared",
		shaEnv:         "TUNX_CF_SHA256",
		urlEnv:         "TUNX_CF_URL",
		checksumSuffix: ".sha256",
		directInstall:  true,
		resolve: func(arch string) (string, string, string, error) {
			asset := fmt.Sprintf("cloudflared-linux-%s", arch)
			if ghURL, ghSHA, err := fetchGitHubAsset("cloudflare/cloudflared", func(name string) bool { return name == asset }); err == nil {
				return ghURL, asset, ghSHA, nil
			}
			return fmt.Sprintf("https://github.com/cloudflare/cloudflared/releases/latest/download/%s", asset), asset, "", nil
		},
		extract: func(srcPath, dstPath string) error {
			f, err := os.Open(srcPath)
			if err != nil {
				return err
			}
			defer f.Close()
			return writeExecutable(f, dstPath)
		},
	})
}

func withCoreLock(baseDir, kind string, action func() error) error {
	lock, err := os.OpenFile(
		filepath.Join(baseDir, "."+kind+".lock"),
		os.O_CREATE|os.O_RDWR,
		0o600,
	)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := platform.LockFile(lock); err != nil {
		return err
	}
	return action()
}

func validateCoreCandidate(baseDir, kind, configName, candidate string) error {
	if configName == "" {
		return nil
	}
	configPath := filepath.Join(baseDir, configName)
	if _, err := os.Stat(configPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return ValidateConfig(candidate, configPath, kind)
}

func installCoreBinary(baseDir, kind, configName string, extract func(string) error) error {
	return withCoreLock(baseDir, kind, func() error {
		stage, err := os.MkdirTemp(baseDir, "."+kind+"-upgrade-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		candidate := filepath.Join(stage, kind)
		if err := extract(candidate); err != nil {
			return err
		}
		if err := validateCoreCandidate(baseDir, kind, configName, candidate); err != nil {
			return err
		}
		active := filepath.Join(baseDir, kind)
		activeHash, err := coreBinaryHash(active)
		if err == nil {
			candidateHash, err := coreBinaryHash(candidate)
			if err != nil {
				return err
			}
			if activeHash == candidateHash {
				return nil
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Stat(active); err == nil {
			if err := backupPreviousBinary(stage, active); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		return os.Rename(candidate, active)
	})
}

func coreBinaryHash(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return string(hash.Sum(nil)), nil
}

func rollbackCore(baseDir, kind, configName string) error {
	return withCoreLock(baseDir, kind, func() error {
		active := filepath.Join(baseDir, kind)
		previous := active + ".previous"
		if err := validateCoreCandidate(baseDir, kind, configName, previous); err != nil {
			return err
		}
		return os.Rename(previous, active)
	})
}

// RestorePreviousCore validates and restores the previous installed core.
func RestorePreviousCore(baseDir, kind string) error {
	switch kind {
	case "xray":
		return rollbackCore(baseDir, kind, "xr.json")
	case "sing-box":
		return rollbackCore(baseDir, kind, "sb.json")
	case "hysteria2", "hy2":
		return rollbackCore(baseDir, "hysteria2", "")
	case "snell", "snell-server":
		return rollbackCore(baseDir, "snell-server", "")
	case "caddy", "naive":
		return rollbackCore(baseDir, "caddy", "naive.caddyfile")
	default:
		return fmt.Errorf("unsupported rollback core: %s", kind)
	}
}

func fetchGitHubAsset(
	repo string,
	match func(name string) bool,
) (string, string, error) {
	req, err := http.NewRequest(
		http.MethodGet,
		fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo),
		nil,
	)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "tunx")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := metaHTTPClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("github api HTTP %d for %s", resp.StatusCode, repo)
	}
	var payload struct {
		Body   string `json:"body"`
		Assets []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Digest             string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", "", err
	}
	for _, a := range payload.Assets {
		if !match(a.Name) {
			continue
		}
		sha := normalizeSHA256(a.Digest)
		if sha == "" {
			sha = parseChecksumText(payload.Body, a.Name)
		}
		if a.BrowserDownloadURL == "" {
			return "", "", fmt.Errorf("empty download URL for %s in %s", a.Name, repo)
		}
		return a.BrowserDownloadURL, sha, nil
	}
	return "", "", fmt.Errorf("matching release asset not found in %s", repo)
}

func verifyDownloadChecksum(kind, envVar string, data []byte, expected string) error {
	sum := sha256.Sum256(data)
	return verifyHexChecksum(kind, envVar, hex.EncodeToString(sum[:]), expected)
}

func verifyHexChecksum(kind, envVar, actualHex, expected string) error {
	sha := normalizeSHA256(expected)
	if sha == "" {
		if os.Getenv("TUNX_ALLOW_UNVERIFIED") == "1" {
			return nil
		}
		return fmt.Errorf(
			"%s SHA-256 checksum unavailable; set %s or TUNX_ALLOW_UNVERIFIED=1",
			kind,
			envVar,
		)
	}
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(sha)) != 1 {
		return fmt.Errorf("%s SHA-256 mismatch: got %s, want %s", kind, actualHex, sha)
	}
	return nil
}

func normalizeSHA256(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

func parseChecksumText(text, assetName string) string {
	base := filepath.Base(assetName)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if idx := strings.Index(line, "="); idx > 0 {
			prefix := strings.ToUpper(strings.TrimSpace(line[:idx]))
			if prefix == "SHA2-256" || prefix == "SHA256" {
				if sha := normalizeSHA256(line[idx+1:]); sha != "" {
					return sha
				}
			}
		}
		if base != "" && strings.Contains(line, base+":") {
			if parts := strings.SplitN(line, base+":", 2); len(parts) == 2 {
				if fields := strings.Fields(parts[1]); len(fields) > 0 {
					if sha := normalizeSHA256(fields[0]); sha != "" {
						return sha
					}
				}
			}
		}
		fields := strings.Fields(line)
		if len(fields) == 1 {
			if sha := normalizeSHA256(fields[0]); sha != "" {
				return sha
			}
		} else if len(fields) >= 2 {
			if sha := normalizeSHA256(fields[0]); sha != "" {
				name := strings.TrimPrefix(fields[1], "*")
				if base == "" || filepath.Base(name) == base {
					return sha
				}
			}
		}
	}
	return ""
}

func fetchLatestGitHubTag(repo string) (string, error) {
	resp, err := noRedirClient.Get(fmt.Sprintf("https://github.com/%s/releases/latest", repo))
	if err == nil {
		defer resp.Body.Close()
		if loc := resp.Header.Get("Location"); loc != "" {
			if idx := strings.LastIndex(loc, "/"); idx >= 0 {
				return loc[idx+1:], nil
			}
		}
	}
	apiResp, err := metaHTTPClient.Get(fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo))
	if err != nil {
		return "", err
	}
	defer apiResp.Body.Close()
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(apiResp.Body).Decode(&payload); err != nil {
		return "", err
	}
	if payload.TagName == "" {
		return "", fmt.Errorf("empty tag_name for %s", repo)
	}
	return payload.TagName, nil
}

func httpGetBytes(url string) ([]byte, error) {
	resp, err := dlHTTPClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

func downloadToTempWithSHA256(dir, url string) (string, string, error) {
	resp, err := dlHTTPClient.Get(url)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", "", err
	}
	tmpPath := tmp.Name()
	hasher := sha256.New()
	if _, err := io.Copy(tmp, io.TeeReader(resp.Body, hasher)); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}
	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func extractZipBinaryFile(zipPath, targetBase, dstPath string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		if filepath.Base(f.Name) == targetBase && !f.FileInfo().IsDir() {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return writeExecutable(rc, dstPath)
		}
	}
	return fmt.Errorf("%s not found in zip", targetBase)
}

func extractTarGzBinaryFile(tgzPath, targetBase, dstPath string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) == targetBase && hdr.Typeflag == tar.TypeReg {
			return writeExecutable(tr, dstPath)
		}
	}
	return fmt.Errorf("%s not found in tar.gz", targetBase)
}

func extractTarXzBinaryFile(xzPath, targetBase, dstPath string) error {
	f, err := os.Open(xzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	xr, err := xz.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(xr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) == targetBase && hdr.Typeflag == tar.TypeReg {
			return writeExecutable(tr, dstPath)
		}
	}
	return fmt.Errorf("%s not found in tar.xz", targetBase)
}

func writeExecutable(r io.Reader, dstPath string) error {
	f, err := os.CreateTemp(filepath.Dir(dstPath), ".tunx-bin-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0700); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// EnsureHysteria2 installs the official standalone Linux executable.
func EnsureHysteria2(baseDir string, force bool) (string, error) {
	return ensureCoreBinary(baseDir, force, coreDownloadSpec{
		kind: "hysteria2", shaEnv: "TUNX_HYSTERIA2_SHA256", urlEnv: "TUNX_HYSTERIA2_URL",
		resolve: func(arch string) (string, string, string, error) {
			asset := "hysteria-linux-" + arch
			url, digest, err := fetchGitHubAsset("HyNetworks/hysteria", func(name string) bool { return name == asset })
			if err != nil || digest == "" {
				// Use a known release when GitHub metadata is unavailable or rate limited.
				digest = map[string]string{"amd64": "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2", "arm64": "e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab"}[arch]
				url = "https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.0/" + asset
			}
			return url, asset, digest, nil
		},
		extract: func(src, dst string) error {
			f, err := os.Open(src)
			if err != nil {
				return err
			}
			defer f.Close()
			return writeExecutable(f, dst)
		},
	})
}
