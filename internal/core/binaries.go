package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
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

	"tunx/internal/platform"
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

// EnsureXray downloads official Xray-core binary if missing or force=true.
func EnsureXray(baseDir string, force bool) (string, error) {
	binPath := filepath.Join(baseDir, "xray")
	if !force {
		if _, err := os.Stat(binPath); err == nil {
			return binPath, nil
		}
	}
	arch, err := Arch()
	if err != nil {
		return "", err
	}
	xrayArch := map[string]string{"amd64": "64", "arm64": "arm64-v8a"}[arch]
	assetName := fmt.Sprintf("Xray-linux-%s.zip", xrayArch)
	url := fmt.Sprintf(
		"https://github.com/XTLS/Xray-core/releases/latest/download/%s",
		assetName,
	)
	expectedSHA := strings.TrimSpace(os.Getenv("TUNX_XRAY_SHA256"))
	if mirror := os.Getenv("TUNX_XRAY_URL"); mirror != "" {
		url = mirror
	} else if expectedSHA == "" {
		if ghURL, ghSHA, err := fetchGitHubAsset("XTLS/Xray-core", func(name string) bool { return name == assetName }); err == nil {
			url = ghURL
			expectedSHA = ghSHA
		}
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download xray: %w", err)
	}
	if expectedSHA == "" {
		if dgstBytes, dgstErr := httpGetBytes(url + ".dgst"); dgstErr == nil {
			expectedSHA = parseChecksumText(string(dgstBytes), assetName)
		}
	}
	if err := verifyDownloadChecksum("xray", "TUNX_XRAY_SHA256", data, expectedSHA); err != nil {
		return "", err
	}
	if err := install_core_binary(baseDir, "xray", "xr.json", func(path string) error {
		return extractZipBinary(data, "xray", path)
	}); err != nil {
		return "", fmt.Errorf("extract xray: %w", err)
	}
	return binPath, nil
}

// EnsureSingbox downloads official sing-box binary if missing or force=true.
func EnsureSingbox(baseDir string, force bool) (string, error) {
	binPath := filepath.Join(baseDir, "sing-box")
	if !force {
		if _, err := os.Stat(binPath); err == nil {
			return binPath, nil
		}
	}
	arch, err := Arch()
	if err != nil {
		return "", err
	}
	var url, assetName string
	expectedSHA := strings.TrimSpace(os.Getenv("TUNX_SINGBOX_SHA256"))
	if mirror := os.Getenv("TUNX_SINGBOX_URL"); mirror != "" {
		url = mirror
		assetName = filepath.Base(url)
	} else {
		suffix := fmt.Sprintf("-linux-%s.tar.gz", arch)
		if ghURL, ghSHA, ghErr := fetchGitHubAsset("SagerNet/sing-box", func(name string) bool {
			return strings.HasPrefix(name, "sing-box-") && strings.HasSuffix(name, suffix)
		}); ghErr == nil {
			url = ghURL
			assetName = filepath.Base(url)
			if expectedSHA == "" {
				expectedSHA = ghSHA
			}
		} else {
			tag, err := fetchLatestGitHubTag("SagerNet/sing-box")
			if err != nil {
				return "", fmt.Errorf("resolve sing-box version: %w", err)
			}
			ver := strings.TrimPrefix(tag, "v")
			assetName = fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", ver, arch)
			url = fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/%s", tag, assetName)
			if expectedSHA == "" {
				sumsURL := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/SHA256SUMS", tag)
				if sumsBytes, sumsErr := httpGetBytes(sumsURL); sumsErr == nil {
					expectedSHA = parseChecksumText(string(sumsBytes), assetName)
				}
			}
		}
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download sing-box: %w", err)
	}
	if expectedSHA == "" {
		if shaBytes, shaErr := httpGetBytes(url + ".sha256"); shaErr == nil {
			expectedSHA = parseChecksumText(string(shaBytes), assetName)
		}
	}
	if err := verifyDownloadChecksum("sing-box", "TUNX_SINGBOX_SHA256", data, expectedSHA); err != nil {
		return "", err
	}
	if err := install_core_binary(baseDir, "sing-box", "sb.json", func(path string) error {
		return extractTarGzBinary(data, "sing-box", path)
	}); err != nil {
		return "", fmt.Errorf("extract sing-box: %w", err)
	}
	return binPath, nil
}

const defaultSnellVersion = "v6.0.0"

var pinnedSnellSHA256 = map[string]string{
	"snell-server-v6.0.0-linux-amd64.zip":   "8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2",
	"snell-server-v6.0.0-linux-aarch64.zip": "a0b2915cbc77dc3baf8fa069e741c20808d8a10c3a8a93e709a0a580645c3bd7",
}

// EnsureSnell downloads the official Snell v6 server binary if missing or force=true.
func EnsureSnell(baseDir string, force bool) (string, error) {
	binPath := filepath.Join(baseDir, "snell-server")
	if !force {
		if _, err := os.Stat(binPath); err == nil {
			return binPath, nil
		}
	}
	arch, err := Arch()
	if err != nil {
		return "", err
	}
	snellArch := map[string]string{"amd64": "amd64", "arm64": "aarch64"}[arch]
	ver := strings.TrimSpace(os.Getenv("TUNX_SNELL_VERSION"))
	if ver == "" {
		ver = defaultSnellVersion
	}
	assetName := fmt.Sprintf("snell-server-%s-linux-%s.zip", ver, snellArch)
	url := fmt.Sprintf("https://dl.nssurge.com/snell/%s", assetName)
	expectedSHA := strings.TrimSpace(os.Getenv("TUNX_SNELL_SHA256"))
	if mirror := strings.TrimSpace(os.Getenv("TUNX_SNELL_URL")); mirror != "" {
		url = mirror
		assetName = filepath.Base(url)
	} else if expectedSHA == "" {
		expectedSHA = pinnedSnellSHA256[assetName]
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download snell-server: %w", err)
	}
	if expectedSHA == "" {
		if shaBytes, shaErr := httpGetBytes(url + ".sha256"); shaErr == nil {
			expectedSHA = parseChecksumText(string(shaBytes), assetName)
		}
	}
	if err := verifyDownloadChecksum("snell-server", "TUNX_SNELL_SHA256", data, expectedSHA); err != nil {
		return "", err
	}
	if err := install_core_binary(baseDir, "snell-server", "", func(path string) error {
		return extractZipBinary(data, "snell-server", path)
	}); err != nil {
		return "", fmt.Errorf("extract snell-server: %w", err)
	}
	return binPath, nil
}

func with_core_lock(base_dir, kind string, action func() error) error {
	lock, err := os.OpenFile(
		filepath.Join(base_dir, "."+kind+".lock"),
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

func validate_core_candidate(
	base_dir, kind, config_name, candidate string,
) error {
	if config_name == "" {
		return nil
	}
	config_path := filepath.Join(base_dir, config_name)
	if _, err := os.Stat(config_path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return ValidateConfig(candidate, config_path, kind)
}

func install_core_binary(
	base_dir, kind, config_name string,
	extract func(string) error,
) error {
	return with_core_lock(base_dir, kind, func() error {
		stage, err := os.MkdirTemp(base_dir, "."+kind+"-upgrade-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		candidate := filepath.Join(stage, kind)
		if err := extract(candidate); err != nil {
			return err
		}
		if err := validate_core_candidate(base_dir, kind, config_name, candidate); err != nil {
			return err
		}
		active := filepath.Join(base_dir, kind)
		active_hash, err := core_binary_hash(active)
		if err == nil {
			candidate_hash, err := core_binary_hash(candidate)
			if err != nil {
				return err
			}
			if active_hash == candidate_hash {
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

func core_binary_hash(path string) (string, error) {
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

func rollback_core(base_dir, kind, config_name string) error {
	return with_core_lock(base_dir, kind, func() error {
		active := filepath.Join(base_dir, kind)
		previous := active + ".previous"
		if err := validate_core_candidate(base_dir, kind, config_name, previous); err != nil {
			return err
		}
		return os.Rename(previous, active)
	})
}

// RestorePreviousCore validates and restores the previous installed core.
func RestorePreviousCore(base_dir, kind string) error {
	switch kind {
	case "xray":
		return rollback_core(base_dir, kind, "xr.json")
	case "sing-box":
		return rollback_core(base_dir, kind, "sb.json")
	case "snell", "snell-server":
		return rollback_core(base_dir, "snell-server", "")
	default:
		return fmt.Errorf("unsupported rollback core: %s", kind)
	}
}

// EnsureCloudflared downloads official cloudflared binary if missing or force=true.
func EnsureCloudflared(baseDir string, force bool) (string, error) {
	binPath := filepath.Join(baseDir, "cloudflared")
	if !force {
		if _, err := os.Stat(binPath); err == nil {
			return binPath, nil
		}
	}
	arch, err := Arch()
	if err != nil {
		return "", err
	}
	assetName := fmt.Sprintf("cloudflared-linux-%s", arch)
	url := fmt.Sprintf(
		"https://github.com/cloudflare/cloudflared/releases/latest/download/%s",
		assetName,
	)
	expectedSHA := strings.TrimSpace(os.Getenv("TUNX_CF_SHA256"))
	if mirror := os.Getenv("TUNX_CF_URL"); mirror != "" {
		url = mirror
	} else if expectedSHA == "" {
		if ghURL, ghSHA, ghErr := fetchGitHubAsset("cloudflare/cloudflared", func(name string) bool { return name == assetName }); ghErr == nil {
			url = ghURL
			expectedSHA = ghSHA
		}
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download cloudflared: %w", err)
	}
	if expectedSHA == "" {
		if shaBytes, shaErr := httpGetBytes(url + ".sha256"); shaErr == nil {
			expectedSHA = parseChecksumText(string(shaBytes), assetName)
		}
	}
	if err := verifyDownloadChecksum("cloudflared", "TUNX_CF_SHA256", data, expectedSHA); err != nil {
		return "", err
	}
	if err := writeExecutable(bytes.NewReader(data), binPath); err != nil {
		return "", err
	}
	return binPath, nil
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
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf(
			"github api HTTP %d for %s",
			resp.StatusCode,
			repo,
		)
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
			return "", "", fmt.Errorf(
				"empty download URL for %s in %s",
				a.Name,
				repo,
			)
		}
		return a.BrowserDownloadURL, sha, nil
	}
	return "", "", fmt.Errorf("matching release asset not found in %s", repo)
}

func verifyDownloadChecksum(
	kind, envVar string,
	data []byte,
	expected string,
) error {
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
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(sha)) != 1 {
		return fmt.Errorf(
			"%s SHA-256 mismatch: got %s, want %s",
			kind,
			actual,
			sha,
		)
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
		// Xray .dgst format: "SHA2-256= <hex>" or "SHA256= <hex>"
		if idx := strings.Index(line, "="); idx > 0 {
			prefix := strings.ToUpper(strings.TrimSpace(line[:idx]))
			if prefix == "SHA2-256" || prefix == "SHA256" {
				if sha := normalizeSHA256(line[idx+1:]); sha != "" {
					return sha
				}
			}
		}
		// Cloudflared release body format: "<assetName>: <hex>"
		if base != "" && strings.Contains(line, base+":") {
			parts := strings.SplitN(line, base+":", 2)
			if len(parts) == 2 {
				fields := strings.Fields(parts[1])
				if len(fields) > 0 {
					if sha := normalizeSHA256(fields[0]); sha != "" {
						return sha
					}
				}
			}
		}
		// Standard sha256sum format: "<hex>  <filename>" or single bare "<hex>"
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
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(
		fmt.Sprintf("https://github.com/%s/releases/latest", repo),
	)
	if err == nil {
		defer resp.Body.Close()
		if loc := resp.Header.Get("Location"); loc != "" {
			if idx := strings.LastIndex(loc, "/"); idx >= 0 {
				return loc[idx+1:], nil
			}
		}
	}
	apiResp, err := (&http.Client{Timeout: 15 * time.Second}).Get(
		fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo),
	)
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
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

func extractZipBinary(zipData []byte, targetBase, dstPath string) error {
	r, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return err
	}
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

func extractTarGzBinary(tgzData []byte, targetBase, dstPath string) error {
	gz, err := gzip.NewReader(bytes.NewReader(tgzData))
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
		if filepath.Base(hdr.Name) == targetBase &&
			hdr.Typeflag == tar.TypeReg {
			return writeExecutable(tr, dstPath)
		}
	}
	return fmt.Errorf("%s not found in tar.gz", targetBase)
}

func writeExecutable(r io.Reader, dstPath string) error {
	tmp := dstPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}
