package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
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
	url := fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-%s.zip", xrayArch)
	if mirror := os.Getenv("TUNX_XRAY_URL"); mirror != "" {
		url = mirror
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download xray: %w", err)
	}
	if err := extractZipBinary(data, "xray", binPath); err != nil {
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
	tag, err := fetchLatestGitHubTag("SagerNet/sing-box")
	if err != nil {
		return "", fmt.Errorf("resolve sing-box version: %w", err)
	}
	ver := strings.TrimPrefix(tag, "v")
	url := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/sing-box-%s-linux-%s.tar.gz", tag, ver, arch)
	if mirror := os.Getenv("TUNX_SINGBOX_URL"); mirror != "" {
		url = mirror
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download sing-box: %w", err)
	}
	if err := extractTarGzBinary(data, "sing-box", binPath); err != nil {
		return "", fmt.Errorf("extract sing-box: %w", err)
	}
	return binPath, nil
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
	url := fmt.Sprintf("https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-%s", arch)
	if mirror := os.Getenv("TUNX_CF_URL"); mirror != "" {
		url = mirror
	}
	data, err := httpGetBytes(url)
	if err != nil {
		return "", fmt.Errorf("download cloudflared: %w", err)
	}
	if err := os.WriteFile(binPath, data, 0o755); err != nil {
		return "", err
	}
	return binPath, nil
}

func fetchLatestGitHubTag(repo string) (string, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(fmt.Sprintf("https://github.com/%s/releases/latest", repo))
	if err == nil {
		defer resp.Body.Close()
		if loc := resp.Header.Get("Location"); loc != "" {
			if idx := strings.LastIndex(loc, "/"); idx >= 0 {
				return loc[idx+1:], nil
			}
		}
	}
	apiResp, err := (&http.Client{Timeout: 15 * time.Second}).Get(fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo))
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
		if filepath.Base(hdr.Name) == targetBase && hdr.Typeflag == tar.TypeReg {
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
