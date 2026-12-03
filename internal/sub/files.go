package sub

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tunx/internal/config"
)

type subscriptionFile struct {
	name string
	data []byte
}

func renderAndSave(
	cfg *config.Config,
	host string,
	allLinks, srLinks, surgeLines []string,
	proxies []clashProxy,
	names []string,
	outbounds []sbOutbound,
	tags []string,
) (string, error) {
	var files []subscriptionFile
	if cfg.SubEnabled {
		var err error
		files, err = renderSubscriptions(
			allLinks,
			srLinks,
			proxies,
			names,
			outbounds,
			tags,
		)
		if err != nil {
			return "", err
		}
	}
	summary := renderSummary(cfg, host, allLinks, surgeLines)
	if cfg.SubEnabled {
		dir := filepath.Join(cfg.SubDir, cfg.SubID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		for _, file := range files {
			if err := writePrivateFile(filepath.Join(dir, file.name), file.data); err != nil {
				return "", err
			}
		}
	}
	if err := writePrivateFile(filepath.Join(cfg.BaseDir, "jh.txt"), []byte(summary)); err != nil {
		return "", err
	}
	return summary, nil
}

func renderSubscriptions(
	allLinks, srLinks []string,
	proxies []clashProxy,
	names []string,
	outbounds []sbOutbound,
	tags []string,
) ([]subscriptionFile, error) {
	clash, err := buildClashYAML(proxies, names)
	if err != nil {
		return nil, err
	}
	singbox, err := buildSingboxClientJSON(outbounds, tags)
	if err != nil {
		return nil, err
	}
	return []subscriptionFile{
		{"sub", encodeLinks(allLinks)},
		{"sr", encodeLinks(srLinks)},
		{"clash.yaml", clash},
		{"singbox.json", singbox},
	}, nil
}

func encodeLinks(links []string) []byte {
	return []byte(
		base64.StdEncoding.EncodeToString(
			[]byte(strings.Join(links, "\n") + "\n"),
		),
	)
}

func renderSummary(
	cfg *config.Config,
	host string,
	links, surgeLines []string,
) string {
	var summary strings.Builder
	summary.WriteString("=== Single Node Links ===\n")
	for _, link := range links {
		summary.WriteString(link + "\n")
	}
	if len(surgeLines) > 0 {
		summary.WriteString("\n=== Surge Proxy ===\n")
		for _, line := range surgeLines {
			summary.WriteString(line + "\n")
		}
	}
	if cfg.SubEnabled {
		baseURL := fmt.Sprintf("http://%s:%d/%s", host, cfg.SubPort, cfg.SubID)
		summary.WriteString("\n=== Subscription URLs ===\n")
		summary.WriteString(
			"Base64 (v2rayN/Shadowrocket): " + baseURL + "/sub\n",
		)
		summary.WriteString(
			"Shadowrocket (Filtered):      " + baseURL + "/sr\n",
		)
		summary.WriteString(
			"Clash / Mihomo (YAML):        " + baseURL + "/clash.yaml\n",
		)
		summary.WriteString(
			"Sing-box (JSON):              " + baseURL + "/singbox.json\n",
		)
	}
	return summary.String()
}

func writePrivateFile(path string, data []byte) error {
	return config.WriteFileAtomic(path, data, 0o600)
}
