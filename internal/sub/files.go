package sub

import (
	"encoding/base64"
	"fmt"
	"net/url"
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
	serverIP string,
	host string,
	allLinks, srLinks, surgeLines []string,
	proxies []clashProxy,
	names []string,
	outbounds []sbOutbound,
	tags []string,
) (*Result, error) {
	var files []subscriptionFile
	if cfg.SubEnabled {
		if err := config.ValidateSubID(cfg.SubID); err != nil {
			return nil, err
		}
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
			return nil, err
		}
	}
	summary := renderSummary(cfg, host, allLinks, surgeLines)
	if cfg.SubEnabled {
		dir := filepath.Join(cfg.SubDir, cfg.SubID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return nil, err
		}
		for _, file := range files {
			if err := writePrivateFile(filepath.Join(dir, file.name), file.data); err != nil {
				return nil, err
			}
		}
	}
	if err := writePrivateFile(filepath.Join(cfg.BaseDir, "jh.txt"), []byte(summary)); err != nil {
		return nil, err
	}
	links := buildLinkItems(allLinks)
	subs := buildSubItems(cfg, host)
	nextState := &config.RuntimeState{
		Version:    config.RuntimeStateVersion,
		ServerIP:   serverIP,
		ArgoDomain: cfg.ArgoDomain,
		Links:      links,
		Subs:       subs,
	}
	if prev, err := config.LoadRuntimeState(cfg.BaseDir); err == nil && prev != nil {
		nextState.Renewal = prev.Renewal
	}
	if err := config.SaveRuntimeState(cfg.BaseDir, nextState); err != nil {
		return nil, err
	}
	return &Result{
		Summary: summary,
		Links:   links,
		Subs:    subs,
	}, nil
}

func buildLinkItems(allLinks []string) []config.LinkItem {
	if len(allLinks) == 0 {
		return nil
	}
	items := make([]config.LinkItem, 0, len(allLinks))
	for _, raw := range allLinks {
		name := raw
		if idx := strings.LastIndex(raw, "#"); idx >= 0 && idx+1 < len(raw) {
			if decoded, err := url.QueryUnescape(raw[idx+1:]); err == nil {
				name = decoded
			} else {
				name = raw[idx+1:]
			}
		}
		items = append(items, config.LinkItem{Name: name, URI: raw})
	}
	return items
}

func buildSubItems(cfg *config.Config, host string) []config.SubItem {
	if !cfg.SubEnabled {
		return nil
	}
	baseURL := fmt.Sprintf("http://%s:%d/%s", host, cfg.SubPort, cfg.SubID)
	return []config.SubItem{
		{Label: "Base64 (v2rayN/Shadowrocket)", URL: baseURL + "/sub"},
		{Label: "Shadowrocket (Filtered)", URL: baseURL + "/sr"},
		{Label: "Clash / Mihomo (YAML)", URL: baseURL + "/clash.yaml"},
		{Label: "Sing-box (TUN, official apps)", URL: baseURL + "/singbox.json"},
		{Label: "Sing-box (proxy only)", URL: baseURL + "/singbox-proxy.json"},
	}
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
	singbox, err := buildSingboxClientJSON(
		outbounds,
		tags,
		singboxInboundTUN,
	)
	if err != nil {
		return nil, err
	}
	singboxProxy, err := buildSingboxClientJSON(
		outbounds,
		tags,
		singboxInboundMixed,
	)
	if err != nil {
		return nil, err
	}
	return []subscriptionFile{
		{"sub", encodeLinks(allLinks)},
		{"sr", encodeLinks(srLinks)},
		{"clash.yaml", clash},
		{"singbox.json", singbox},
		{"singbox-proxy.json", singboxProxy},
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
		summary.WriteString(link)
		summary.WriteByte('\n')
	}
	if len(surgeLines) > 0 {
		summary.WriteString("\n=== Surge Proxy ===\n")
		for _, line := range surgeLines {
			summary.WriteString(line)
			summary.WriteByte('\n')
		}
	}
	if cfg.SubEnabled {
		baseURL := fmt.Sprintf("http://%s:%d/%s", host, cfg.SubPort, cfg.SubID)
		summary.WriteString("\n=== Subscription URLs ===\n")
		fmt.Fprintf(&summary, "Base64 (v2rayN/Shadowrocket): %s/sub\n", baseURL)
		fmt.Fprintf(&summary, "Shadowrocket (Filtered):      %s/sr\n", baseURL)
		fmt.Fprintf(&summary, "Clash / Mihomo (YAML):        %s/clash.yaml\n", baseURL)
		fmt.Fprintf(&summary, "Sing-box (TUN, official apps): %s/singbox.json\n", baseURL)
		fmt.Fprintf(&summary, "Sing-box (proxy only):         %s/singbox-proxy.json\n", baseURL)
	}
	return summary.String()
}

func writePrivateFile(path string, data []byte) error {
	return config.WriteFileAtomic(path, data, 0o600)
}
