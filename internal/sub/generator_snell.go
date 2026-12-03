package sub

import (
	"fmt"
	"net/url"

	"tunx/internal/config"
)

// addSnell emits Snell v6 node links, Surge proxy lines, and Mihomo/Clash entries.
// Sing-box does not support Snell outbounds, so no sing-box outbound is emitted.
func (out *nodeOutputs) addSnell(p buildParams) {
	port := p.cfg.Ports[config.ProtoSNPT]
	if port <= 0 {
		return
	}
	name := p.prefix + "snell-v6"
	psk := cred(p.cfg.Passwords, config.ProtoSNPT, p.cfg.UUID)
	mode, err := config.NormalizeSnellMode(p.cfg.SnellMode)
	if err != nil {
		mode = config.DefaultSnellMode
	}

	link := fmt.Sprintf(
		"snell://%s@%s:%d?version=6&mode=%s#%s",
		url.User(psk).String(),
		p.host,
		port,
		url.QueryEscape(mode),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)

	surgeLine := fmt.Sprintf(
		"%s = snell, %s, %d, psk=%s, version=6, mode=%s, reuse=true",
		name,
		p.serverIP,
		port,
		psk,
		mode,
	)
	out.surgeLines = append(out.surgeLines, surgeLine)

	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:    name,
		Type:    "snell",
		Server:  p.serverIP,
		Port:    port,
		PSK:     psk,
		Version: 6,
		Mode:    mode,
		UDP:     true,
		Reuse:   boolPtr(true),
	})
	out.clashNames = append(out.clashNames, name)
}
