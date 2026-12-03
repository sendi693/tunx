package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"tunx/internal/config"
)

// appendArgoNodes exports 443/TLS nodes through the Cloudflare Argo tunnel,
// one per preferred endpoint (CF IPs or the tunnel domain itself).
func appendArgoNodes(p buildParams, out *nodeOutputs) {
	cfg := p.cfg
	if cfg == nil {
		return
	}
	argoProto, err := config.NormalizeArgoProto(cfg.ArgoProto)
	argoDomain := strings.TrimSpace(cfg.ArgoDomain)
	if err != nil || argoProto == "" || argoDomain == "" {
		return
	}
	if cfg.Ports[config.ProtoKey(argoProto)] <= 0 {
		return
	}

	endpoints := cfg.CFIPs
	if len(endpoints) == 0 {
		endpoints = []string{argoDomain}
	}
	useIPSuffix := len(cfg.CFIPs) > 0

	for _, ep := range endpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		epHost := formatHost(ep)
		suffix := ""
		if useIPSuffix {
			suffix = "-" + ep
		}

		switch config.ProtoKey(argoProto) {
		case config.ProtoVWPT:
			out.argoVLESSWS(
				cfg,
				p.encVal,
				p.prefix,
				ep,
				epHost,
				suffix,
				argoDomain,
			)
		case config.ProtoVMPT:
			out.argoVMessWS(cfg, p.prefix, ep, suffix, argoDomain)
		case config.ProtoVXPT:
			out.argoVLESSXHTTP(
				cfg,
				p.encVal,
				p.prefix,
				epHost,
				suffix,
				argoDomain,
			)
		}
	}
}

// argoVLESSWS exports a VLESS-WS node over the Argo tunnel.
func (out *nodeOutputs) argoVLESSWS(
	cfg *config.Config,
	encVal, prefix, ep, epHost, suffix, argoDomain string,
) {
	name := prefix + "argo-vless-ws" + suffix
	path := "/" + cfg.UUID + "-vw"
	link := fmt.Sprintf(
		"vless://%s@%s:443?encryption=%s&security=tls&sni=%s&fp=chrome&alpn=http%%2F1.1&type=ws&host=%s&path=%s#%s",
		cfg.UUID,
		epHost,
		url.QueryEscape(encVal),
		url.QueryEscape(argoDomain),
		url.QueryEscape(argoDomain),
		url.QueryEscape(path),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:              name,
		Type:              "vless",
		Server:            ep,
		Port:              443,
		UUID:              cfg.UUID,
		Encryption:        vlessEncryptionValue(encVal),
		Network:           "ws",
		TLS:               boolPtr(true),
		UDP:               true,
		Servername:        argoDomain,
		ClientFingerprint: "chrome",
		WSOpts: &clashWSOpts{
			Path:    path,
			Headers: map[string]string{"Host": argoDomain},
		},
	})
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "vless",
		Tag:        name,
		Server:     ep,
		ServerPort: 443,
		UUID:       cfg.UUID,
		TLS: &sbTLSConfig{
			Enabled:    true,
			ServerName: argoDomain,
			ALPN:       []string{"http/1.1"},
			UTLS:       &sbUTLSConfig{Enabled: true, Fingerprint: "chrome"},
		},
		Transport: &sbTransport{
			Type:    "ws",
			Path:    path,
			Headers: map[string]string{"Host": argoDomain},
		},
	})
	out.sbTags = append(out.sbTags, name)
}

// argoVMessWS exports a VMess-WS node over the Argo tunnel.
func (out *nodeOutputs) argoVMessWS(
	cfg *config.Config,
	prefix, ep, suffix, argoDomain string,
) {
	name := prefix + "argo-vmess-ws" + suffix
	path := "/" + cfg.UUID + "-vm"
	vmObj := vmessLink{
		V:    "2",
		PS:   name,
		Add:  ep,
		Port: "443",
		ID:   cfg.UUID,
		Aid:  "0",
		Scy:  "auto",
		Net:  "ws",
		Type: "none",
		Host: argoDomain,
		Path: path,
		TLS:  "tls",
		SNI:  argoDomain,
		FP:   "chrome",
	}
	vmJSON, _ := json.Marshal(vmObj)
	link := "vmess://" + base64.StdEncoding.EncodeToString(vmJSON)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:              name,
		Type:              "vmess",
		Server:            ep,
		Port:              443,
		UUID:              cfg.UUID,
		AlterID:           intPtr(0),
		Cipher:            "auto",
		UDP:               true,
		TLS:               boolPtr(true),
		Servername:        argoDomain,
		ClientFingerprint: "chrome",
		Network:           "ws",
		WSOpts: &clashWSOpts{
			Path:    path,
			Headers: map[string]string{"Host": argoDomain},
		},
	})
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "vmess",
		Tag:        name,
		Server:     ep,
		ServerPort: 443,
		UUID:       cfg.UUID,
		Security:   "auto",
		TLS: &sbTLSConfig{
			Enabled:    true,
			ServerName: argoDomain,
			ALPN:       []string{"http/1.1"},
			UTLS:       &sbUTLSConfig{Enabled: true, Fingerprint: "chrome"},
		},
		Transport: &sbTransport{
			Type:    "ws",
			Path:    path,
			Headers: map[string]string{"Host": argoDomain},
		},
	})
	out.sbTags = append(out.sbTags, name)
}

// argoVLESSXHTTP exports a VLESS-XHTTP node over the Argo tunnel.
func (out *nodeOutputs) argoVLESSXHTTP(
	cfg *config.Config,
	encVal, prefix, epHost, suffix, argoDomain string,
) {
	name := prefix + "argo-vless-xhttp" + suffix
	path := "/" + cfg.UUID + "-vx"
	link := fmt.Sprintf(
		"vless://%s@%s:443?encryption=%s&security=tls&sni=%s&fp=chrome&type=xhttp&host=%s&path=%s&mode=auto#%s",
		cfg.UUID,
		epHost,
		url.QueryEscape(encVal),
		url.QueryEscape(argoDomain),
		url.QueryEscape(argoDomain),
		url.QueryEscape(path),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
}
