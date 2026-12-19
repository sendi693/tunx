package sub

import (
	"fmt"
	"net/url"

	"tunx/internal/config"
	"tunx/internal/xray"
)

// addXray emits the Xray-core protocols. The call order is the node order in
// every generated profile, so it must stay in sync with the release notes.
func (out *nodeOutputs) addXray(p buildParams) {
	out.addXrayReality(p.cfg, p.xrKeys, p.serverIP, p.host, p.prefix, p.encVal)
	out.addXrayArgoCandidates(
		p.cfg,
		p.serverIP,
		p.host,
		p.prefix,
		p.encVal,
		p.argoProto,
	)
	out.addXrayTLS(
		p.cfg,
		p.serverIP,
		p.host,
		p.prefix,
		p.encVal,
		p.hexPin,
		p.tlsSNI,
	)
	out.addXrayGRPCReality(
		p.cfg,
		p.xrKeys,
		p.serverIP,
		p.host,
		p.prefix,
		p.encVal,
	)
	out.addXrayHTTPUpgrade(p.cfg, p.host, p.prefix, p.encVal)
	out.addXrayTrojanReality(p.cfg, p.xrKeys, p.serverIP, p.host, p.prefix)
}

// addXrayReality covers VLESS-TCP-Reality and VLESS-XHTTP-Reality.
func (out *nodeOutputs) addXrayReality(
	cfg *config.Config,
	xrKeys *xray.Keys,
	serverIP, host, prefix, encVal string,
) {
	if p := cfg.Ports[config.ProtoVLPT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-reality"
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=%s&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(encVal),
			url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey),
			url.QueryEscape(xrKeys.ShortID),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, link)
		out.clashProxies = append(out.clashProxies, clashProxy{
			Name:              name,
			Type:              "vless",
			Server:            serverIP,
			Port:              p,
			UUID:              cfg.UUID,
			Encryption:        vlessEncryptionValue(encVal),
			Network:           "tcp",
			TLS:               boolPtr(true),
			UDP:               true,
			Flow:              "xtls-rprx-vision",
			PacketEncoding:    "xudp",
			Servername:        cfg.RealitySNI,
			ClientFingerprint: "chrome",
			RealityOpts: &clashRealityOpts{
				PublicKey:             xrKeys.PublicKey,
				ShortID:               xrKeys.ShortID,
				SupportX25519MLKEM768: true,
			},
		})
		out.clashNames = append(out.clashNames, name)
		// sing-box 1.14 has no VLESS Encryption option; exporting a plaintext
		// outbound against an encrypted inbound produces a broken node.
		if vlessEncryptionValue(encVal) == "" {
			out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
				Type:       "vless",
				Tag:        name,
				Server:     serverIP,
				ServerPort: p,
				UUID:       cfg.UUID,
				Flow:       "xtls-rprx-vision",
				TLS: &sbTLSConfig{
					Enabled:    true,
					ServerName: cfg.RealitySNI,
					UTLS:       &sbUTLSConfig{Enabled: true, Fingerprint: "chrome"},
					Reality: &sbRealityConfig{
						Enabled:   true,
						PublicKey: xrKeys.PublicKey,
						ShortID:   xrKeys.ShortID,
					},
				},
			})
			out.sbTags = append(out.sbTags, name)
		}
	}

	if p := cfg.Ports[config.ProtoXHPT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-xhttp-reality"
		path := "/" + cfg.UUID + "-xh"
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(encVal),
			url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(
				xrKeys.PublicKey,
			),
			url.QueryEscape(xrKeys.ShortID),
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
	}
}

// addXrayArgoCandidates covers the transports Argo can tunnel: VLESS-XHTTP and
// VLESS-WS. Their direct node is skipped when the same transport is exported
// through Argo, because the tunnel node replaces it.
func (out *nodeOutputs) addXrayArgoCandidates(
	cfg *config.Config,
	serverIP, host, prefix, encVal, argoProto string,
) {
	if p := cfg.Ports[config.ProtoVXPT]; p > 0 &&
		argoProto != string(config.ProtoVXPT) {
		name := prefix + "vless-xhttp"
		path := "/" + cfg.UUID + "-vx"
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=%s&security=none&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(encVal),
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVWPT]; p > 0 &&
		argoProto != string(config.ProtoVWPT) {
		name := prefix + "vless-ws"
		path := "/" + cfg.UUID + "-vw"
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=%s&security=none&type=ws&path=%s#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(encVal),
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, link)
		out.clashProxies = append(out.clashProxies, clashProxy{
			Name:       name,
			Type:       "vless",
			Server:     serverIP,
			Port:       p,
			UUID:       cfg.UUID,
			Encryption: vlessEncryptionValue(encVal),
			Network:    "ws",
			TLS:        boolPtr(false),
			UDP:        true,
			WSOpts:     &clashWSOpts{Path: path},
		})
		out.clashNames = append(out.clashNames, name)
	}
}

// addXrayTLS covers the self-signed TLS variants (XHTTP h3/h2, WS-TLS).
func (out *nodeOutputs) addXrayTLS(
	cfg *config.Config,
	serverIP, host, prefix, encVal, hexPin, tlsSNI string,
) {
	if p := cfg.Ports[config.ProtoXUPT]; p > 0 {
		name := prefix + "vless-xhttp-h3"
		path := "/" + cfg.UUID + "-xu"
		tlsQuery := xrayTLSQuery(hexPin, tlsSNI)
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=none&security=tls&sni=%s&%s&alpn=h3&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(tlsSNI),
			tlsQuery,
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoXCPT]; p > 0 {
		name := prefix + "vless-xhttp-h2"
		path := "/" + cfg.UUID + "-xc"
		tlsQuery := xrayTLSQuery(hexPin, tlsSNI)
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=none&security=tls&sni=%s&%s&alpn=h2,http/1.1&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(tlsSNI),
			tlsQuery,
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVWST]; p > 0 {
		name := prefix + "vless-ws-tls"
		path := "/" + cfg.UUID + "-vws"
		tlsQuery := xrayTLSQuery(hexPin, tlsSNI)
		link := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=%s&security=tls&sni=%s&%s&alpn=http/1.1&type=ws&path=%s#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(encVal),
			url.QueryEscape(tlsSNI),
			tlsQuery,
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		srLink := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=%s&security=tls&sni=%s&alpn=http/1.1&type=ws&path=%s#%s",
			cfg.UUID,
			host,
			p,
			url.QueryEscape(encVal),
			url.QueryEscape(tlsSNI),
			url.QueryEscape(path),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, srLink)
		vwsProxy := clashProxy{
			Name:       name,
			Type:       "vless",
			Server:     serverIP,
			Port:       p,
			UUID:       cfg.UUID,
			Encryption: vlessEncryptionValue(encVal),
			Network:    "ws",
			TLS:        boolPtr(true),
			UDP:        true,
			Servername: tlsSNI,
			WSOpts:     &clashWSOpts{Path: path},
		}
		applyClashTLS(&vwsProxy, hexPin)
		out.clashProxies = append(out.clashProxies, vwsProxy)
		out.clashNames = append(out.clashNames, name)
	}
}

func xrayTLSQuery(hexPin, tlsSNI string) string {
	query := "vcn=" + url.QueryEscape(tlsSNI)
	if hexPin != "" {
		query = "pcs=" + hexPin + "&" + query
	}
	return query
}

// addXrayGRPCReality covers VLESS-gRPC-Reality.
func (out *nodeOutputs) addXrayGRPCReality(
	cfg *config.Config,
	xrKeys *xray.Keys,
	serverIP, host, prefix, encVal string,
) {
	p := cfg.Ports[config.ProtoVGRT]
	if p <= 0 || xrKeys == nil {
		return
	}
	name := prefix + "vless-grpc-reality"
	svc := cfg.UUID + "-grpc"
	link := fmt.Sprintf(
		"vless://%s@%s:%d?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=grpc&serviceName=%s#%s",
		cfg.UUID,
		host,
		p,
		url.QueryEscape(encVal),
		url.QueryEscape(cfg.RealitySNI),
		url.QueryEscape(xrKeys.PublicKey),
		url.QueryEscape(xrKeys.ShortID),
		url.QueryEscape(svc),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:              name,
		Type:              "vless",
		Server:            serverIP,
		Port:              p,
		UUID:              cfg.UUID,
		Encryption:        vlessEncryptionValue(encVal),
		Network:           "grpc",
		TLS:               boolPtr(true),
		UDP:               true,
		Servername:        cfg.RealitySNI,
		ClientFingerprint: "chrome",
		GRPCOpts:          &clashGRPCOpts{GRPCServiceName: svc},
		RealityOpts: &clashRealityOpts{
			PublicKey:             xrKeys.PublicKey,
			ShortID:               xrKeys.ShortID,
			SupportX25519MLKEM768: true,
		},
	})
	out.clashNames = append(out.clashNames, name)
}

// addXrayHTTPUpgrade covers VLESS-HTTPUpgrade.
func (out *nodeOutputs) addXrayHTTPUpgrade(
	cfg *config.Config,
	host, prefix, encVal string,
) {
	p := cfg.Ports[config.ProtoVHPT]
	if p <= 0 {
		return
	}
	name := prefix + "vless-httpupgrade"
	path := "/" + cfg.UUID + "-hu"
	link := fmt.Sprintf(
		"vless://%s@%s:%d?encryption=%s&security=none&type=httpupgrade&path=%s#%s",
		cfg.UUID,
		host,
		p,
		url.QueryEscape(encVal),
		url.QueryEscape(path),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
}

// addXrayTrojanReality covers Trojan-TCP-Reality.
func (out *nodeOutputs) addXrayTrojanReality(
	cfg *config.Config,
	xrKeys *xray.Keys,
	serverIP, host, prefix string,
) {
	p := cfg.Ports[config.ProtoTRRP]
	if p <= 0 || xrKeys == nil {
		return
	}
	name := prefix + "trojan-reality"
	pass := cred(cfg.Passwords, config.ProtoTRRP, cfg.UUID)
	link := fmt.Sprintf(
		"trojan://%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
		url.User(pass).String(),
		host,
		p,
		url.QueryEscape(cfg.RealitySNI),
		url.QueryEscape(
			xrKeys.PublicKey,
		),
		url.QueryEscape(xrKeys.ShortID),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:              name,
		Type:              "trojan",
		Server:            serverIP,
		Port:              p,
		Password:          pass,
		SNI:               cfg.RealitySNI,
		ClientFingerprint: "chrome",
		UDP:               true,
		RealityOpts: &clashRealityOpts{
			PublicKey:             xrKeys.PublicKey,
			ShortID:               xrKeys.ShortID,
			SupportX25519MLKEM768: true,
		},
	})
	out.clashNames = append(out.clashNames, name)
}
