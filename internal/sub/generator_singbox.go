package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"tunx/internal/config"
	"tunx/internal/naive"
	"tunx/internal/singbox"
)

// addSingbox emits the sing-box-native protocols (and the VMess/Trojan nodes
// that also run through sing-box). The call order defines node order in the
// generated profiles and must not be shuffled.
func (out *nodeOutputs) addSingbox(p buildParams) {
	out.addSingboxVMessWS(p.cfg, p.serverIP, p.prefix, p.argoProto)
	out.addSingboxHysteria2(
		p.cfg,
		p.serverIP,
		p.host,
		p.prefix,
		p.hexPin,
		p.b64Pin,
		p.tlsSNI,
	)
	out.addSingboxTUIC(
		p.cfg,
		p.serverIP,
		p.host,
		p.prefix,
		p.hexPin,
		p.b64Pin,
		p.tlsSNI,
	)
	out.addSingboxAnyTLS(
		p.cfg,
		p.sbKeys,
		p.serverIP,
		p.host,
		p.prefix,
		p.hexPin,
		p.b64Pin,
		p.tlsSNI,
	)
	out.addSingboxNaive(p)
	out.addSingboxSS2022(p.cfg, p.sbKeys, p.serverIP, p.host, p.prefix)
	out.addSingboxSOCKS5(p.cfg, p.serverIP, p.host, p.prefix)
	out.addSingboxVMessWSTLS(
		p.cfg,
		p.serverIP,
		p.prefix,
		p.hexPin,
		p.b64Pin,
		p.tlsSNI,
	)
	out.addSingboxTrojan(
		p.cfg,
		p.serverIP,
		p.host,
		p.prefix,
		p.hexPin,
		p.b64Pin,
		p.tlsSNI,
	)
	out.addSingboxShadowTLS(p.cfg, p.sbKeys, p.serverIP, p.host, p.prefix)
	out.addSingboxMixed(p.cfg, p.host, p.prefix)
	out.addSingboxHTTP(p.cfg, p.serverIP, p.host, p.prefix, p.hexPin, p.tlsSNI)
}

// addSingboxVMessWS covers VMess-WS (the Argo tunnel target), skipped when the
// same transport is exported through Argo.
func (out *nodeOutputs) addSingboxVMessWS(
	cfg *config.Config,
	serverIP, prefix, argoProto string,
) {
	p := cfg.Ports[config.ProtoVMPT]
	if p <= 0 || argoProto == string(config.ProtoVMPT) {
		return
	}
	name := prefix + "vmess-ws"
	path := "/" + cfg.UUID + "-vm"
	vmObj := vmessLink{
		V:    "2",
		PS:   name,
		Add:  serverIP,
		Port: fmt.Sprintf("%d", p),
		ID:   cfg.UUID,
		Aid:  "0",
		Scy:  "auto",
		Net:  "ws",
		Type: "none",
		Path: path,
		TLS:  "",
	}
	vmJSON, _ := json.Marshal(vmObj)
	link := "vmess://" + base64.StdEncoding.EncodeToString(vmJSON)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:    name,
		Type:    "vmess",
		Server:  serverIP,
		Port:    p,
		UUID:    cfg.UUID,
		AlterID: intPtr(0),
		Cipher:  "auto",
		UDP:     true,
		Network: "ws",
		WSOpts:  &clashWSOpts{Path: path},
	})
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "vmess",
		Tag:        name,
		Server:     serverIP,
		ServerPort: p,
		UUID:       cfg.UUID,
		Security:   "auto",
		Transport:  &sbTransport{Type: "ws", Path: path},
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxHysteria2 covers Hysteria2 including port hopping and Salamander
// obfuscation.
func (out *nodeOutputs) addSingboxHysteria2(
	cfg *config.Config,
	serverIP, host, prefix, hexPin, b64Pin, tlsSNI string,
) {
	p := cfg.Ports[config.ProtoHYPT]
	if p <= 0 {
		return
	}
	name := prefix + "hysteria2"
	pass := cred(cfg.Passwords, config.ProtoHYPT, cfg.UUID)
	jumpPorts := config.EffectiveHY2JumpPorts(cfg)
	mport := ""
	if jumpPorts != "" {
		normalizedPorts := strings.Join(
			config.FormatDashPortRanges(jumpPorts),
			",",
		)
		mport = "&mport=" + url.QueryEscape(normalizedPorts)
	}
	query := make([]string, 0, 5)
	if hexPin != "" {
		query = append(query, "pinSHA256="+hexPin)
	}
	if tlsSNI != "" {
		query = append(query, "sni="+url.QueryEscape(tlsSNI))
	}
	if mport != "" {
		query = append(query, strings.TrimPrefix(mport, "&"))
	}
	if cfg.HY2Obfs != "" {
		query = append(query, "obfs=salamander", "obfs-password="+url.QueryEscape(cfg.HY2Obfs))
	}
	link := fmt.Sprintf(
		"hysteria2://%s@%s:%d/?%s#%s",
		url.User(pass).String(),
		host,
		p,
		strings.Join(query, "&"),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	hy2Proxy := clashProxy{
		Name:     name,
		Type:     "hysteria2",
		Server:   serverIP,
		Port:     p,
		Password: pass,
		SNI:      tlsSNI,
	}
	if jumpPorts != "" {
		hy2Proxy.Ports = strings.Join(
			config.FormatDashPortRanges(jumpPorts),
			",",
		)
		hy2Proxy.HopInterval = config.DefaultHY2HopSeconds
	}
	if cfg.HY2Obfs != "" {
		hy2Proxy.Obfs = "salamander"
		hy2Proxy.ObfsPassword = cfg.HY2Obfs
	}
	applyClashTLS(&hy2Proxy, hexPin)
	out.clashProxies = append(out.clashProxies, hy2Proxy)
	out.clashNames = append(out.clashNames, name)
	sbHy2 := sbOutbound{
		Type:     "hysteria2",
		Tag:      name,
		Server:   serverIP,
		Password: pass,
		TLS:      sbTLS(tlsSNI, b64Pin, []string{"h3"}),
	}
	if jumpPorts != "" {
		sbHy2.ServerPorts = config.FormatSingboxPortRanges(jumpPorts)
		sbHy2.HopInterval = config.DefaultHY2HopInterval
	} else {
		sbHy2.ServerPort = p
	}
	if cfg.HY2Obfs != "" {
		sbHy2.Obfs = &sbObfs{Type: "salamander", Password: cfg.HY2Obfs}
	}
	out.sbOutbounds = append(out.sbOutbounds, sbHy2)
	out.sbTags = append(out.sbTags, name)
}

// addSingboxTUIC covers TUIC v5.
func (out *nodeOutputs) addSingboxTUIC(
	cfg *config.Config,
	serverIP, host, prefix, hexPin, b64Pin, tlsSNI string,
) {
	p := cfg.Ports[config.ProtoTUPT]
	if p <= 0 {
		return
	}
	name := prefix + "tuic"
	pass := cred(cfg.Passwords, config.ProtoTUPT, cfg.UUID)
	link := fmt.Sprintf(
		"tuic://%s@%s:%d?congestion_control=bbr&alpn=h3&sni=%s#%s",
		url.UserPassword(cfg.UUID, pass).
			String(),
		host,
		p,
		url.QueryEscape(tlsSNI),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	tuicProxy := clashProxy{
		Name:                 name,
		Type:                 "tuic",
		Server:               serverIP,
		Port:                 p,
		UUID:                 cfg.UUID,
		Password:             pass,
		ALPN:                 []string{"h3"},
		SNI:                  tlsSNI,
		CongestionController: "bbr",
	}
	applyClashTLS(&tuicProxy, hexPin)
	out.clashProxies = append(out.clashProxies, tuicProxy)
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:              "tuic",
		Tag:               name,
		Server:            serverIP,
		ServerPort:        p,
		UUID:              cfg.UUID,
		Password:          pass,
		CongestionControl: "bbr",
		TLS:               sbTLS(tlsSNI, b64Pin, []string{"h3"}),
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxAnyTLS covers AnyTLS and Any-Reality.
func (out *nodeOutputs) addSingboxAnyTLS(
	cfg *config.Config,
	sbKeys *singbox.Keys,
	serverIP, host, prefix, hexPin, b64Pin, tlsSNI string,
) {
	if p := cfg.Ports[config.ProtoANPT]; p > 0 {
		name := prefix + "anytls"
		pass := cred(cfg.Passwords, config.ProtoANPT, cfg.UUID)
		link := fmt.Sprintf(
			"anytls://%s@%s:%d?sni=%s#%s",
			url.User(pass).
				String(),
			host,
			p,
			url.QueryEscape(tlsSNI),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, link)
		anytlsProxy := clashProxy{
			Name:              name,
			Type:              "anytls",
			Server:            serverIP,
			Port:              p,
			Password:          pass,
			ClientFingerprint: "chrome",
			SNI:               tlsSNI,
			UDP:               true,
		}
		applyClashTLS(&anytlsProxy, hexPin)
		out.clashProxies = append(out.clashProxies, anytlsProxy)
		out.clashNames = append(out.clashNames, name)
		out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
			Type:       "anytls",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			Password:   pass,
			TLS:        sbTLS(tlsSNI, b64Pin, nil),
		})
		out.sbTags = append(out.sbTags, name)
	}

	if p := cfg.Ports[config.ProtoARPT]; p > 0 && sbKeys != nil {
		name := prefix + "anytls-reality"
		pass := cred(cfg.Passwords, config.ProtoARPT, cfg.UUID)
		link := fmt.Sprintf(
			"anytls://%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s#%s",
			url.User(pass).String(),
			host,
			p,
			url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(
				sbKeys.PublicKey,
			),
			url.QueryEscape(sbKeys.ShortID),
			url.PathEscape(name),
		)
		out.allLinks = append(out.allLinks, link)
		out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
			Type:       "anytls",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			Password:   pass,
			TLS: &sbTLSConfig{
				Enabled:    true,
				ServerName: cfg.RealitySNI,
				UTLS:       &sbUTLSConfig{Enabled: true, Fingerprint: "chrome"},
				Reality: &sbRealityConfig{
					Enabled:   true,
					PublicKey: sbKeys.PublicKey,
					ShortID:   sbKeys.ShortID,
				},
			},
		})
		out.sbTags = append(out.sbTags, name)
	}
}

// Naive uses a distinct HTTP/2 link format in Shadowrocket.
func (out *nodeOutputs) addSingboxNaive(p buildParams) {
	port := p.cfg.Ports[config.ProtoNVPT]
	if port <= 0 {
		return
	}
	name := p.prefix + "naive"
	user, pass := naive.Credentials(p.cfg)
	address := fmt.Sprintf("%s:%d", p.host, port)
	link := url.URL{Scheme: "naive+https", User: url.UserPassword(user, pass), Host: address,
		RawQuery: url.Values{"sni": {p.tlsSNI}, "security": {"tls"}}.Encode(), Fragment: name}
	out.allLinks = append(out.allLinks, link.String())
	auth := base64.RawStdEncoding.EncodeToString([]byte(user + ":" + pass + "@" + address))
	out.srLinks = append(out.srLinks, "http2://"+auth+"?peer="+url.QueryEscape(p.tlsSNI)+"&uot=1#"+url.PathEscape(name))
	// Cronet accepts trusted PEM certificates but not the generic SPKI pin field.
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type: "naive", Tag: name, Server: p.serverIP, ServerPort: port,
		Username: user, Password: pass, UDPOverTCP: true,
		TLS: &sbTLSConfig{Enabled: true, ServerName: p.tlsSNI, Certificate: p.naiveCert},
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxSS2022 covers Shadowsocks-2022.
func (out *nodeOutputs) addSingboxSS2022(
	cfg *config.Config,
	sbKeys *singbox.Keys,
	serverIP, host, prefix string,
) {
	p := cfg.Ports[config.ProtoSSPT]
	if p <= 0 || sbKeys == nil {
		return
	}
	name := prefix + "ss2022"
	auth := base64.RawURLEncoding.EncodeToString(
		[]byte("2022-blake3-aes-128-gcm:" + sbKeys.SS2022Key),
	)
	link := fmt.Sprintf("ss://%s@%s:%d#%s", auth, host, p, url.PathEscape(name))
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:     name,
		Type:     "ss",
		Server:   serverIP,
		Port:     p,
		Cipher:   "2022-blake3-aes-128-gcm",
		Password: sbKeys.SS2022Key,
		UDP:      true,
	})
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "shadowsocks",
		Tag:        name,
		Server:     serverIP,
		ServerPort: p,
		Method:     "2022-blake3-aes-128-gcm",
		Password:   sbKeys.SS2022Key,
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxSOCKS5 covers the standalone SOCKS5 node.
func (out *nodeOutputs) addSingboxSOCKS5(
	cfg *config.Config,
	serverIP, host, prefix string,
) {
	p := cfg.Ports[config.ProtoSOPT]
	if p <= 0 {
		return
	}
	name := prefix + "socks5"
	user := cred(cfg.Usernames, config.ProtoSOPT, cfg.UUID)
	pass := cred(cfg.Passwords, config.ProtoSOPT, cfg.UUID)
	auth := base64.RawURLEncoding.EncodeToString([]byte(user + ":" + pass))
	link := fmt.Sprintf(
		"socks://%s@%s:%d#%s",
		auth,
		host,
		p,
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:     name,
		Type:     "socks5",
		Server:   serverIP,
		Port:     p,
		Username: user,
		Password: pass,
		UDP:      true,
	})
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "socks",
		Tag:        name,
		Server:     serverIP,
		ServerPort: p,
		Username:   user,
		Password:   pass,
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxVMessWSTLS covers VMess-WS-TLS.
func (out *nodeOutputs) addSingboxVMessWSTLS(
	cfg *config.Config,
	serverIP, prefix, hexPin, b64Pin, tlsSNI string,
) {
	p := cfg.Ports[config.ProtoVMST]
	if p <= 0 {
		return
	}
	name := prefix + "vmess-ws-tls"
	path := "/" + cfg.UUID + "-vms"
	vmObj := vmessLink{
		V:    "2",
		PS:   name,
		Add:  serverIP,
		Port: fmt.Sprintf("%d", p),
		ID:   cfg.UUID,
		Aid:  "0",
		Scy:  "auto",
		Net:  "ws",
		Type: "none",
		Path: path,
		TLS:  "tls",
		SNI:  tlsSNI,
	}
	vmJSON, _ := json.Marshal(vmObj)
	link := "vmess://" + base64.StdEncoding.EncodeToString(vmJSON)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	vmsProxy := clashProxy{
		Name:       name,
		Type:       "vmess",
		Server:     serverIP,
		Port:       p,
		UUID:       cfg.UUID,
		AlterID:    intPtr(0),
		Cipher:     "auto",
		UDP:        true,
		TLS:        boolPtr(true),
		Servername: tlsSNI,
		Network:    "ws",
		WSOpts:     &clashWSOpts{Path: path},
	}
	applyClashTLS(&vmsProxy, hexPin)
	out.clashProxies = append(out.clashProxies, vmsProxy)
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "vmess",
		Tag:        name,
		Server:     serverIP,
		ServerPort: p,
		UUID:       cfg.UUID,
		Security:   "auto",
		TLS:        sbTLS(tlsSNI, b64Pin, nil),
		Transport:  &sbTransport{Type: "ws", Path: path},
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxTrojan covers Trojan-TCP-TLS.
func (out *nodeOutputs) addSingboxTrojan(
	cfg *config.Config,
	serverIP, host, prefix, hexPin, b64Pin, tlsSNI string,
) {
	p := cfg.Ports[config.ProtoTRPT]
	if p <= 0 {
		return
	}
	name := prefix + "trojan-tls"
	pass := cred(cfg.Passwords, config.ProtoTRPT, cfg.UUID)
	link := fmt.Sprintf(
		"trojan://%s@%s:%d?security=tls&sni=%s#%s",
		url.User(pass).
			String(),
		host,
		p,
		url.QueryEscape(tlsSNI),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	trProxy := clashProxy{
		Name:     name,
		Type:     "trojan",
		Server:   serverIP,
		Port:     p,
		Password: pass,
		SNI:      tlsSNI,
		UDP:      true,
	}
	applyClashTLS(&trProxy, hexPin)
	out.clashProxies = append(out.clashProxies, trProxy)
	out.clashNames = append(out.clashNames, name)
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "trojan",
		Tag:        name,
		Server:     serverIP,
		ServerPort: p,
		Password:   pass,
		TLS:        sbTLS(tlsSNI, b64Pin, nil),
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxShadowTLS covers ShadowTLS v3 + Shadowsocks-2022.
func (out *nodeOutputs) addSingboxShadowTLS(
	cfg *config.Config,
	sbKeys *singbox.Keys,
	serverIP, host, prefix string,
) {
	p := cfg.Ports[config.ProtoSTPT]
	if p <= 0 || sbKeys == nil || sbKeys.SS2022Key == "" {
		return
	}
	name := prefix + "ss2022-shadowtls"
	stPass := cred(cfg.Passwords, config.ProtoSTPT, cfg.UUID)
	auth := base64.RawURLEncoding.EncodeToString(
		[]byte("2022-blake3-aes-128-gcm:" + sbKeys.SS2022Key),
	)
	pluginOpts, _ := json.Marshal(shadowTLSPluginOpts{
		Host:     cfg.RealitySNI,
		Password: stPass,
		Version:  "3",
	})
	link := fmt.Sprintf(
		"ss://%s@%s:%d?shadow-tls=%s#%s",
		auth,
		host,
		p,
		url.QueryEscape(base64.StdEncoding.EncodeToString(pluginOpts)),
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:     name,
		Type:     "ss",
		Server:   serverIP,
		Port:     p,
		Cipher:   "2022-blake3-aes-128-gcm",
		Password: sbKeys.SS2022Key,
		Plugin:   "shadow-tls",
		PluginOpts: &clashShadowTLSOpts{
			Host:     cfg.RealitySNI,
			Password: stPass,
			Version:  3,
		},
	})
	out.clashNames = append(out.clashNames, name)
	stOutTag := name + "-st"
	out.sbOutbounds = append(out.sbOutbounds, sbOutbound{
		Type:       "shadowtls",
		Tag:        stOutTag,
		Server:     serverIP,
		ServerPort: p,
		Version:    3,
		Password:   stPass,
		TLS:        &sbTLSConfig{Enabled: true, ServerName: cfg.RealitySNI},
	}, sbOutbound{
		Type:     "shadowsocks",
		Tag:      name,
		Method:   "2022-blake3-aes-128-gcm",
		Password: sbKeys.SS2022Key,
		Detour:   stOutTag,
	})
	out.sbTags = append(out.sbTags, name)
}

// addSingboxMixed covers the Mixed (SOCKS5 + HTTP) node.
func (out *nodeOutputs) addSingboxMixed(
	cfg *config.Config,
	host, prefix string,
) {
	p := cfg.Ports[config.ProtoMXPT]
	if p <= 0 {
		return
	}
	name := prefix + "mixed-socks5"
	user := cred(cfg.Usernames, config.ProtoMXPT, cfg.UUID)
	pass := cred(cfg.Passwords, config.ProtoMXPT, cfg.UUID)
	auth := base64.RawURLEncoding.EncodeToString([]byte(user + ":" + pass))
	link := fmt.Sprintf(
		"socks://%s@%s:%d#%s",
		auth,
		host,
		p,
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)
}

// addSingboxHTTP covers the HTTP(S) proxy node.
func (out *nodeOutputs) addSingboxHTTP(
	cfg *config.Config,
	serverIP, host, prefix, hexPin, tlsSNI string,
) {
	p := cfg.Ports[config.ProtoHTPT]
	if p <= 0 {
		return
	}
	name := prefix + "https"
	user := cred(cfg.Usernames, config.ProtoHTPT, cfg.UUID)
	pass := cred(cfg.Passwords, config.ProtoHTPT, cfg.UUID)
	link := fmt.Sprintf(
		"https://%s@%s:%d#%s",
		url.UserPassword(user, pass).String(),
		host,
		p,
		url.PathEscape(name),
	)
	out.allLinks = append(out.allLinks, link)
	proxy := clashProxy{
		Name:     name,
		Type:     "http",
		Server:   serverIP,
		Port:     p,
		Username: user,
		Password: pass,
		TLS:      boolPtr(true),
		SNI:      tlsSNI,
	}
	applyClashTLS(&proxy, hexPin)
	out.clashProxies = append(out.clashProxies, proxy)
	out.clashNames = append(out.clashNames, name)
}
