package sub

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/singbox"
	"tunx/internal/xray"
)

type vmessLink struct {
	V             string `json:"v"`
	PS            string `json:"ps"`
	Add           string `json:"add"`
	Port          string `json:"port"`
	ID            string `json:"id"`
	Aid           string `json:"aid"`
	Scy           string `json:"scy"`
	Net           string `json:"net"`
	Type          string `json:"type"`
	Host          string `json:"host,omitempty"`
	Path          string `json:"path,omitempty"`
	TLS           string `json:"tls"`
	SNI           string `json:"sni,omitempty"`
	FP            string `json:"fp,omitempty"`
	AllowInsecure int    `json:"allowInsecure,omitempty"`
}

type shadowTLSPluginOpts struct {
	Host     string `json:"host"`
	Password string `json:"password"`
	Version  string `json:"version"`
}

// Generate creates jh.txt and subscription files (Base64, Shadowrocket, Clash/Mihomo YAML, Sing-box JSON).
func Generate(cfg *config.Config, xrKeys *xray.Keys, sbKeys *singbox.Keys, serverIP string) (string, error) {
	host := formatHost(serverIP)
	prefix := ""
	if cfg.NamePrefix != "" {
		prefix = cfg.NamePrefix + "-"
	}

	encVal := "none"
	if xrKeys != nil && xrKeys.Encryption != "" {
		encVal = xrKeys.Encryption
	}
	certPath := filepath.Join(cfg.BaseDir, "cert.crt")
	hexPin, b64Pin, _ := core.CertPinSHA256(certPath)
	tlsSNI := certSNI(certPath, cfg.RealitySNI)
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)

	out := nodeOutputs{}
	out.addXray(cfg, xrKeys, serverIP, host, prefix, encVal, hexPin, tlsSNI, argoProto)
	out.addSingbox(cfg, sbKeys, serverIP, host, prefix, hexPin, b64Pin, tlsSNI, argoProto)
	appendArgoNodes(cfg, encVal, prefix, &out.allLinks, &out.srLinks, &out.clashProxies, &out.clashNames, &out.sbOutbounds, &out.sbTags)

	return renderAndSave(cfg, host, out.allLinks, out.srLinks, out.clashProxies, out.clashNames, out.sbOutbounds, out.sbTags)
}

type nodeOutputs struct {
	allLinks     []string
	srLinks      []string
	clashProxies []clashProxy
	clashNames   []string
	sbOutbounds  []sbOutbound
	sbTags       []string
}

func (out *nodeOutputs) addXray(cfg *config.Config, xrKeys *xray.Keys, serverIP string, host string, prefix string, encVal string, hexPin string, tlsSNI string, argoProto string) {
	// Xray-core protocols
	if p := cfg.Ports[config.ProtoVLPT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-reality"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.PathEscape(name))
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
				Reality:    &sbRealityConfig{Enabled: true, PublicKey: xrKeys.PublicKey, ShortID: xrKeys.ShortID},
			},
		})
		out.sbTags = append(out.sbTags, name)
	}

	if p := cfg.Ports[config.ProtoXHPT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-xhttp-reality"
		path := "/" + cfg.UUID + "-xh"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.QueryEscape(path), url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVXPT]; p > 0 && argoProto != string(config.ProtoVXPT) {
		name := prefix + "vless-xhttp"
		path := "/" + cfg.UUID + "-vx"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=none&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(path), url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVWPT]; p > 0 && argoProto != string(config.ProtoVWPT) {
		name := prefix + "vless-ws"
		path := "/" + cfg.UUID + "-vw"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=none&type=ws&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(path), url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoXUPT]; p > 0 {
		name := prefix + "vless-xhttp-h3"
		path := "/" + cfg.UUID + "-xu"
		tlsQuery := "allowInsecure=1"
		if hexPin != "" {
			tlsQuery = "pcs=" + hexPin + "&vcn=" + url.QueryEscape(tlsSNI)
		}
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&%s&alpn=h3&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID, host, p, url.QueryEscape(tlsSNI), tlsQuery, url.QueryEscape(path), url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoXCPT]; p > 0 {
		name := prefix + "vless-xhttp-h2"
		path := "/" + cfg.UUID + "-xc"
		tlsQuery := "allowInsecure=1"
		if hexPin != "" {
			tlsQuery = "pcs=" + hexPin + "&vcn=" + url.QueryEscape(tlsSNI)
		}
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s&%s&alpn=h2,http/1.1&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID, host, p, url.QueryEscape(tlsSNI), tlsQuery, url.QueryEscape(path), url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVWST]; p > 0 {
		name := prefix + "vless-ws-tls"
		path := "/" + cfg.UUID + "-vws"
		tlsQuery := "allowInsecure=1"
		if hexPin != "" {
			tlsQuery = "pcs=" + hexPin + "&vcn=" + url.QueryEscape(tlsSNI)
		}
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=tls&sni=%s&%s&alpn=http/1.1&type=ws&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(tlsSNI), tlsQuery, url.QueryEscape(path), url.PathEscape(name))
		srLink := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=tls&sni=%s&allowInsecure=1&alpn=http/1.1&type=ws&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(tlsSNI), url.QueryEscape(path), url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoVGRT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-grpc-reality"
		svc := cfg.UUID + "-grpc"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=grpc&serviceName=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.QueryEscape(svc), url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoVHPT]; p > 0 {
		name := prefix + "vless-httpupgrade"
		path := "/" + cfg.UUID + "-hu"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=none&type=httpupgrade&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(path), url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, link)
	}

	if p := cfg.Ports[config.ProtoTRRP]; p > 0 && xrKeys != nil {
		name := prefix + "trojan-reality"
		pass := cred(cfg.Passwords, config.ProtoTRRP, cfg.UUID)
		link := fmt.Sprintf("trojan://%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			url.User(pass).String(), host, p, url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.PathEscape(name))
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

}

func (out *nodeOutputs) addSingbox(cfg *config.Config, sbKeys *singbox.Keys, serverIP string, host string, prefix string, hexPin string, b64Pin string, tlsSNI string, argoProto string) {
	// Sing-box protocols
	if p := cfg.Ports[config.ProtoVMPT]; p > 0 && argoProto != string(config.ProtoVMPT) {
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

	if p := cfg.Ports[config.ProtoHYPT]; p > 0 {
		name := prefix + "hysteria2"
		pass := cred(cfg.Passwords, config.ProtoHYPT, cfg.UUID)
		jumpPorts := config.EffectiveHY2JumpPorts(cfg)
		mport := ""
		if jumpPorts != "" {
			normalizedPorts := strings.Join(config.FormatDashPortRanges(jumpPorts), ",")
			mport = "&mport=" + url.QueryEscape(normalizedPorts)
		}
		tlsParam := "insecure=1"
		if hexPin != "" {
			tlsParam = "pinSHA256=" + hexPin
		}
		obfsQuery := ""
		if cfg.HY2Obfs != "" {
			obfsQuery = "&obfs=salamander&obfs-password=" + url.QueryEscape(cfg.HY2Obfs)
		}
		link := fmt.Sprintf("hysteria2://%s@%s:%d?%s&sni=%s%s%s#%s",
			url.User(pass).String(), host, p, tlsParam, url.QueryEscape(tlsSNI), mport, obfsQuery, url.PathEscape(name))
		srLink := fmt.Sprintf("hysteria2://%s@%s:%d?insecure=1&sni=%s%s%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), mport, obfsQuery, url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, srLink)
		hy2Proxy := clashProxy{
			Name:     name,
			Type:     "hysteria2",
			Server:   serverIP,
			Port:     p,
			Password: pass,
			SNI:      tlsSNI,
		}
		if jumpPorts != "" {
			hy2Proxy.Ports = strings.Join(config.FormatDashPortRanges(jumpPorts), ",")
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

	if p := cfg.Ports[config.ProtoTUPT]; p > 0 {
		name := prefix + "tuic"
		pass := cred(cfg.Passwords, config.ProtoTUPT, cfg.UUID)
		link := fmt.Sprintf("tuic://%s@%s:%d?congestion_control=bbr&alpn=h3&sni=%s&allow_insecure=1#%s",
			url.UserPassword(cfg.UUID, pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoANPT]; p > 0 {
		name := prefix + "anytls"
		pass := cred(cfg.Passwords, config.ProtoANPT, cfg.UUID)
		link := fmt.Sprintf("anytls://%s@%s:%d?insecure=1&sni=%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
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
		link := fmt.Sprintf("anytls://%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(sbKeys.PublicKey), url.QueryEscape(sbKeys.ShortID), url.PathEscape(name))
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
				Reality:    &sbRealityConfig{Enabled: true, PublicKey: sbKeys.PublicKey, ShortID: sbKeys.ShortID},
			},
		})
		out.sbTags = append(out.sbTags, name)
	}

	if p := cfg.Ports[config.ProtoNVPT]; p > 0 {
		name := prefix + "naive"
		user := cred(cfg.Usernames, config.ProtoNVPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoNVPT, cfg.UUID)
		link := fmt.Sprintf("naive+https://%s@%s:%d#%s",
			url.UserPassword(user, pass).String(), host, p, url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
	}

	if p := cfg.Ports[config.ProtoSSPT]; p > 0 && sbKeys != nil {
		name := prefix + "ss2022"
		auth := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + sbKeys.SS2022Key))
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

	if p := cfg.Ports[config.ProtoSOPT]; p > 0 {
		name := prefix + "socks5"
		user := cred(cfg.Usernames, config.ProtoSOPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoSOPT, cfg.UUID)
		auth := base64.RawURLEncoding.EncodeToString([]byte(user + ":" + pass))
		link := fmt.Sprintf("socks://%s@%s:%d#%s", auth, host, p, url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoVMST]; p > 0 {
		name := prefix + "vmess-ws-tls"
		path := "/" + cfg.UUID + "-vms"
		vmObj := vmessLink{
			V:             "2",
			PS:            name,
			Add:           serverIP,
			Port:          fmt.Sprintf("%d", p),
			ID:            cfg.UUID,
			Aid:           "0",
			Scy:           "auto",
			Net:           "ws",
			Type:          "none",
			Path:          path,
			TLS:           "tls",
			SNI:           tlsSNI,
			AllowInsecure: 1,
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

	if p := cfg.Ports[config.ProtoTRPT]; p > 0 {
		name := prefix + "trojan-tls"
		pass := cred(cfg.Passwords, config.ProtoTRPT, cfg.UUID)
		link := fmt.Sprintf("trojan://%s@%s:%d?security=tls&sni=%s&allowInsecure=1#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoSTPT]; p > 0 && sbKeys != nil && sbKeys.SS2022Key != "" {
		name := prefix + "ss2022-shadowtls"
		stPass := cred(cfg.Passwords, config.ProtoSTPT, cfg.UUID)
		auth := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + sbKeys.SS2022Key))
		pluginOpts, _ := json.Marshal(shadowTLSPluginOpts{
			Host:     cfg.RealitySNI,
			Password: stPass,
			Version:  "3",
		})
		link := fmt.Sprintf("ss://%s@%s:%d?shadow-tls=%s#%s",
			auth, host, p, url.QueryEscape(base64.StdEncoding.EncodeToString(pluginOpts)), url.PathEscape(name))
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

	if p := cfg.Ports[config.ProtoMXPT]; p > 0 {
		name := prefix + "mixed-socks5"
		user := cred(cfg.Usernames, config.ProtoMXPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoMXPT, cfg.UUID)
		auth := base64.RawURLEncoding.EncodeToString([]byte(user + ":" + pass))
		link := fmt.Sprintf("socks://%s@%s:%d#%s", auth, host, p, url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
		out.srLinks = append(out.srLinks, link)
	}

	if p := cfg.Ports[config.ProtoHTPT]; p > 0 {
		name := prefix + "https"
		user := cred(cfg.Usernames, config.ProtoHTPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoHTPT, cfg.UUID)
		link := fmt.Sprintf("https://%s@%s:%d#%s", url.UserPassword(user, pass).String(), host, p, url.PathEscape(name))
		out.allLinks = append(out.allLinks, link)
		out.clashProxies = append(out.clashProxies, clashProxy{
			Name:           name,
			Type:           "http",
			Server:         serverIP,
			Port:           p,
			Username:       user,
			Password:       pass,
			TLS:            boolPtr(true),
			SkipCertVerify: true,
		})
		out.clashNames = append(out.clashNames, name)
	}

}

func sbTLS(sni, b64Pin string, alpn []string) *sbTLSConfig {
	t := &sbTLSConfig{
		Enabled:    true,
		ServerName: sni,
		ALPN:       alpn,
	}
	if b64Pin != "" {
		t.CertificatePublicKeySHA256 = []string{b64Pin}
	} else {
		t.Insecure = true
	}
	return t
}

func certSNI(certPath, fallback string) string {
	if raw, err := os.ReadFile(certPath); err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				for _, d := range cert.DNSNames {
					if d = strings.TrimSpace(d); d != "" {
						return d
					}
				}
				if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
					return cn
				}
			}
		}
	}
	if sni := strings.TrimSpace(fallback); sni != "" {
		return sni
	}
	return "www.bing.com"
}

func formatHost(ip string) string {
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		return "[" + ip + "]"
	}
	return ip
}

func cred(m map[config.ProtoKey]string, k config.ProtoKey, fallback string) string {
	if v := m[k]; v != "" {
		return v
	}
	return fallback
}

func boolPtr(v bool) *bool { return &v }

func intPtr(v int) *int { return &v }

func applyClashTLS(p *clashProxy, hexPin string) {
	if hexPin != "" {
		p.Fingerprint = hexPin
	} else {
		p.SkipCertVerify = true
	}
}

func vlessEncryptionValue(encVal string) string {
	if encVal != "" && encVal != "none" {
		return encVal
	}
	return ""
}

func appendArgoNodes(cfg *config.Config, encVal, prefix string, allLinks, srLinks *[]string, clashProxies *[]clashProxy, clashNames *[]string, sbOutbounds *[]sbOutbound, sbTags *[]string) {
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
			name := prefix + "argo-vless-ws" + suffix
			path := "/" + cfg.UUID + "-vw"
			link := fmt.Sprintf("vless://%s@%s:443?encryption=%s&security=tls&sni=%s&fp=chrome&alpn=http%%2F1.1&type=ws&host=%s&path=%s#%s",
				cfg.UUID, epHost, url.QueryEscape(encVal), url.QueryEscape(argoDomain), url.QueryEscape(argoDomain), url.QueryEscape(path), url.PathEscape(name))
			*allLinks = append(*allLinks, link)
			*srLinks = append(*srLinks, link)
			*clashProxies = append(*clashProxies, clashProxy{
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
			*clashNames = append(*clashNames, name)
			*sbOutbounds = append(*sbOutbounds, sbOutbound{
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
			*sbTags = append(*sbTags, name)

		case config.ProtoVMPT:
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
			*allLinks = append(*allLinks, link)
			*srLinks = append(*srLinks, link)
			*clashProxies = append(*clashProxies, clashProxy{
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
			*clashNames = append(*clashNames, name)
			*sbOutbounds = append(*sbOutbounds, sbOutbound{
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
			*sbTags = append(*sbTags, name)

		case config.ProtoVXPT:
			name := prefix + "argo-vless-xhttp" + suffix
			path := "/" + cfg.UUID + "-vx"
			link := fmt.Sprintf("vless://%s@%s:443?encryption=%s&security=tls&sni=%s&fp=chrome&type=xhttp&host=%s&path=%s&mode=auto#%s",
				cfg.UUID, epHost, url.QueryEscape(encVal), url.QueryEscape(argoDomain), url.QueryEscape(argoDomain), url.QueryEscape(path), url.PathEscape(name))
			*allLinks = append(*allLinks, link)
		}
	}
}
