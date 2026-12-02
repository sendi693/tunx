package sub

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/singbox"
	"tunx/internal/xray"
)

// DetectPublicIP queries icanhazip.com for IPv4 or IPv6 based on ippz.
func DetectPublicIP(ippz string) string {
	if ip := strings.TrimSpace(os.Getenv("SERVER_IP")); ip != "" {
		return ip
	}
	client := &http.Client{Timeout: 5 * time.Second}
	if ippz == "6" {
		if ip := fetchIP(client, "https://6.icanhazip.com"); ip != "" {
			return ip
		}
	}
	if ip := fetchIP(client, "https://4.icanhazip.com"); ip != "" {
		return ip
	}
	if ip := fetchIP(client, "https://icanhazip.com"); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

func fetchIP(c *http.Client, endpoint string) string {
	resp, err := c.Get(endpoint)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	ip := strings.TrimSpace(string(b))
	if net.ParseIP(ip) != nil {
		return ip
	}
	return ""
}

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

	var allLinks []string
	var srLinks []string
	var clashProxies []clashProxy
	var clashNames []string
	var sbOutbounds []sbOutbound
	var sbTags []string

	encVal := "none"
	if xrKeys != nil && xrKeys.Encryption != "" {
		encVal = xrKeys.Encryption
	}
	certPath := filepath.Join(cfg.BaseDir, "cert.crt")
	hexPin, b64Pin, _ := core.CertPinSHA256(certPath)
	tlsSNI := certSNI(certPath, cfg.RealitySNI)
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)

	// Xray-core protocols
	if p := cfg.Ports[config.ProtoVLPT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-reality"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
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
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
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
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoXHPT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-xhttp-reality"
		path := "/" + cfg.UUID + "-xh"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.QueryEscape(path), url.PathEscape(name))
		allLinks = append(allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVXPT]; p > 0 && argoProto != string(config.ProtoVXPT) {
		name := prefix + "vless-xhttp"
		path := "/" + cfg.UUID + "-vx"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=none&type=xhttp&path=%s&mode=auto#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(path), url.PathEscape(name))
		allLinks = append(allLinks, link)
	}

	if p := cfg.Ports[config.ProtoVWPT]; p > 0 && argoProto != string(config.ProtoVWPT) {
		name := prefix + "vless-ws"
		path := "/" + cfg.UUID + "-vw"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=none&type=ws&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(path), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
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
		clashNames = append(clashNames, name)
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
		allLinks = append(allLinks, link)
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
		allLinks = append(allLinks, link)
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
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, srLink)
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
		clashProxies = append(clashProxies, vwsProxy)
		clashNames = append(clashNames, name)
	}

	if p := cfg.Ports[config.ProtoVGRT]; p > 0 && xrKeys != nil {
		name := prefix + "vless-grpc-reality"
		svc := cfg.UUID + "-grpc"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=grpc&serviceName=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.QueryEscape(svc), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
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
		clashNames = append(clashNames, name)
	}

	if p := cfg.Ports[config.ProtoVHPT]; p > 0 {
		name := prefix + "vless-httpupgrade"
		path := "/" + cfg.UUID + "-hu"
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=none&type=httpupgrade&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(path), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
	}

	if p := cfg.Ports[config.ProtoTRRP]; p > 0 && xrKeys != nil {
		name := prefix + "trojan-reality"
		pass := cred(cfg.Passwords, config.ProtoTRRP, cfg.UUID)
		link := fmt.Sprintf("trojan://%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			url.User(pass).String(), host, p, url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(xrKeys.PublicKey), url.QueryEscape(xrKeys.ShortID), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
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
		clashNames = append(clashNames, name)
	}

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
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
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
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:       "vmess",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			UUID:       cfg.UUID,
			Security:   "auto",
			Transport:  &sbTransport{Type: "ws", Path: path},
		})
		sbTags = append(sbTags, name)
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
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, srLink)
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
		clashProxies = append(clashProxies, hy2Proxy)
		clashNames = append(clashNames, name)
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
		sbOutbounds = append(sbOutbounds, sbHy2)
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoTUPT]; p > 0 {
		name := prefix + "tuic"
		pass := cred(cfg.Passwords, config.ProtoTUPT, cfg.UUID)
		link := fmt.Sprintf("tuic://%s@%s:%d?congestion_control=bbr&alpn=h3&sni=%s&allow_insecure=1#%s",
			url.UserPassword(cfg.UUID, pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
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
		clashProxies = append(clashProxies, tuicProxy)
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:              "tuic",
			Tag:               name,
			Server:            serverIP,
			ServerPort:        p,
			UUID:              cfg.UUID,
			Password:          pass,
			CongestionControl: "bbr",
			TLS:               sbTLS(tlsSNI, b64Pin, []string{"h3"}),
		})
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoANPT]; p > 0 {
		name := prefix + "anytls"
		pass := cred(cfg.Passwords, config.ProtoANPT, cfg.UUID)
		link := fmt.Sprintf("anytls://%s@%s:%d?insecure=1&sni=%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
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
		clashProxies = append(clashProxies, anytlsProxy)
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:       "anytls",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			Password:   pass,
			TLS:        sbTLS(tlsSNI, b64Pin, nil),
		})
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoARPT]; p > 0 && sbKeys != nil {
		name := prefix + "anytls-reality"
		pass := cred(cfg.Passwords, config.ProtoARPT, cfg.UUID)
		link := fmt.Sprintf("anytls://%s@%s:%d?security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(cfg.RealitySNI),
			url.QueryEscape(sbKeys.PublicKey), url.QueryEscape(sbKeys.ShortID), url.PathEscape(name))
		allLinks = append(allLinks, link)
		sbOutbounds = append(sbOutbounds, sbOutbound{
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
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoNVPT]; p > 0 {
		name := prefix + "naive"
		user := cred(cfg.Usernames, config.ProtoNVPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoNVPT, cfg.UUID)
		link := fmt.Sprintf("naive+https://%s@%s:%d#%s",
			url.UserPassword(user, pass).String(), host, p, url.PathEscape(name))
		allLinks = append(allLinks, link)
	}

	if p := cfg.Ports[config.ProtoSSPT]; p > 0 && sbKeys != nil {
		name := prefix + "ss2022"
		auth := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + sbKeys.SS2022Key))
		link := fmt.Sprintf("ss://%s@%s:%d#%s", auth, host, p, url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
			Name:     name,
			Type:     "ss",
			Server:   serverIP,
			Port:     p,
			Cipher:   "2022-blake3-aes-128-gcm",
			Password: sbKeys.SS2022Key,
			UDP:      true,
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:       "shadowsocks",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			Method:     "2022-blake3-aes-128-gcm",
			Password:   sbKeys.SS2022Key,
		})
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoSOPT]; p > 0 {
		name := prefix + "socks5"
		user := cred(cfg.Usernames, config.ProtoSOPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoSOPT, cfg.UUID)
		auth := base64.RawURLEncoding.EncodeToString([]byte(user + ":" + pass))
		link := fmt.Sprintf("socks://%s@%s:%d#%s", auth, host, p, url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
			Name:     name,
			Type:     "socks5",
			Server:   serverIP,
			Port:     p,
			Username: user,
			Password: pass,
			UDP:      true,
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:       "socks",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			Username:   user,
			Password:   pass,
		})
		sbTags = append(sbTags, name)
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
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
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
		clashProxies = append(clashProxies, vmsProxy)
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:       "vmess",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			UUID:       cfg.UUID,
			Security:   "auto",
			TLS:        sbTLS(tlsSNI, b64Pin, nil),
			Transport:  &sbTransport{Type: "ws", Path: path},
		})
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoTRPT]; p > 0 {
		name := prefix + "trojan-tls"
		pass := cred(cfg.Passwords, config.ProtoTRPT, cfg.UUID)
		link := fmt.Sprintf("trojan://%s@%s:%d?security=tls&sni=%s&allowInsecure=1#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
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
		clashProxies = append(clashProxies, trProxy)
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, sbOutbound{
			Type:       "trojan",
			Tag:        name,
			Server:     serverIP,
			ServerPort: p,
			Password:   pass,
			TLS:        sbTLS(tlsSNI, b64Pin, nil),
		})
		sbTags = append(sbTags, name)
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
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, clashProxy{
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
		clashNames = append(clashNames, name)
		stOutTag := name + "-st"
		sbOutbounds = append(sbOutbounds, sbOutbound{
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
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoMXPT]; p > 0 {
		name := prefix + "mixed-socks5"
		user := cred(cfg.Usernames, config.ProtoMXPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoMXPT, cfg.UUID)
		auth := base64.RawURLEncoding.EncodeToString([]byte(user + ":" + pass))
		link := fmt.Sprintf("socks://%s@%s:%d#%s", auth, host, p, url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
	}

	if p := cfg.Ports[config.ProtoHTPT]; p > 0 {
		name := prefix + "https"
		user := cred(cfg.Usernames, config.ProtoHTPT, cfg.UUID)
		pass := cred(cfg.Passwords, config.ProtoHTPT, cfg.UUID)
		link := fmt.Sprintf("https://%s@%s:%d#%s", url.UserPassword(user, pass).String(), host, p, url.PathEscape(name))
		allLinks = append(allLinks, link)
		clashProxies = append(clashProxies, clashProxy{
			Name:           name,
			Type:           "http",
			Server:         serverIP,
			Port:           p,
			Username:       user,
			Password:       pass,
			TLS:            boolPtr(true),
			SkipCertVerify: true,
		})
		clashNames = append(clashNames, name)
	}

	appendArgoNodes(cfg, encVal, prefix, &allLinks, &srLinks, &clashProxies, &clashNames, &sbOutbounds, &sbTags)

	var summary strings.Builder
	summary.WriteString("=== Single Node Links ===\n")
	for _, l := range allLinks {
		summary.WriteString(l + "\n")
	}

	if cfg.SubEnabled {
		subTokenDir := filepath.Join(cfg.SubDir, cfg.SubID)
		if err := os.MkdirAll(subTokenDir, 0o700); err != nil {
			return "", err
		}

		rawAll := strings.Join(allLinks, "\n") + "\n"
		b64All := base64.StdEncoding.EncodeToString([]byte(rawAll))
		if err := writePrivateFile(filepath.Join(subTokenDir, "sub"), []byte(b64All)); err != nil {
			return "", err
		}

		rawSR := strings.Join(srLinks, "\n") + "\n"
		b64SR := base64.StdEncoding.EncodeToString([]byte(rawSR))
		if err := writePrivateFile(filepath.Join(subTokenDir, "sr"), []byte(b64SR)); err != nil {
			return "", err
		}

		clashYAML, err := buildClashYAML(clashProxies, clashNames)
		if err != nil {
			return "", err
		}
		if err := writePrivateFile(filepath.Join(subTokenDir, "clash.yaml"), clashYAML); err != nil {
			return "", err
		}

		sbJSON, err := buildSingboxClientJSON(sbOutbounds, sbTags)
		if err != nil {
			return "", err
		}
		if err := writePrivateFile(filepath.Join(subTokenDir, "singbox.json"), sbJSON); err != nil {
			return "", err
		}

		baseURL := fmt.Sprintf("http://%s:%d/%s", host, cfg.SubPort, cfg.SubID)
		summary.WriteString("\n=== Subscription URLs ===\n")
		summary.WriteString("Base64 (v2rayN/Shadowrocket): " + baseURL + "/sub\n")
		summary.WriteString("Shadowrocket (Filtered):      " + baseURL + "/sr\n")
		summary.WriteString("Clash / Mihomo (YAML):        " + baseURL + "/clash.yaml\n")
		summary.WriteString("Sing-box (JSON):              " + baseURL + "/singbox.json\n")
	}

	jhPath := filepath.Join(cfg.BaseDir, "jh.txt")
	if err := writePrivateFile(jhPath, []byte(summary.String())); err != nil {
		return "", err
	}
	return summary.String(), nil
}

var aiProxyDomainSuffixes = []string{
	// OpenAI / ChatGPT
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"sora.com",
	"chat.com",
	"ai.com",
	// Anthropic / Claude
	"anthropic.com",
	"anthropic.team",
	"ant.dev",
	"antspace.dev",
	"claude.ai",
	"claude.app",
	"claude.com",
	"claude.dev",
	"claude.new",
	"claude.site",
	"clau.de",
	"chatbotclaude.com",
	"claudeacademy.com",
	"claudemcpclient.com",
	"claudemcpcontent.com",
	"claudepages.dev",
	"claudestudio.com",
	"claudeusercontent.com",
	"servd-anthropic-website.b-cdn.net",
}

var aiProxyExactDomains = []string{
	"openaiapi-site.azureedge.net",
}

var appleDirectDomainSuffixes = []string{
	"apple.com",
	"apple.com.cn",
	"apple.co",
	"apple.news",
	"apple.dev",
	"icloud.com",
	"icloud.com.cn",
	"icloud-content.com",
	"apple-cloudkit.com",
	"apple-dns.net",
	"apple-livephotoskit.com",
	"apple-mapkit.com",
	"apzones.com",
	"cdn-apple.com",
	"aaplimg.com",
	"mzstatic.com",
	"itunes.com",
	"me.com",
	"mac.com",
	"applemusic.com",
	"beatsbydre.com",
	"shazam.com",
	"webkit.org",
	"swift.org",
	"apple.com.akadns.net",
	"icloud.com.akadns.net",
	"itunes-apple.com.akadns.net",
	"push-apple.com.akadns.net",
	"apple.com.edgekey.net",
	"apple.com.edgesuite.net",
}

func buildSingboxClientJSON(outbounds []sbOutbound, tags []string) ([]byte, error) {
	allOuts := make([]sbOutbound, 0, len(outbounds)+3)
	if len(tags) > 0 {
		allOuts = append(allOuts, sbOutbound{
			Type:      "selector",
			Tag:       "proxy",
			Outbounds: append([]string{"auto"}, tags...),
			Default:   "auto",
		}, sbOutbound{
			Type:        "urltest",
			Tag:         "auto",
			Outbounds:   tags,
			URL:         "https://www.gstatic.com/generate_204",
			Interval:    "10m",
			Tolerance:   30,
			IdleTimeout: "30m",
		})
	}
	allOuts = append(allOuts, outbounds...)
	allOuts = append(allOuts, sbOutbound{Type: "direct", Tag: "direct"})

	finalTag := "direct"
	if len(tags) > 0 {
		finalTag = "proxy"
	}

	remoteDNS := sbDNSServer{
		Tag:    "dns-remote",
		Type:   "https",
		Server: "1.1.1.1",
	}
	if finalTag != "direct" {
		remoteDNS.Detour = finalTag
	}

	httpClient := sbHTTPClient{
		Tag: "http-client",
	}
	if finalTag != "direct" {
		httpClient.Detour = finalTag
	}

	doc := sbClientConfig{
		Log:         sbLog{Level: "info", Timestamp: true},
		HTTPClients: []sbHTTPClient{httpClient},
		DNS: sbDNS{
			Servers: []sbDNSServer{
				{
					Tag:    "dns-direct",
					Type:   "https",
					Server: "223.5.5.5",
				},
				remoteDNS,
			},
			Rules: []sbDNSRule{
				{DomainSuffix: aiProxyDomainSuffixes, Server: "dns-remote"},
				{Domain: aiProxyExactDomains, Server: "dns-remote"},
				{Domain: []string{"docs.waveshare.net"}, Server: "dns-direct"},
				{DomainSuffix: []string{"waveshare.net"}, Server: "dns-direct"},
				{DomainSuffix: appleDirectDomainSuffixes, Server: "dns-direct"},
				{RuleSet: []string{"geosite-cn", "geosite-apple"}, Server: "dns-direct"},
			},
			Strategy: "ipv4_only",
			Final:    "dns-remote",
		},
		Inbounds: []sbInbound{
			{Type: "mixed", Tag: "mixed-in", Listen: "127.0.0.1", ListenPort: 2080},
		},
		Outbounds: allOuts,
		Route: sbRoute{
			DefaultHTTPClient: "http-client",
			RuleSet: []sbRuleSet{
				{
					Tag:        "geosite-cn",
					Type:       "remote",
					Format:     "binary",
					URL:        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
					HTTPClient: "http-client",
				},
				{
					Tag:        "geoip-cn",
					Type:       "remote",
					Format:     "binary",
					URL:        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
					HTTPClient: "http-client",
				},
				{
					Tag:        "geosite-apple",
					Type:       "remote",
					Format:     "binary",
					URL:        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs",
					HTTPClient: "http-client",
				},
			},
			Rules: []sbRouteRule{
				{Action: "sniff"},
				{Protocol: "dns", Action: "hijack-dns"},
				{IPIsPrivate: true, Outbound: "direct"},
				{DomainSuffix: aiProxyDomainSuffixes, Outbound: finalTag},
				{Domain: aiProxyExactDomains, Outbound: finalTag},
				{Domain: []string{"docs.waveshare.net"}, Outbound: "direct"},
				{DomainSuffix: []string{"waveshare.net"}, Outbound: "direct"},
				{DomainSuffix: appleDirectDomainSuffixes, Outbound: "direct"},
				{RuleSet: []string{"geosite-cn", "geoip-cn", "geosite-apple"}, Outbound: "direct"},
			},
			DefaultDomainResolver: "dns-direct",
			Final:                 finalTag,
			AutoDetectInterface:   true,
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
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

func writePrivateFile(path string, data []byte) error {
	return config.WriteFileAtomic(path, data, 0o600)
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
