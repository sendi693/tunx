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

// Generate creates jh.txt and subscription files (Base64, Shadowrocket, Clash/Mihomo YAML, Sing-box JSON).
func Generate(cfg *config.Config, xrKeys *xray.Keys, sbKeys *singbox.Keys, serverIP string) (string, error) {
	host := formatHost(serverIP)
	prefix := ""
	if cfg.NamePrefix != "" {
		prefix = cfg.NamePrefix + "-"
	}

	var allLinks []string
	var srLinks []string
	var clashProxies []yamlObject
	var clashNames []string
	var sbOutbounds []map[string]any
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
		clashProxies = append(clashProxies, appendVLESSEncryption(yamlObject{
			{"name", name},
			{"type", "vless"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
		}, encVal,
			yamlKV{"network", "tcp"},
			yamlKV{"tls", true},
			yamlKV{"udp", true},
			yamlKV{"flow", "xtls-rprx-vision"},
			yamlKV{"packet-encoding", "xudp"},
			yamlKV{"servername", cfg.RealitySNI},
			yamlKV{"client-fingerprint", "chrome"},
			yamlKV{"reality-opts", yamlObject{
				{"public-key", xrKeys.PublicKey},
				{"short-id", xrKeys.ShortID},
				{"support-x25519mlkem768", true},
			}},
		))
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "vless",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"uuid":        cfg.UUID,
			"flow":        "xtls-rprx-vision",
			"tls": map[string]any{
				"enabled":     true,
				"server_name": cfg.RealitySNI,
				"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality":     map[string]any{"enabled": true, "public_key": xrKeys.PublicKey, "short_id": xrKeys.ShortID},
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
		clashProxies = append(clashProxies, appendVLESSEncryption(yamlObject{
			{"name", name},
			{"type", "vless"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
		}, encVal,
			yamlKV{"network", "ws"},
			yamlKV{"tls", false},
			yamlKV{"udp", true},
			yamlKV{"ws-opts", yamlObject{{"path", path}}},
		))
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
		clashProxies = append(clashProxies, appendVLESSEncryption(yamlObject{
			{"name", name},
			{"type", "vless"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
		}, encVal,
			yamlKV{"network", "ws"},
			yamlKV{"tls", true},
			yamlKV{"udp", true},
			yamlKV{"servername", tlsSNI},
			clashTLSKV(hexPin),
			yamlKV{"ws-opts", yamlObject{{"path", path}}},
		))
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
		clashProxies = append(clashProxies, appendVLESSEncryption(yamlObject{
			{"name", name},
			{"type", "vless"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
		}, encVal,
			yamlKV{"network", "grpc"},
			yamlKV{"tls", true},
			yamlKV{"udp", true},
			yamlKV{"servername", cfg.RealitySNI},
			yamlKV{"client-fingerprint", "chrome"},
			yamlKV{"grpc-opts", yamlObject{{"grpc-service-name", svc}}},
			yamlKV{"reality-opts", yamlObject{
				{"public-key", xrKeys.PublicKey},
				{"short-id", xrKeys.ShortID},
				{"support-x25519mlkem768", true},
			}},
		))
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "trojan"},
			{"server", serverIP},
			{"port", p},
			{"password", pass},
			{"sni", cfg.RealitySNI},
			{"client-fingerprint", "chrome"},
			{"udp", true},
			{"reality-opts", yamlObject{
				{"public-key", xrKeys.PublicKey},
				{"short-id", xrKeys.ShortID},
				{"support-x25519mlkem768", true},
			}},
		})
		clashNames = append(clashNames, name)
	}

	// Sing-box protocols
	if p := cfg.Ports[config.ProtoVMPT]; p > 0 && argoProto != string(config.ProtoVMPT) {
		name := prefix + "vmess-ws"
		path := "/" + cfg.UUID + "-vm"
		vmObj := map[string]any{
			"v":    "2",
			"ps":   name,
			"add":  serverIP,
			"port": fmt.Sprintf("%d", p),
			"id":   cfg.UUID,
			"aid":  "0",
			"scy":  "auto",
			"net":  "ws",
			"type": "none",
			"path": path,
			"tls":  "",
		}
		vmJSON, _ := json.Marshal(vmObj)
		link := "vmess://" + base64.StdEncoding.EncodeToString(vmJSON)
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "vmess"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
			{"alterId", 0},
			{"cipher", "auto"},
			{"udp", true},
			{"network", "ws"},
			{"ws-opts", yamlObject{{"path", path}}},
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "vmess",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"uuid":        cfg.UUID,
			"security":    "auto",
			"transport":   map[string]any{"type": "ws", "path": path},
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
		hy2Proxy := yamlObject{
			{"name", name},
			{"type", "hysteria2"},
			{"server", serverIP},
			{"port", p},
		}
		if jumpPorts != "" {
			mihomoPorts := strings.Join(config.FormatDashPortRanges(jumpPorts), ",")
			hy2Proxy = append(hy2Proxy,
				yamlKV{"ports", mihomoPorts},
				yamlKV{"hop-interval", config.DefaultHY2HopSeconds},
			)
		}
		hy2Proxy = append(hy2Proxy,
			yamlKV{"password", pass},
			yamlKV{"sni", tlsSNI},
		)
		if cfg.HY2Obfs != "" {
			hy2Proxy = append(hy2Proxy,
				yamlKV{"obfs", "salamander"},
				yamlKV{"obfs-password", cfg.HY2Obfs},
			)
		}
		hy2Proxy = append(hy2Proxy, clashTLSKV(hexPin))
		clashProxies = append(clashProxies, hy2Proxy)
		clashNames = append(clashNames, name)
		sbHy2 := map[string]any{
			"type":     "hysteria2",
			"tag":      name,
			"server":   serverIP,
			"password": pass,
			"tls":      sbTLS(tlsSNI, b64Pin, []string{"h3"}),
		}
		if jumpPorts != "" {
			sbHy2["server_ports"] = config.FormatSingboxPortRanges(jumpPorts)
			sbHy2["hop_interval"] = config.DefaultHY2HopInterval
		} else {
			sbHy2["server_port"] = p
		}
		if cfg.HY2Obfs != "" {
			sbHy2["obfs"] = map[string]any{"type": "salamander", "password": cfg.HY2Obfs}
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "tuic"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
			{"password", pass},
			{"alpn", []string{"h3"}},
			{"sni", tlsSNI},
			{"congestion-controller", "bbr"},
			clashTLSKV(hexPin),
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":               "tuic",
			"tag":                name,
			"server":             serverIP,
			"server_port":        p,
			"uuid":               cfg.UUID,
			"password":           pass,
			"congestion_control": "bbr",
			"tls":                sbTLS(tlsSNI, b64Pin, []string{"h3"}),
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "anytls"},
			{"server", serverIP},
			{"port", p},
			{"password", pass},
			{"client-fingerprint", "chrome"},
			{"sni", tlsSNI},
			clashTLSKV(hexPin),
			{"udp", true},
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "anytls",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"password":    pass,
			"tls":         sbTLS(tlsSNI, b64Pin, nil),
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
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "anytls",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"password":    pass,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": cfg.RealitySNI,
				"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality":     map[string]any{"enabled": true, "public_key": sbKeys.PublicKey, "short_id": sbKeys.ShortID},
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "ss"},
			{"server", serverIP},
			{"port", p},
			{"cipher", "2022-blake3-aes-128-gcm"},
			{"password", sbKeys.SS2022Key},
			{"udp", true},
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "shadowsocks",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"method":      "2022-blake3-aes-128-gcm",
			"password":    sbKeys.SS2022Key,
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "socks5"},
			{"server", serverIP},
			{"port", p},
			{"username", user},
			{"password", pass},
			{"udp", true},
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "socks",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"username":    user,
			"password":    pass,
		})
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoVMST]; p > 0 {
		name := prefix + "vmess-ws-tls"
		path := "/" + cfg.UUID + "-vms"
		vmObj := map[string]any{
			"v":             "2",
			"ps":            name,
			"add":           serverIP,
			"port":          fmt.Sprintf("%d", p),
			"id":            cfg.UUID,
			"aid":           "0",
			"scy":           "auto",
			"net":           "ws",
			"type":          "none",
			"path":          path,
			"tls":           "tls",
			"sni":           tlsSNI,
			"allowInsecure": 1,
		}
		vmJSON, _ := json.Marshal(vmObj)
		link := "vmess://" + base64.StdEncoding.EncodeToString(vmJSON)
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "vmess"},
			{"server", serverIP},
			{"port", p},
			{"uuid", cfg.UUID},
			{"alterId", 0},
			{"cipher", "auto"},
			{"udp", true},
			{"tls", true},
			{"servername", tlsSNI},
			clashTLSKV(hexPin),
			{"network", "ws"},
			{"ws-opts", yamlObject{{"path", path}}},
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "vmess",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"uuid":        cfg.UUID,
			"security":    "auto",
			"tls":         sbTLS(tlsSNI, b64Pin, nil),
			"transport":   map[string]any{"type": "ws", "path": path},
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "trojan"},
			{"server", serverIP},
			{"port", p},
			{"password", pass},
			{"sni", tlsSNI},
			clashTLSKV(hexPin),
			{"udp", true},
		})
		clashNames = append(clashNames, name)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "trojan",
			"tag":         name,
			"server":      serverIP,
			"server_port": p,
			"password":    pass,
			"tls":         sbTLS(tlsSNI, b64Pin, nil),
		})
		sbTags = append(sbTags, name)
	}

	if p := cfg.Ports[config.ProtoSTPT]; p > 0 && sbKeys != nil && sbKeys.SS2022Key != "" {
		name := prefix + "ss2022-shadowtls"
		stPass := cred(cfg.Passwords, config.ProtoSTPT, cfg.UUID)
		auth := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + sbKeys.SS2022Key))
		pluginOpts, _ := json.Marshal(map[string]string{
			"host":     cfg.RealitySNI,
			"password": stPass,
			"version":  "3",
		})
		link := fmt.Sprintf("ss://%s@%s:%d?shadow-tls=%s#%s",
			auth, host, p, url.QueryEscape(base64.StdEncoding.EncodeToString(pluginOpts)), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "ss"},
			{"server", serverIP},
			{"port", p},
			{"cipher", "2022-blake3-aes-128-gcm"},
			{"password", sbKeys.SS2022Key},
			{"plugin", "shadow-tls"},
			{"plugin-opts", yamlObject{
				{"host", cfg.RealitySNI},
				{"password", stPass},
				{"version", 3},
			}},
		})
		clashNames = append(clashNames, name)
		stOutTag := name + "-st"
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "shadowtls",
			"tag":         stOutTag,
			"server":      serverIP,
			"server_port": p,
			"version":     3,
			"password":    stPass,
			"tls":         map[string]any{"enabled": true, "server_name": cfg.RealitySNI},
		}, map[string]any{
			"type":     "shadowsocks",
			"tag":      name,
			"method":   "2022-blake3-aes-128-gcm",
			"password": sbKeys.SS2022Key,
			"detour":   stOutTag,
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
		clashProxies = append(clashProxies, yamlObject{
			{"name", name},
			{"type", "http"},
			{"server", serverIP},
			{"port", p},
			{"username", user},
			{"password", pass},
			{"tls", true},
			{"skip-cert-verify", true},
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

		clashYAML := buildClashYAML(clashProxies, clashNames)
		if err := writePrivateFile(filepath.Join(subTokenDir, "clash.yaml"), []byte(clashYAML)); err != nil {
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

func buildSingboxClientJSON(outbounds []map[string]any, tags []string) ([]byte, error) {
	allOuts := make([]any, 0, len(outbounds)+3)
	if len(tags) > 0 {
		allOuts = append(allOuts, map[string]any{
			"type":      "selector",
			"tag":       "proxy",
			"outbounds": append([]string{"auto"}, tags...),
			"default":   "auto",
		}, map[string]any{
			"type":         "urltest",
			"tag":          "auto",
			"outbounds":    tags,
			"url":          "https://www.gstatic.com/generate_204",
			"interval":     "10m",
			"tolerance":    30,
			"idle_timeout": "30m",
		})
	}
	for _, ob := range outbounds {
		allOuts = append(allOuts, ob)
	}
	allOuts = append(allOuts, map[string]any{"type": "direct", "tag": "direct"})

	finalTag := "direct"
	if len(tags) > 0 {
		finalTag = "proxy"
	}

	remoteDNS := map[string]any{
		"tag":    "dns-remote",
		"type":   "https",
		"server": "1.1.1.1",
	}
	if finalTag != "direct" {
		remoteDNS["detour"] = finalTag
	}

	httpClient := map[string]any{
		"tag": "http-client",
	}
	if finalTag != "direct" {
		httpClient["detour"] = finalTag
	}

	doc := map[string]any{
		"log":          map[string]any{"level": "info", "timestamp": true},
		"http_clients": []map[string]any{httpClient},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"tag":    "dns-direct",
					"type":   "https",
					"server": "223.5.5.5",
				},
				remoteDNS,
			},
			"rules": []map[string]any{
				{"domain_suffix": aiProxyDomainSuffixes, "server": "dns-remote"},
				{"domain": aiProxyExactDomains, "server": "dns-remote"},
				{"domain": []string{"docs.waveshare.net"}, "server": "dns-direct"},
				{"domain_suffix": []string{"waveshare.net"}, "server": "dns-direct"},
				{"domain_suffix": appleDirectDomainSuffixes, "server": "dns-direct"},
				{"rule_set": []string{"geosite-cn", "geosite-apple"}, "server": "dns-direct"},
			},
			"strategy": "ipv4_only",
			"final":    "dns-remote",
		},
		"inbounds": []map[string]any{
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds": allOuts,
		"route": map[string]any{
			"default_http_client": "http-client",
			"rule_set": []map[string]any{
				{
					"tag":         "geosite-cn",
					"type":        "remote",
					"format":      "binary",
					"url":         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
					"http_client": "http-client",
				},
				{
					"tag":         "geoip-cn",
					"type":        "remote",
					"format":      "binary",
					"url":         "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
					"http_client": "http-client",
				},
				{
					"tag":         "geosite-apple",
					"type":        "remote",
					"format":      "binary",
					"url":         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs",
					"http_client": "http-client",
				},
			},
			"rules": []map[string]any{
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"ip_is_private": true, "outbound": "direct"},
				{"domain_suffix": aiProxyDomainSuffixes, "outbound": finalTag},
				{"domain": aiProxyExactDomains, "outbound": finalTag},
				{"domain": []string{"docs.waveshare.net"}, "outbound": "direct"},
				{"domain_suffix": []string{"waveshare.net"}, "outbound": "direct"},
				{"domain_suffix": appleDirectDomainSuffixes, "outbound": "direct"},
				{"rule_set": []string{"geosite-cn", "geoip-cn", "geosite-apple"}, "outbound": "direct"},
			},
			"default_domain_resolver": "dns-direct",
			"final":                   finalTag,
			"auto_detect_interface":   true,
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func sbTLS(sni, b64Pin string, alpn []string) map[string]any {
	t := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if len(alpn) > 0 {
		t["alpn"] = alpn
	}
	if b64Pin != "" {
		t["certificate_public_key_sha256"] = []string{b64Pin}
	} else {
		t["insecure"] = true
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

func clashTLSKV(hexPin string) yamlKV {
	if hexPin != "" {
		return yamlKV{"fingerprint", hexPin}
	}
	return yamlKV{"skip-cert-verify", true}
}

func appendVLESSEncryption(base yamlObject, encVal string, rest ...yamlKV) yamlObject {
	if encVal != "" && encVal != "none" {
		base = append(base, yamlKV{"encryption", encVal})
	}
	return append(base, rest...)
}

func writePrivateFile(path string, data []byte) error {
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func appendArgoNodes(cfg *config.Config, encVal, prefix string, allLinks, srLinks *[]string, clashProxies *[]yamlObject, clashNames *[]string, sbOutbounds *[]map[string]any, sbTags *[]string) {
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
			*clashProxies = append(*clashProxies, appendVLESSEncryption(yamlObject{
				{"name", name},
				{"type", "vless"},
				{"server", ep},
				{"port", 443},
				{"uuid", cfg.UUID},
			}, encVal,
				yamlKV{"network", "ws"},
				yamlKV{"tls", true},
				yamlKV{"udp", true},
				yamlKV{"servername", argoDomain},
				yamlKV{"client-fingerprint", "chrome"},
				yamlKV{"ws-opts", yamlObject{
					{"path", path},
					{"headers", yamlObject{{"Host", argoDomain}}},
				}},
			))
			*clashNames = append(*clashNames, name)
			*sbOutbounds = append(*sbOutbounds, map[string]any{
				"type":        "vless",
				"tag":         name,
				"server":      ep,
				"server_port": 443,
				"uuid":        cfg.UUID,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": argoDomain,
					"alpn":        []string{"http/1.1"},
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				},
				"transport": map[string]any{
					"type":    "ws",
					"path":    path,
					"headers": map[string]any{"Host": argoDomain},
				},
			})
			*sbTags = append(*sbTags, name)

		case config.ProtoVMPT:
			name := prefix + "argo-vmess-ws" + suffix
			path := "/" + cfg.UUID + "-vm"
			vmObj := map[string]any{
				"v":    "2",
				"ps":   name,
				"add":  ep,
				"port": "443",
				"id":   cfg.UUID,
				"aid":  "0",
				"scy":  "auto",
				"net":  "ws",
				"type": "none",
				"host": argoDomain,
				"path": path,
				"tls":  "tls",
				"sni":  argoDomain,
				"fp":   "chrome",
			}
			vmJSON, _ := json.Marshal(vmObj)
			link := "vmess://" + base64.StdEncoding.EncodeToString(vmJSON)
			*allLinks = append(*allLinks, link)
			*srLinks = append(*srLinks, link)
			*clashProxies = append(*clashProxies, yamlObject{
				{"name", name},
				{"type", "vmess"},
				{"server", ep},
				{"port", 443},
				{"uuid", cfg.UUID},
				{"alterId", 0},
				{"cipher", "auto"},
				{"udp", true},
				{"tls", true},
				{"servername", argoDomain},
				{"client-fingerprint", "chrome"},
				{"network", "ws"},
				{"ws-opts", yamlObject{
					{"path", path},
					{"headers", yamlObject{{"Host", argoDomain}}},
				}},
			})
			*clashNames = append(*clashNames, name)
			*sbOutbounds = append(*sbOutbounds, map[string]any{
				"type":        "vmess",
				"tag":         name,
				"server":      ep,
				"server_port": 443,
				"uuid":        cfg.UUID,
				"security":    "auto",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": argoDomain,
					"alpn":        []string{"http/1.1"},
					"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				},
				"transport": map[string]any{
					"type":    "ws",
					"path":    path,
					"headers": map[string]any{"Host": argoDomain},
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
