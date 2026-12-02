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
	var clashProxies []string
	var clashNames []string
	var sbOutbounds []map[string]any
	var sbTags []string

	encVal := "none"
	if xrKeys != nil && xrKeys.Encryption != "" {
		encVal = xrKeys.Encryption
	}
	clashEnc := clashEncLine(encVal)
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: vless
    server: %q
    port: %d
    uuid: %q%s
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    packet-encoding: xudp
    servername: %q
    client-fingerprint: chrome
    reality-opts:
      public-key: %q
      short-id: %q
      support-x25519mlkem768: true`, name, serverIP, p, cfg.UUID, clashEnc, cfg.RealitySNI, xrKeys.PublicKey, xrKeys.ShortID))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: vless
    server: %q
    port: %d
    uuid: %q%s
    network: ws
    tls: false
    udp: true
    ws-opts:
      path: %q`, name, serverIP, p, cfg.UUID, clashEnc, path))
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
		clashTLS := "skip-cert-verify: true"
		if hexPin != "" {
			tlsQuery = "pcs=" + hexPin + "&vcn=" + url.QueryEscape(tlsSNI)
			clashTLS = fmt.Sprintf("fingerprint: %q", hexPin)
		}
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=tls&sni=%s&%s&alpn=http/1.1&type=ws&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(tlsSNI), tlsQuery, url.QueryEscape(path), url.PathEscape(name))
		srLink := fmt.Sprintf("vless://%s@%s:%d?encryption=%s&security=tls&sni=%s&allowInsecure=1&alpn=http/1.1&type=ws&path=%s#%s",
			cfg.UUID, host, p, url.QueryEscape(encVal), url.QueryEscape(tlsSNI), url.QueryEscape(path), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, srLink)
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: vless
    server: %q
    port: %d
    uuid: %q%s
    network: ws
    tls: true
    udp: true
    servername: %q
    %s
    ws-opts:
      path: %q`, name, serverIP, p, cfg.UUID, clashEnc, tlsSNI, clashTLS, path))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: vless
    server: %q
    port: %d
    uuid: %q%s
    network: grpc
    tls: true
    udp: true
    servername: %q
    client-fingerprint: chrome
    grpc-opts:
      grpc-service-name: %q
    reality-opts:
      public-key: %q
      short-id: %q
      support-x25519mlkem768: true`, name, serverIP, p, cfg.UUID, clashEnc, cfg.RealitySNI, svc, xrKeys.PublicKey, xrKeys.ShortID))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: trojan
    server: %q
    port: %d
    password: %q
    sni: %q
    client-fingerprint: chrome
    udp: true
    reality-opts:
      public-key: %q
      short-id: %q
      support-x25519mlkem768: true`, name, serverIP, p, pass, cfg.RealitySNI, xrKeys.PublicKey, xrKeys.ShortID))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: vmess
    server: %q
    port: %d
    uuid: %q
    alterId: 0
    cipher: auto
    udp: true
    network: ws
    ws-opts:
      path: %q`, name, serverIP, p, cfg.UUID, path))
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
		clashTLS := "skip-cert-verify: true"
		if hexPin != "" {
			tlsParam = "pinSHA256=" + hexPin
			clashTLS = fmt.Sprintf("fingerprint: %q", hexPin)
		}
		obfsQuery := ""
		clashObfs := ""
		if cfg.HY2Obfs != "" {
			obfsQuery = "&obfs=salamander&obfs-password=" + url.QueryEscape(cfg.HY2Obfs)
			clashObfs = fmt.Sprintf("\n    obfs: salamander\n    obfs-password: %q", cfg.HY2Obfs)
		}
		link := fmt.Sprintf("hysteria2://%s@%s:%d?%s&sni=%s%s%s#%s",
			url.User(pass).String(), host, p, tlsParam, url.QueryEscape(tlsSNI), mport, obfsQuery, url.PathEscape(name))
		srLink := fmt.Sprintf("hysteria2://%s@%s:%d?insecure=1&sni=%s%s%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), mport, obfsQuery, url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, srLink)
		portsLine := ""
		if jumpPorts != "" {
			mihomoPorts := strings.Join(config.FormatDashPortRanges(jumpPorts), ",")
			portsLine = fmt.Sprintf("\n    ports: %q\n    hop-interval: %d", mihomoPorts, config.DefaultHY2HopSeconds)
		}
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: hysteria2
    server: %q
    port: %d%s
    password: %q
    sni: %q%s
    %s`, name, serverIP, p, portsLine, pass, tlsSNI, clashObfs, clashTLS))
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
		clashTLS := "skip-cert-verify: true"
		if hexPin != "" {
			clashTLS = fmt.Sprintf("fingerprint: %q", hexPin)
		}
		link := fmt.Sprintf("tuic://%s@%s:%d?congestion_control=bbr&alpn=h3&sni=%s&allow_insecure=1#%s",
			url.UserPassword(cfg.UUID, pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: tuic
    server: %q
    port: %d
    uuid: %q
    password: %q
    alpn: [h3]
    sni: %q
    congestion-controller: bbr
    %s`, name, serverIP, p, cfg.UUID, pass, tlsSNI, clashTLS))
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
		clashTLS := "skip-cert-verify: true"
		if hexPin != "" {
			clashTLS = fmt.Sprintf("fingerprint: %q", hexPin)
		}
		link := fmt.Sprintf("anytls://%s@%s:%d?insecure=1&sni=%s#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: anytls
    server: %q
    port: %d
    password: %q
    client-fingerprint: chrome
    sni: %q
    %s
    udp: true`, name, serverIP, p, pass, tlsSNI, clashTLS))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: ss
    server: %q
    port: %d
    cipher: 2022-blake3-aes-128-gcm
    password: %q
    udp: true`, name, serverIP, p, sbKeys.SS2022Key))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: socks5
    server: %q
    port: %d
    username: %q
    password: %q
    udp: true`, name, serverIP, p, user, pass))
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
		clashTLS := "skip-cert-verify: true"
		if hexPin != "" {
			clashTLS = fmt.Sprintf("fingerprint: %q", hexPin)
		}
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: vmess
    server: %q
    port: %d
    uuid: %q
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: %q
    %s
    network: ws
    ws-opts:
      path: %q`, name, serverIP, p, cfg.UUID, tlsSNI, clashTLS, path))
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
		clashTLS := "skip-cert-verify: true"
		if hexPin != "" {
			clashTLS = fmt.Sprintf("fingerprint: %q", hexPin)
		}
		link := fmt.Sprintf("trojan://%s@%s:%d?security=tls&sni=%s&allowInsecure=1#%s",
			url.User(pass).String(), host, p, url.QueryEscape(tlsSNI), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: trojan
    server: %q
    port: %d
    password: %q
    sni: %q
    %s
    udp: true`, name, serverIP, p, pass, tlsSNI, clashTLS))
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
		pluginOpts := fmt.Sprintf(`{"host":%q,"password":%q,"version":"3"}`, cfg.RealitySNI, stPass)
		link := fmt.Sprintf("ss://%s@%s:%d?shadow-tls=%s#%s",
			auth, host, p, url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(pluginOpts))), url.PathEscape(name))
		allLinks = append(allLinks, link)
		srLinks = append(srLinks, link)
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: ss
    server: %q
    port: %d
    cipher: 2022-blake3-aes-128-gcm
    password: %q
    plugin: shadow-tls
    plugin-opts:
      host: %q
      password: %q
      version: 3`, name, serverIP, p, sbKeys.SS2022Key, cfg.RealitySNI, stPass))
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
		clashProxies = append(clashProxies, fmt.Sprintf(`  - name: %q
    type: http
    server: %q
    port: %d
    username: %q
    password: %q
    tls: true
    skip-cert-verify: true`, name, serverIP, p, user, pass))
		clashNames = append(clashNames, name)
	}

	appendArgoNodes(cfg, encVal, clashEnc, prefix, &allLinks, &srLinks, &clashProxies, &clashNames, &sbOutbounds, &sbTags)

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

func buildClashYAML(proxies, names []string) string {
	var b strings.Builder
	b.WriteString(`mixed-port: 7890
allow-lan: true
mode: rule
log-level: info
ipv6: false
unified-delay: true

dns:
  enable: true
  listen: 0.0.0.0:1053
  ipv6: false
  prefer-h3: false
  respect-rules: true
  use-system-hosts: false
  cache-algorithm: arc
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "localhost.ptlogin2.qq.com"
    - "localhost.sec.qq.com"
    - "+.in-addr.arpa"
    - "+.ip6.arpa"
    - "time.*.com"
    - "time.*.gov"
    - "pool.ntp.org"
    - "localhost.work.weixin.qq.com"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  nameserver:
    - https://dns.google/dns-query
    - https://1.1.1.1/dns-query
  nameserver-policy:
    "+.cn":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.qq.com":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.taobao.com":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.jd.com":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.bilibili.com":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.baidu.com":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.163.com":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "+.waveshare.net":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query
    "docs.waveshare.net":
      - https://223.5.5.5/dns-query
      - https://doh.pub/dns-query

proxies:
`)
	if len(proxies) == 0 {
		b.WriteString("  []\n")
	} else {
		for _, p := range proxies {
			b.WriteString(p + "\n")
		}
	}
	b.WriteString("\nproxy-groups:\n  - name: 🚀 PROXY\n    type: select\n    proxies:\n      - ⚡ AUTO\n")
	for _, n := range names {
		b.WriteString(fmt.Sprintf("      - %q\n", n))
	}
	b.WriteString("  - name: ⚡ AUTO\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies:\n")
	for _, n := range names {
		b.WriteString(fmt.Sprintf("      - %q\n", n))
	}
	b.WriteString("  - name: 🎯 DIRECT\n    type: select\n    proxies:\n      - DIRECT\n")
	b.WriteString("\nrules:\n  - IP-CIDR,127.0.0.0/8,🎯 DIRECT,no-resolve\n  - IP-CIDR,10.0.0.0/8,🎯 DIRECT,no-resolve\n  - IP-CIDR,172.16.0.0/12,🎯 DIRECT,no-resolve\n  - IP-CIDR,192.168.0.0/16,🎯 DIRECT,no-resolve\n  - IP-CIDR,223.5.5.5/32,🎯 DIRECT,no-resolve\n  - IP-CIDR,119.29.29.29/32,🎯 DIRECT,no-resolve\n  - DOMAIN,dns.alidns.com,🎯 DIRECT\n  - DOMAIN,doh.pub,🎯 DIRECT\n  - DOMAIN,dns.google,🚀 PROXY\n  - IP-CIDR,1.1.1.1/32,🚀 PROXY,no-resolve\n  - IP-CIDR,8.8.8.8/32,🚀 PROXY,no-resolve\n  - IP-CIDR,8.8.4.4/32,🚀 PROXY,no-resolve\n")
	for _, d := range aiProxyDomainSuffixes {
		b.WriteString("  - DOMAIN-SUFFIX," + d + ",🚀 PROXY\n")
	}
	for _, d := range aiProxyExactDomains {
		b.WriteString("  - DOMAIN," + d + ",🚀 PROXY\n")
	}
	b.WriteString("  - DOMAIN-SUFFIX,cn,🎯 DIRECT\n  - DOMAIN-SUFFIX,waveshare.net,🎯 DIRECT\n  - DOMAIN,docs.waveshare.net,🎯 DIRECT\n  - GEOIP,CN,🎯 DIRECT\n  - MATCH,🚀 PROXY\n")
	return b.String()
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
				{"rule_set": "geosite-cn", "server": "dns-direct"},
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
			},
			"rules": []map[string]any{
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"ip_is_private": true, "outbound": "direct"},
				{"domain_suffix": aiProxyDomainSuffixes, "outbound": finalTag},
				{"domain": aiProxyExactDomains, "outbound": finalTag},
				{"domain": []string{"docs.waveshare.net"}, "outbound": "direct"},
				{"domain_suffix": []string{"waveshare.net"}, "outbound": "direct"},
				{"rule_set": []string{"geosite-cn", "geoip-cn"}, "outbound": "direct"},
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

func clashEncLine(encVal string) string {
	if encVal == "" || encVal == "none" {
		return ""
	}
	return fmt.Sprintf("\n    encryption: %q", encVal)
}

func writePrivateFile(path string, data []byte) error {
	if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func appendArgoNodes(cfg *config.Config, encVal, clashEnc, prefix string, allLinks, srLinks, clashProxies, clashNames *[]string, sbOutbounds *[]map[string]any, sbTags *[]string) {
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
			*clashProxies = append(*clashProxies, fmt.Sprintf(`  - name: %q
    type: vless
    server: %q
    port: 443
    uuid: %q%s
    network: ws
    tls: true
    udp: true
    servername: %q
    client-fingerprint: chrome
    ws-opts:
      path: %q
      headers:
        Host: %q`, name, ep, cfg.UUID, clashEnc, argoDomain, path, argoDomain))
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
			*clashProxies = append(*clashProxies, fmt.Sprintf(`  - name: %q
    type: vmess
    server: %q
    port: 443
    uuid: %q
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: %q
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: %q
      headers:
        Host: %q`, name, ep, cfg.UUID, argoDomain, path, argoDomain))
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
