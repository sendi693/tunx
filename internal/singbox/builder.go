package singbox

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tunx/internal/config"
)

const hy2InboundTag = "hy2-sb"

type Keys struct {
	PrivateKey string
	PublicKey  string
	ShortID    string
	SS2022Key  string
}

// EnsureKeys generates or loads Reality X25519 keys (pure Go) and Shadowsocks-2022 key.
func EnsureKeys(cfg *config.Config, _ string) (*Keys, error) {
	kdir := filepath.Join(cfg.BaseDir, "sbk")
	if err := os.MkdirAll(kdir, 0o700); err != nil {
		return nil, err
	}
	k := &Keys{
		PrivateKey: readTrim(filepath.Join(kdir, "private_key")),
		PublicKey:  readTrim(filepath.Join(kdir, "public_key")),
		ShortID:    readTrim(filepath.Join(kdir, "short_id")),
		SS2022Key:  readTrim(filepath.Join(cfg.BaseDir, "sskey")),
	}

	if cfg.Ports[config.ProtoARPT] > 0 {
		if k.PrivateKey == "" || k.PublicKey == "" {
			priv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generate sing-box reality X25519 key: %w", err)
			}
			k.PrivateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
			k.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
			if err := config.WriteFileAtomic(filepath.Join(kdir, "private_key"), []byte(k.PrivateKey+"\n"), 0o600); err != nil {
				return nil, fmt.Errorf("persist sing-box private key: %w", err)
			}
			if err := config.WriteFileAtomic(filepath.Join(kdir, "public_key"), []byte(k.PublicKey+"\n"), 0o600); err != nil {
				return nil, fmt.Errorf("persist sing-box public key: %w", err)
			}
		}
		if k.ShortID == "" {
			var sid [4]byte
			if _, err := rand.Read(sid[:]); err != nil {
				return nil, fmt.Errorf("generate sing-box short ID: %w", err)
			}
			k.ShortID = hex.EncodeToString(sid[:])
			if err := config.WriteFileAtomic(filepath.Join(kdir, "short_id"), []byte(k.ShortID+"\n"), 0o600); err != nil {
				return nil, fmt.Errorf("persist sing-box short ID: %w", err)
			}
		}
	}

	if (cfg.Ports[config.ProtoSSPT] > 0 || cfg.Ports[config.ProtoSTPT] > 0) && k.SS2022Key == "" {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("generate ss2022 key: %w", err)
		}
		k.SS2022Key = base64.StdEncoding.EncodeToString(raw[:])
		if err := config.WriteFileAtomic(filepath.Join(cfg.BaseDir, "sskey"), []byte(k.SS2022Key+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist ss2022 key: %w", err)
		}
	}

	return k, nil
}

// BuildConfig constructs a spec-compliant Sing-box configuration.
func BuildConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) *Config {
	inbounds := make([]Inbound, 0)
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)
	passOf := func(k config.ProtoKey) string { return credOrFallback(cfg.Passwords, k, cfg.UUID) }
	userPass := func(k config.ProtoKey) []User {
		return []User{{Username: credOrFallback(cfg.Usernames, k, cfg.UUID), Password: passOf(k)}}
	}
	certTLS := func(alpn ...string) *TLS {
		return &TLS{Enabled: true, ALPN: alpn, CertificatePath: certFile, KeyPath: keyFile}
	}

	anytlsPadding := []string{
		"stop=8", "0=30-30", "1=100-400",
		"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
		"3=9-9,500-1000", "4=500-1000", "5=500-1000", "6=500-1000", "7=500-1000",
	}

	if p := cfg.Ports[config.ProtoVMPT]; p > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVMPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, Inbound{
			Type: "vmess", Tag: "vmess-sb", Listen: listen, ListenPort: p,
			Users:     []User{{UUID: cfg.UUID, AlterID: intPtr(0)}},
			Transport: &Transport{Type: "ws", Path: "/" + cfg.UUID + "-vm"},
		})
	}
	if p := cfg.Ports[config.ProtoHYPT]; p > 0 {
		hy2 := Inbound{
			Type: "hysteria2", Tag: hy2InboundTag, Listen: "::", ListenPort: p,
			Users:                 []User{{Password: passOf(config.ProtoHYPT)}},
			IgnoreClientBandwidth: boolPtr(false),
			TLS:                   certTLS("h3"),
		}
		if cfg.RealitySNI != "" {
			hy2.Masquerade = "https://" + cfg.RealitySNI
		}
		if cfg.HY2Obfs != "" {
			hy2.Obfs = &Obfs{Type: "salamander", Password: cfg.HY2Obfs}
		}
		inbounds = append(inbounds, hy2)
	}
	if p := cfg.Ports[config.ProtoTUPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "tuic", Tag: "tuic5-sb", Listen: "::", ListenPort: p,
			Users:             []User{{UUID: cfg.UUID, Password: passOf(config.ProtoTUPT)}},
			CongestionControl: "bbr",
			TLS:               certTLS("h3"),
		})
	}
	if p := cfg.Ports[config.ProtoANPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "anytls", Tag: "anytls-sb", Listen: "::", ListenPort: p,
			Users:         []User{{Password: passOf(config.ProtoANPT)}},
			PaddingScheme: anytlsPadding,
			TLS:           certTLS(),
		})
	}
	if p := cfg.Ports[config.ProtoARPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "anytls", Tag: "anyreality-sb", Listen: "::", ListenPort: p,
			Users:         []User{{Password: passOf(config.ProtoARPT)}},
			PaddingScheme: anytlsPadding,
			TLS: &TLS{
				Enabled: true, ServerName: cfg.RealitySNI,
				Reality: &Reality{
					Enabled:    true,
					Handshake:  &Handshake{Server: cfg.RealitySNI, ServerPort: 443},
					PrivateKey: keys.PrivateKey,
					ShortID:    []string{keys.ShortID},
				},
			},
		})
	}
	if p := cfg.Ports[config.ProtoNVPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "naive", Tag: "naive-sb", Listen: "::", ListenPort: p,
			Users: userPass(config.ProtoNVPT), TLS: certTLS(),
		})
	}
	if p := cfg.Ports[config.ProtoSSPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "shadowsocks", Tag: "ss-2022", Listen: "::", ListenPort: p,
			Method: "2022-blake3-aes-128-gcm", Password: keys.SS2022Key,
		})
	}
	if p := cfg.Ports[config.ProtoSOPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "socks", Tag: "socks-sb", Listen: "::", ListenPort: p,
			Users: userPass(config.ProtoSOPT),
		})
	}
	if p := cfg.Ports[config.ProtoVMST]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "vmess", Tag: "vmess-tls-sb", Listen: "::", ListenPort: p,
			Users:     []User{{UUID: cfg.UUID, AlterID: intPtr(0)}},
			Transport: &Transport{Type: "ws", Path: "/" + cfg.UUID + "-vms"},
			TLS:       certTLS(),
		})
	}
	if p := cfg.Ports[config.ProtoTRPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "trojan", Tag: "trojan-sb", Listen: "::", ListenPort: p,
			Users: []User{{Password: passOf(config.ProtoTRPT)}},
			TLS:   certTLS(),
		})
	}
	if p := cfg.Ports[config.ProtoSTPT]; p > 0 {
		ssTag := "ss-2022"
		if cfg.Ports[config.ProtoSSPT] == 0 {
			ssTag = "ss-2022-st"
			inbounds = append(inbounds, Inbound{
				Type: "shadowsocks", Tag: ssTag,
				Method: "2022-blake3-aes-128-gcm", Password: keys.SS2022Key,
			})
		}
		inbounds = append(inbounds, Inbound{
			Type: "shadowtls", Tag: "shadowtls-sb", Listen: "::", ListenPort: p,
			Version: 3, Users: []User{{Password: passOf(config.ProtoSTPT)}},
			Handshake:  &Handshake{Server: cfg.RealitySNI, ServerPort: 443},
			StrictMode: true, Detour: ssTag,
		})
	}
	if p := cfg.Ports[config.ProtoMXPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "mixed", Tag: "mixed-sb", Listen: "::", ListenPort: p,
			Users: userPass(config.ProtoMXPT),
		})
	}
	if p := cfg.Ports[config.ProtoHTPT]; p > 0 {
		inbounds = append(inbounds, Inbound{
			Type: "http", Tag: "http-sb", Listen: "::", ListenPort: p,
			Users: userPass(config.ProtoHTPT), TLS: certTLS(),
		})
	}

	rules := []Rule{
		{Action: "sniff", Inbound: []string{hy2InboundTag}, Invert: true},
		{Action: "resolve", Strategy: cfg.WarpPolicy.SingboxStrat},
		{IPCIDR: []string{"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"}, Action: "reject"},
	}
	if cfg.HY2BlockPrivate && cfg.Ports[config.ProtoHYPT] > 0 {
		rules = append(rules, Rule{
			Inbound: []string{hy2InboundTag},
			IPCIDR: []string{
				"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
				"169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
			},
			Action: "reject",
		})
	}

	doc := &Config{
		Log:       &Log{Disabled: false, Level: "info", Timestamp: true},
		DNS:       &DNS{Servers: []DNSServer{{Type: "local", Tag: "local"}}},
		Inbounds:  inbounds,
		Outbounds: []Outbound{{Type: "direct", Tag: "direct"}},
		Route:     &Route{Rules: rules, Final: "direct"},
	}

	if cfg.WarpPolicy.SingboxEnabled && cfg.WarpPriv != "" {
		doc.Endpoints = []Endpoint{{
			Type: "wireguard", Tag: "warp-out",
			Address:    []string{"172.16.0.2/32", cfg.WarpV6 + "/128"},
			PrivateKey: cfg.WarpPriv,
			Peers: []WireGuardPeer{{
				Address: "engage.cloudflareclient.com", Port: 2408,
				PublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
				AllowedIPs: []string{"0.0.0.0/0", "::/0"},
				Reserved:   cfg.WarpRes,
			}},
		}}
		doc.Route.Rules = append(doc.Route.Rules, Rule{
			IPCIDR: cfg.WarpPolicy.SingboxIPs, Outbound: "warp-out",
		})
	}

	return doc
}

// WriteConfig serializes sb.json cleanly with indentation.
func WriteConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) (string, error) {
	data, err := json.MarshalIndent(BuildConfig(cfg, keys, certFile, keyFile), "", "  ")
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(cfg.BaseDir, "sb.json")
	return outPath, config.WriteFileAtomic(outPath, append(data, '\n'), 0o600)
}

func credOrFallback(m map[config.ProtoKey]string, k config.ProtoKey, fallback string) string {
	if v := m[k]; v != "" {
		return v
	}
	return fallback
}

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
