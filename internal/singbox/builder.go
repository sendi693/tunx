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

const hy2_inbound_tag = "hy2-sb"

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

	if (cfg.Ports[config.ProtoSSPT] > 0 || cfg.Ports[config.ProtoSTPT] > 0) &&
		k.SS2022Key == "" {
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
func BuildConfig(
	cfg *config.Config,
	keys *Keys,
	certFile, keyFile string,
) *Config {
	inbounds := make([]Inbound, 0)
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)

	if port := cfg.Ports[config.ProtoVMPT]; port > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVMPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, Inbound{
			Type:       "vmess",
			Tag:        "vmess-sb",
			Listen:     listen,
			ListenPort: port,
			Users: []User{
				{UUID: cfg.UUID, AlterID: intPtr(0)},
			},
			Transport: &Transport{
				Type: "ws",
				Path: "/" + cfg.UUID + "-vm",
			},
		})
	}

	if port := cfg.Ports[config.ProtoHYPT]; port > 0 {
		hy2 := Inbound{
			Type:       "hysteria2",
			Tag:        hy2_inbound_tag,
			Listen:     "::",
			ListenPort: port,
			Users: []User{
				{
					Password: credOrFallback(
						cfg.Passwords,
						config.ProtoHYPT,
						cfg.UUID,
					),
				},
			},
			IgnoreClientBandwidth: boolPtr(false),
			TLS: &TLS{
				Enabled:         true,
				ALPN:            []string{"h3"},
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		}
		if cfg.RealitySNI != "" {
			hy2.Masquerade = "https://" + cfg.RealitySNI
		}
		if cfg.HY2Obfs != "" {
			hy2.Obfs = &Obfs{
				Type:     "salamander",
				Password: cfg.HY2Obfs,
			}
		}
		inbounds = append(inbounds, hy2)
	}

	if port := cfg.Ports[config.ProtoTUPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "tuic",
			Tag:        "tuic5-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{
				{
					UUID: cfg.UUID,
					Password: credOrFallback(
						cfg.Passwords,
						config.ProtoTUPT,
						cfg.UUID,
					),
				},
			},
			CongestionControl: "bbr",
			TLS: &TLS{
				Enabled:         true,
				ALPN:            []string{"h3"},
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		})
	}

	anytlsPadding := []string{
		"stop=8",
		"0=30-30",
		"1=100-400",
		"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
		"3=9-9,500-1000",
		"4=500-1000",
		"5=500-1000",
		"6=500-1000",
		"7=500-1000",
	}

	if port := cfg.Ports[config.ProtoANPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "anytls",
			Tag:        "anytls-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{
				{
					Password: credOrFallback(
						cfg.Passwords,
						config.ProtoANPT,
						cfg.UUID,
					),
				},
			},
			PaddingScheme: anytlsPadding,
			TLS: &TLS{
				Enabled:         true,
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoARPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "anytls",
			Tag:        "anyreality-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{
				{
					Password: credOrFallback(
						cfg.Passwords,
						config.ProtoARPT,
						cfg.UUID,
					),
				},
			},
			PaddingScheme: anytlsPadding,
			TLS: &TLS{
				Enabled:    true,
				ServerName: cfg.RealitySNI,
				Reality: &Reality{
					Enabled: true,
					Handshake: &Handshake{
						Server:     cfg.RealitySNI,
						ServerPort: 443,
					},
					PrivateKey: keys.PrivateKey,
					ShortID:    []string{keys.ShortID},
				},
			},
		})
	}

	if port := cfg.Ports[config.ProtoNVPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "naive",
			Tag:        "naive-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{{
				Username: credOrFallback(
					cfg.Usernames,
					config.ProtoNVPT,
					cfg.UUID,
				),
				Password: credOrFallback(
					cfg.Passwords,
					config.ProtoNVPT,
					cfg.UUID,
				),
			}},
			TLS: &TLS{
				Enabled:         true,
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoSSPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "shadowsocks",
			Tag:        "ss-2022",
			Listen:     "::",
			ListenPort: port,
			Method:     "2022-blake3-aes-128-gcm",
			Password:   keys.SS2022Key,
		})
	}

	if port := cfg.Ports[config.ProtoSOPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "socks",
			Tag:        "socks-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{{
				Username: credOrFallback(
					cfg.Usernames,
					config.ProtoSOPT,
					cfg.UUID,
				),
				Password: credOrFallback(
					cfg.Passwords,
					config.ProtoSOPT,
					cfg.UUID,
				),
			}},
		})
	}

	if port := cfg.Ports[config.ProtoVMST]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "vmess",
			Tag:        "vmess-tls-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{
				{UUID: cfg.UUID, AlterID: intPtr(0)},
			},
			Transport: &Transport{
				Type: "ws",
				Path: "/" + cfg.UUID + "-vms",
			},
			TLS: &TLS{
				Enabled:         true,
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoTRPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "trojan",
			Tag:        "trojan-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{
				{
					Password: credOrFallback(
						cfg.Passwords,
						config.ProtoTRPT,
						cfg.UUID,
					),
				},
			},
			TLS: &TLS{
				Enabled:         true,
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoSTPT]; port > 0 {
		ssTag := "ss-2022"
		if cfg.Ports[config.ProtoSSPT] == 0 {
			ssTag = "ss-2022-st"
			inbounds = append(inbounds, Inbound{
				Type:     "shadowsocks",
				Tag:      ssTag,
				Method:   "2022-blake3-aes-128-gcm",
				Password: keys.SS2022Key,
			})
		}
		inbounds = append(inbounds, Inbound{
			Type:       "shadowtls",
			Tag:        "shadowtls-sb",
			Listen:     "::",
			ListenPort: port,
			Version:    3,
			Users: []User{
				{
					Password: credOrFallback(
						cfg.Passwords,
						config.ProtoSTPT,
						cfg.UUID,
					),
				},
			},
			Handshake: &Handshake{
				Server:     cfg.RealitySNI,
				ServerPort: 443,
			},
			StrictMode: true,
			Detour:     ssTag,
		})
	}

	if port := cfg.Ports[config.ProtoMXPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "mixed",
			Tag:        "mixed-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{{
				Username: credOrFallback(
					cfg.Usernames,
					config.ProtoMXPT,
					cfg.UUID,
				),
				Password: credOrFallback(
					cfg.Passwords,
					config.ProtoMXPT,
					cfg.UUID,
				),
			}},
		})
	}

	if port := cfg.Ports[config.ProtoHTPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Type:       "http",
			Tag:        "http-sb",
			Listen:     "::",
			ListenPort: port,
			Users: []User{{
				Username: credOrFallback(
					cfg.Usernames,
					config.ProtoHTPT,
					cfg.UUID,
				),
				Password: credOrFallback(
					cfg.Passwords,
					config.ProtoHTPT,
					cfg.UUID,
				),
			}},
			TLS: &TLS{
				Enabled:         true,
				CertificatePath: certFile,
				KeyPath:         keyFile,
			},
		})
	}

	rules := []Rule{
		{Action: "sniff", Inbound: []string{hy2_inbound_tag}, Invert: true},
		{Action: "resolve", Strategy: cfg.WarpPolicy.SingboxStrat},
		{
			IPCIDR: []string{
				"127.0.0.0/8",
				"::1/128",
				"169.254.0.0/16",
				"fe80::/10",
			},
			Action: "reject",
		},
	}
	if cfg.Hy2_block_private && cfg.Ports[config.ProtoHYPT] > 0 {
		rules = append(rules, Rule{
			Inbound: []string{hy2_inbound_tag},
			IPCIDR: []string{
				"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
				"169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
			},
			Action: "reject",
		})
	}

	doc := &Config{
		Log: &Log{
			Disabled:  false,
			Level:     "info",
			Timestamp: true,
		},
		DNS: &DNS{
			Servers: []DNSServer{
				{Type: "local", Tag: "local"},
			},
		},
		Inbounds: inbounds,
		Outbounds: []Outbound{
			{Type: "direct", Tag: "direct"},
		},
		Route: &Route{
			Rules: rules,
			Final: "direct",
		},
	}

	if cfg.WarpPolicy.SingboxEnabled && cfg.WarpPriv != "" {
		doc.Endpoints = []Endpoint{
			{
				Type:       "wireguard",
				Tag:        "warp-out",
				Address:    []string{"172.16.0.2/32", cfg.WarpV6 + "/128"},
				PrivateKey: cfg.WarpPriv,
				Peers: []WireGuardPeer{
					{
						Address:    "engage.cloudflareclient.com",
						Port:       2408,
						PublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
						AllowedIPs: []string{"0.0.0.0/0", "::/0"},
						Reserved:   cfg.WarpRes,
					},
				},
			},
		}
		doc.Route.Rules = append(doc.Route.Rules, Rule{
			IPCIDR:   cfg.WarpPolicy.SingboxIPs,
			Outbound: "warp-out",
		})
	}

	return doc
}

// WriteConfig serializes sb.json cleanly with indentation.
func WriteConfig(
	cfg *config.Config,
	keys *Keys,
	certFile, keyFile string,
) (string, error) {
	doc := BuildConfig(cfg, keys, certFile, keyFile)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(cfg.BaseDir, "sb.json")
	if err := config.WriteFileAtomic(outPath, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

func credOrFallback(
	m map[config.ProtoKey]string,
	k config.ProtoKey,
	fallback string,
) string {
	if v := m[k]; v != "" {
		return v
	}
	return fallback
}

func intPtr(v int) *int {
	return &v
}

func boolPtr(v bool) *bool {
	return &v
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
