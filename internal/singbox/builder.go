package singbox

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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

// EnsureKeys generates or loads Reality keys and Shadowsocks-2022 key.
func EnsureKeys(cfg *config.Config, sbBin string) (*Keys, error) {
	kdir := filepath.Join(cfg.BaseDir, "sbk")
	if err := os.MkdirAll(kdir, 0o755); err != nil {
		return nil, err
	}
	k := &Keys{
		PrivateKey: readTrim(filepath.Join(kdir, "private_key")),
		PublicKey:  readTrim(filepath.Join(kdir, "public_key")),
		ShortID:    readTrim(filepath.Join(kdir, "short_id")),
		SS2022Key:  readTrim(filepath.Join(cfg.BaseDir, "sskey")),
	}

	if cfg.Ports[config.ProtoARPT] > 0 && k.PrivateKey == "" {
		out, err := exec.Command(sbBin, "generate", "reality-keypair").Output()
		if err != nil {
			return nil, fmt.Errorf("sing-box generate reality-keypair: %w", err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			key, val := strings.TrimSpace(parts[0]), strings.Trim(strings.TrimSpace(parts[1]), `"`)
			if strings.Contains(key, "PrivateKey") {
				k.PrivateKey = val
			} else if strings.Contains(key, "PublicKey") {
				k.PublicKey = val
			}
		}
		var sid [4]byte
		_, _ = rand.Read(sid[:])
		k.ShortID = hex.EncodeToString(sid[:])
		_ = os.WriteFile(filepath.Join(kdir, "private_key"), []byte(k.PrivateKey+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(kdir, "public_key"), []byte(k.PublicKey+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(kdir, "short_id"), []byte(k.ShortID+"\n"), 0o644)
	}

	if (cfg.Ports[config.ProtoSSPT] > 0 || cfg.Ports[config.ProtoSTPT] > 0) && k.SS2022Key == "" {
		var raw [16]byte
		_, _ = rand.Read(raw[:])
		k.SS2022Key = base64.StdEncoding.EncodeToString(raw[:])
		_ = os.WriteFile(filepath.Join(cfg.BaseDir, "sskey"), []byte(k.SS2022Key+"\n"), 0o600)
	}

	return k, nil
}

// BuildConfig constructs a spec-compliant Sing-box configuration.
func BuildConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) map[string]any {
	inbounds := []any{}
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)

	if port := cfg.Ports[config.ProtoVMPT]; port > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVMPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "vmess",
			"tag":         "vmess-sb",
			"listen":      listen,
			"listen_port": port,
			"users": []map[string]any{
				{"uuid": cfg.UUID, "alterId": 0},
			},
			"transport": map[string]any{
				"type": "ws",
				"path": "/" + cfg.UUID + "-vm",
			},
		})
	}

	if port := cfg.Ports[config.ProtoHYPT]; port > 0 {
		hy2 := map[string]any{
			"type":                    "hysteria2",
			"tag":                     hy2_inbound_tag,
			"listen":                  "::",
			"listen_port":             port,
			"users":                   []map[string]any{{"password": credOrFallback(cfg.Passwords, config.ProtoHYPT, cfg.UUID)}},
			"ignore_client_bandwidth": false,
			"tls": map[string]any{
				"enabled":          true,
				"alpn":             []string{"h3"},
				"certificate_path": certFile,
				"key_path":         keyFile,
			},
		}
		if cfg.RealitySNI != "" {
			hy2["masquerade"] = "https://" + cfg.RealitySNI
		}
		if cfg.HY2Obfs != "" {
			hy2["obfs"] = map[string]any{
				"type":     "salamander",
				"password": cfg.HY2Obfs,
			}
		}
		inbounds = append(inbounds, hy2)
	}

	if port := cfg.Ports[config.ProtoTUPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":               "tuic",
			"tag":                "tuic5-sb",
			"listen":             "::",
			"listen_port":        port,
			"users":              []map[string]any{{"uuid": cfg.UUID, "password": credOrFallback(cfg.Passwords, config.ProtoTUPT, cfg.UUID)}},
			"congestion_control": "bbr",
			"tls": map[string]any{
				"enabled":          true,
				"alpn":             []string{"h3"},
				"certificate_path": certFile,
				"key_path":         keyFile,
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
		inbounds = append(inbounds, map[string]any{
			"type":           "anytls",
			"tag":            "anytls-sb",
			"listen":         "::",
			"listen_port":    port,
			"users":          []map[string]any{{"password": credOrFallback(cfg.Passwords, config.ProtoANPT, cfg.UUID)}},
			"padding_scheme": anytlsPadding,
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": certFile,
				"key_path":         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoARPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":           "anytls",
			"tag":            "anyreality-sb",
			"listen":         "::",
			"listen_port":    port,
			"users":          []map[string]any{{"password": credOrFallback(cfg.Passwords, config.ProtoARPT, cfg.UUID)}},
			"padding_scheme": anytlsPadding,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": cfg.RealitySNI,
				"reality": map[string]any{
					"enabled": true,
					"handshake": map[string]any{
						"server":      cfg.RealitySNI,
						"server_port": 443,
					},
					"private_key": keys.PrivateKey,
					"short_id":    []string{keys.ShortID},
				},
			},
		})
	}

	if port := cfg.Ports[config.ProtoNVPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "naive",
			"tag":         "naive-sb",
			"listen":      "::",
			"listen_port": port,
			"users":       []map[string]any{{"username": credOrFallback(cfg.Usernames, config.ProtoNVPT, cfg.UUID), "password": credOrFallback(cfg.Passwords, config.ProtoNVPT, cfg.UUID)}},
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": certFile,
				"key_path":         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoSSPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "shadowsocks",
			"tag":         "ss-2022",
			"listen":      "::",
			"listen_port": port,
			"method":      "2022-blake3-aes-128-gcm",
			"password":    keys.SS2022Key,
		})
	}

	if port := cfg.Ports[config.ProtoSOPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "socks",
			"tag":         "socks-sb",
			"listen":      "::",
			"listen_port": port,
			"users":       []map[string]any{{"username": credOrFallback(cfg.Usernames, config.ProtoSOPT, cfg.UUID), "password": credOrFallback(cfg.Passwords, config.ProtoSOPT, cfg.UUID)}},
		})
	}

	if port := cfg.Ports[config.ProtoVMST]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "vmess",
			"tag":         "vmess-tls-sb",
			"listen":      "::",
			"listen_port": port,
			"users": []map[string]any{
				{"uuid": cfg.UUID, "alterId": 0},
			},
			"transport": map[string]any{
				"type": "ws",
				"path": "/" + cfg.UUID + "-vms",
			},
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": certFile,
				"key_path":         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoTRPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "trojan",
			"tag":         "trojan-sb",
			"listen":      "::",
			"listen_port": port,
			"users":       []map[string]any{{"password": credOrFallback(cfg.Passwords, config.ProtoTRPT, cfg.UUID)}},
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": certFile,
				"key_path":         keyFile,
			},
		})
	}

	if port := cfg.Ports[config.ProtoSTPT]; port > 0 {
		ssTag := "ss-2022"
		if cfg.Ports[config.ProtoSSPT] == 0 {
			ssTag = "ss-2022-st"
			inbounds = append(inbounds, map[string]any{
				"type":     "shadowsocks",
				"tag":      ssTag,
				"method":   "2022-blake3-aes-128-gcm",
				"password": keys.SS2022Key,
			})
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "shadowtls",
			"tag":         "shadowtls-sb",
			"listen":      "::",
			"listen_port": port,
			"version":     3,
			"users":       []map[string]any{{"password": credOrFallback(cfg.Passwords, config.ProtoSTPT, cfg.UUID)}},
			"handshake": map[string]any{
				"server":      cfg.RealitySNI,
				"server_port": 443,
			},
			"strict_mode": true,
			"detour":      ssTag,
		})
	}

	if port := cfg.Ports[config.ProtoMXPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         "mixed-sb",
			"listen":      "::",
			"listen_port": port,
			"users":       []map[string]any{{"username": credOrFallback(cfg.Usernames, config.ProtoMXPT, cfg.UUID), "password": credOrFallback(cfg.Passwords, config.ProtoMXPT, cfg.UUID)}},
		})
	}

	if port := cfg.Ports[config.ProtoHTPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"type":        "http",
			"tag":         "http-sb",
			"listen":      "::",
			"listen_port": port,
			"users":       []map[string]any{{"username": credOrFallback(cfg.Usernames, config.ProtoHTPT, cfg.UUID), "password": credOrFallback(cfg.Passwords, config.ProtoHTPT, cfg.UUID)}},
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": certFile,
				"key_path":         keyFile,
			},
		})
	}

	rules := []any{
		map[string]any{"action": "sniff", "inbound": []string{hy2_inbound_tag}, "invert": true},
		map[string]any{"action": "resolve", "strategy": cfg.WarpPolicy.SingboxStrat},
		map[string]any{
			"ip_cidr": []string{"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"},
			"action":  "reject",
		},
	}
	if cfg.Hy2_block_private && cfg.Ports[config.ProtoHYPT] > 0 {
		rules = append(rules, map[string]any{
			"inbound": []string{hy2_inbound_tag},
			"ip_cidr": []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
				"169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"},
			"action": "reject",
		})
	}

	doc := map[string]any{
		"log": map[string]any{
			"disabled":  false,
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "local", "tag": "local"},
			},
		},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": rules,
			"final": "direct",
		},
	}

	if cfg.WarpPolicy.SingboxEnabled && cfg.WarpPriv != "" {
		doc["endpoints"] = []any{
			map[string]any{
				"type":        "wireguard",
				"tag":         "warp-out",
				"address":     []string{"172.16.0.2/32", cfg.WarpV6 + "/128"},
				"private_key": cfg.WarpPriv,
				"peers": []map[string]any{
					{
						"address":     "engage.cloudflareclient.com",
						"port":        2408,
						"public_key":  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
						"allowed_ips": []string{"0.0.0.0/0", "::/0"},
						"reserved":    cfg.WarpRes,
					},
				},
			},
		}
		rules = append(rules, map[string]any{
			"ip_cidr":  cfg.WarpPolicy.SingboxIPs,
			"outbound": "warp-out",
		})
		doc["route"] = map[string]any{
			"rules": rules,
			"final": "direct",
		}
	}

	return doc
}

// WriteConfig serializes sb.json cleanly with indentation.
func WriteConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) (string, error) {
	doc := BuildConfig(cfg, keys, certFile, keyFile)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(cfg.BaseDir, "sb.json")
	if err := os.Chmod(outPath, 0o600); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if err := os.WriteFile(outPath, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

func credOrFallback(m map[config.ProtoKey]string, k config.ProtoKey, fallback string) string {
	if v := m[k]; v != "" {
		return v
	}
	return fallback
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
