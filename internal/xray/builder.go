package xray

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"tunx/internal/config"
)

type Keys struct {
	PrivateKey string
	PublicKey  string
	ShortID    string
	Decryption string
	Encryption string
}

// EnsureKeys generates or loads X25519 Reality keys and VLESS encryption keys via xray binary.
func EnsureKeys(cfg *config.Config, xrayBin string) (*Keys, error) {
	kdir := filepath.Join(cfg.BaseDir, "xrk")
	if err := os.MkdirAll(kdir, 0o755); err != nil {
		return nil, err
	}
	k := &Keys{
		PrivateKey: readTrim(filepath.Join(kdir, "private_key")),
		PublicKey:  readTrim(filepath.Join(kdir, "public_key")),
		ShortID:    readTrim(filepath.Join(kdir, "short_id")),
		Decryption: readTrim(filepath.Join(kdir, "dekey")),
		Encryption: readTrim(filepath.Join(kdir, "enkey")),
	}

	need_reality := cfg.Ports[config.ProtoVLPT] > 0 || cfg.Ports[config.ProtoXHPT] > 0 ||
		cfg.Ports[config.ProtoVGRT] > 0 || cfg.Ports[config.ProtoTRRP] > 0
	if need_reality && (k.PrivateKey == "" || k.PublicKey == "") {
		out, err := exec.Command(xrayBin, "x25519").Output()
		if err != nil {
			return nil, fmt.Errorf("xray x25519: %w", err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			key, val := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			switch {
			case strings.Contains(key, "PrivateKey"):
				k.PrivateKey = val
			case strings.Contains(key, "Password"), strings.Contains(key, "PublicKey"):
				k.PublicKey = val
			}
		}
		if k.PrivateKey == "" || k.PublicKey == "" {
			return nil, fmt.Errorf("xray x25519 output is missing a key")
		}
		if err := os.WriteFile(filepath.Join(kdir, "private_key"), []byte(k.PrivateKey+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist Reality private key: %w", err)
		}
		if err := os.WriteFile(filepath.Join(kdir, "public_key"), []byte(k.PublicKey+"\n"), 0o644); err != nil {
			return nil, fmt.Errorf("persist Reality public key: %w", err)
		}
	}
	if need_reality && !valid_short_id(k.ShortID) {
		short_id, err := generate_short_id()
		if err != nil {
			return nil, err
		}
		k.ShortID = short_id
		if err := os.WriteFile(filepath.Join(kdir, "short_id"), []byte(k.ShortID+"\n"), 0o644); err != nil {
			return nil, fmt.Errorf("persist Reality short ID: %w", err)
		}
	}

	needEnc := cfg.VLESSEnc && (cfg.Ports[config.ProtoVLPT] > 0 || cfg.Ports[config.ProtoXHPT] > 0 ||
		cfg.Ports[config.ProtoVXPT] > 0 || cfg.Ports[config.ProtoVWPT] > 0 ||
		cfg.Ports[config.ProtoVWST] > 0 || cfg.Ports[config.ProtoVGRT] > 0 || cfg.Ports[config.ProtoVHPT] > 0)
	if !cfg.VLESSEnc {
		k.Decryption = "none"
		k.Encryption = "none"
	} else if needEnc && (k.Decryption == "" || k.Encryption == "" || k.Decryption == "none" || k.Encryption == "none") {
		out, err := exec.Command(xrayBin, "vlessenc").Output()
		if err != nil {
			return nil, fmt.Errorf("xray vlessenc: %w", err)
		}
		k.Decryption = ""
		k.Encryption = ""
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, `"decryption":`) {
				k.Decryption = extractJSONStringVal(trimmed)
			} else if strings.HasPrefix(trimmed, `"encryption":`) {
				k.Encryption = extractJSONStringVal(trimmed)
			}
		}
		if k.Decryption == "" || k.Encryption == "" || k.Decryption == "none" || k.Encryption == "none" {
			return nil, fmt.Errorf("xray vlessenc output is missing encryption or decryption settings")
		}
		if err := os.WriteFile(filepath.Join(kdir, "dekey"), []byte(k.Decryption+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist VLESS decryption setting: %w", err)
		}
		if err := os.WriteFile(filepath.Join(kdir, "enkey"), []byte(k.Encryption+"\n"), 0o644); err != nil {
			return nil, fmt.Errorf("persist VLESS encryption setting: %w", err)
		}
	}
	if k.Decryption == "" {
		k.Decryption = "none"
	}
	return k, nil
}

// BuildConfig constructs a spec-compliant Xray-core configuration.
func BuildConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) map[string]any {
	inbounds := []any{}
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)
	sniff := map[string]any{
		"enabled":      true,
		"destOverride": []string{"http", "tls", "quic"},
		"metadataOnly": false,
	}

	if port := cfg.Ports[config.ProtoVLPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"tag":      "reality-vision",
			"listen":   "::",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients": []map[string]any{
					{"id": cfg.UUID, "flow": "xtls-rprx-vision"},
				},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"target":       cfg.RealitySNI + ":443",
					"serverNames":  []string{cfg.RealitySNI},
					"privateKey":   keys.PrivateKey,
					"shortIds":     []string{keys.ShortID},
					"minClientVer": "0.0.0",
					"maxTimeDiff":  300000,
					"limitFallbackUpload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
					"limitFallbackDownload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoXHPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"tag":      "xhttp-reality",
			"listen":   "::",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": cfg.UUID}},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network":  "xhttp",
				"security": "reality",
				"realitySettings": map[string]any{
					"target":       cfg.RealitySNI + ":443",
					"serverNames":  []string{cfg.RealitySNI},
					"privateKey":   keys.PrivateKey,
					"shortIds":     []string{keys.ShortID},
					"minClientVer": "0.0.0",
					"maxTimeDiff":  300000,
					"limitFallbackUpload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
					"limitFallbackDownload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
				},
				"xhttpSettings": map[string]any{
					"path":          "/" + cfg.UUID + "-xh",
					"mode":          "auto",
					"xPaddingBytes": "100-1000",
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoVXPT]; port > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVXPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "vless-xhttp",
			"listen":   listen,
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": cfg.UUID}},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network": "xhttp",
				"xhttpSettings": map[string]any{
					"path":          "/" + cfg.UUID + "-vx",
					"mode":          "auto",
					"xPaddingBytes": "100-1000",
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoVWPT]; port > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVWPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "vless-ws",
			"listen":   listen,
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": cfg.UUID}},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network": "ws",
				"wsSettings": map[string]any{
					"path": "/" + cfg.UUID + "-vw",
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoXUPT]; port > 0 {
		inbounds = append(inbounds, buildXHTTPTLS("xhttp-h3", port, cfg.UUID, "/"+cfg.UUID+"-xu", []string{"h3"}, certFile, keyFile, sniff))
	}
	if port := cfg.Ports[config.ProtoXCPT]; port > 0 {
		inbounds = append(inbounds, buildXHTTPTLS("xhttp-h23", port, cfg.UUID, "/"+cfg.UUID+"-xc", []string{"h2", "http/1.1"}, certFile, keyFile, sniff))
	}

	if port := cfg.Ports[config.ProtoVWST]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"tag":      "vless-ws-tls",
			"listen":   "::",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": cfg.UUID}},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network":  "ws",
				"security": "tls",
				"tlsSettings": map[string]any{
					"alpn": []string{"http/1.1"},
					"certificates": []map[string]any{
						{"certificateFile": certFile, "keyFile": keyFile},
					},
				},
				"wsSettings": map[string]any{
					"path": "/" + cfg.UUID + "-vws",
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoVGRT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"tag":      "vless-grpc-reality",
			"listen":   "::",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": cfg.UUID}},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network":  "grpc",
				"security": "reality",
				"realitySettings": map[string]any{
					"target":       cfg.RealitySNI + ":443",
					"serverNames":  []string{cfg.RealitySNI},
					"privateKey":   keys.PrivateKey,
					"shortIds":     []string{keys.ShortID},
					"minClientVer": "0.0.0",
					"maxTimeDiff":  300000,
					"limitFallbackUpload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
					"limitFallbackDownload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
				},
				"grpcSettings": map[string]any{
					"serviceName": cfg.UUID + "-grpc",
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoVHPT]; port > 0 {
		inbounds = append(inbounds, map[string]any{
			"tag":      "vless-httpupgrade",
			"listen":   "::",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []map[string]any{{"id": cfg.UUID}},
				"decryption": keys.Decryption,
			},
			"streamSettings": map[string]any{
				"network": "httpupgrade",
				"httpupgradeSettings": map[string]any{
					"path": "/" + cfg.UUID + "-hu",
				},
			},
			"sniffing": sniff,
		})
	}

	if port := cfg.Ports[config.ProtoTRRP]; port > 0 {
		pass := cfg.Passwords[config.ProtoTRRP]
		if pass == "" {
			pass = cfg.UUID
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "trojan-reality",
			"listen":   "::",
			"port":     port,
			"protocol": "trojan",
			"settings": map[string]any{
				"clients": []map[string]any{{"password": pass}},
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"target":       cfg.RealitySNI + ":443",
					"serverNames":  []string{cfg.RealitySNI},
					"privateKey":   keys.PrivateKey,
					"shortIds":     []string{keys.ShortID},
					"minClientVer": "0.0.0",
					"maxTimeDiff":  300000,
					"limitFallbackUpload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
					"limitFallbackDownload": map[string]any{
						"afterBytes":       0,
						"bytesPerSec":      65536,
						"burstBytesPerSec": 131072,
					},
				},
			},
			"sniffing": sniff,
		})
	}

	outbounds := []any{
		map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]any{
				"sockopt": map[string]any{
					"domainStrategy": cfg.WarpPolicy.XrayStrat,
				},
			},
		},
		map[string]any{
			"tag":      "block",
			"protocol": "blackhole",
		},
	}

	rules := []any{
		map[string]any{
			"type":        "field",
			"ip":          []string{"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"},
			"outboundTag": "block",
		},
	}
	if cfg.WarpPolicy.XrayEnabled && cfg.WarpPriv != "" {
		outbounds = append(outbounds,
			map[string]any{
				"tag":      "x-warp-out",
				"protocol": "wireguard",
				"settings": map[string]any{
					"secretKey": cfg.WarpPriv,
					"address":   []string{"172.16.0.2/32", cfg.WarpV6 + "/128"},
					"peers": []map[string]any{
						{
							"publicKey":  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"allowedIPs": []string{"0.0.0.0/0", "::/0"},
							"endpoint":   "engage.cloudflareclient.com:2408",
						},
					},
					"noKernelTun": true,
					"reserved":    cfg.WarpRes,
				},
			},
			map[string]any{
				"tag":      "warp-out",
				"protocol": "freedom",
				"streamSettings": map[string]any{
					"sockopt": map[string]any{
						"domainStrategy": cfg.WarpPolicy.XrayStrat,
						"dialerProxy":    "x-warp-out",
					},
				},
			},
		)
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          cfg.WarpPolicy.XrayIPs,
			"network":     "tcp,udp",
			"outboundTag": "warp-out",
		})
	}
	rules = append(rules, map[string]any{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": "direct",
	})

	return map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "IPOnDemand",
			"rules":          rules,
		},
	}
}

// WriteConfig serializes xr.json cleanly with indentation.
func WriteConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) (string, error) {
	doc := BuildConfig(cfg, keys, certFile, keyFile)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(cfg.BaseDir, "xr.json")
	if err := os.Chmod(outPath, 0o600); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if err := os.WriteFile(outPath, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

func buildXHTTPTLS(tag string, port int, uuid, path string, alpn []string, certFile, keyFile string, sniff map[string]any) map[string]any {
	return map[string]any{
		"tag":      tag,
		"listen":   "::",
		"port":     port,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    []map[string]any{{"id": uuid}},
			"decryption": "none",
		},
		"streamSettings": map[string]any{
			"network":  "xhttp",
			"security": "tls",
			"xhttpSettings": map[string]any{
				"mode":          "auto",
				"path":          path,
				"xPaddingBytes": "100-1000",
			},
			"tlsSettings": map[string]any{
				"alpn": alpn,
				"certificates": []map[string]any{
					{"certificateFile": certFile, "keyFile": keyFile},
				},
			},
		},
		"sniffing": sniff,
	}
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func generate_short_id() (string, error) {
	var short_id [4]byte
	if _, err := rand.Read(short_id[:]); err != nil {
		return "", fmt.Errorf("generate Reality short ID: %w", err)
	}
	return hex.EncodeToString(short_id[:]), nil
}

func valid_short_id(value string) bool {
	if len(value) == 0 || len(value) > 16 || len(value)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func extractJSONStringVal(line string) string {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return ""
	}
	v := strings.TrimSpace(parts[1])
	v = strings.TrimSuffix(v, ",")
	return strings.Trim(v, `"`)
}
