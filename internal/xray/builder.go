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

	need_reality := cfg.Ports[config.ProtoVLPT] > 0 ||
		cfg.Ports[config.ProtoXHPT] > 0 ||
		cfg.Ports[config.ProtoVGRT] > 0 ||
		cfg.Ports[config.ProtoTRRP] > 0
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
			case strings.Contains(key, "Password"),
				strings.Contains(key, "PublicKey"):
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

	needEnc := cfg.VLESSEnc &&
		(cfg.Ports[config.ProtoVLPT] > 0 || cfg.Ports[config.ProtoXHPT] > 0 ||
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
func BuildConfig(
	cfg *config.Config,
	keys *Keys,
	certFile, keyFile string,
) *Config {
	inbounds := []Inbound{}
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)

	if port := cfg.Ports[config.ProtoVLPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Tag:      "reality-vision",
			Listen:   "::",
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients: []InboundClient{
					{ID: cfg.UUID, Flow: "xtls-rprx-vision"},
				},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network:         "tcp",
				Security:        "reality",
				RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoXHPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Tag:      "xhttp-reality",
			Listen:   "::",
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID}},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network:         "xhttp",
				Security:        "reality",
				RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
				XHTTPSettings: &XHTTPSettings{
					Path:          "/" + cfg.UUID + "-xh",
					Mode:          "auto",
					XPaddingBytes: "100-1000",
				},
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoVXPT]; port > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVXPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, Inbound{
			Tag:      "vless-xhttp",
			Listen:   listen,
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID}},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network: "xhttp",
				XHTTPSettings: &XHTTPSettings{
					Path:          "/" + cfg.UUID + "-vx",
					Mode:          "auto",
					XPaddingBytes: "100-1000",
				},
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoVWPT]; port > 0 {
		listen := "::"
		if argoProto == string(config.ProtoVWPT) {
			listen = "127.0.0.1"
		}
		inbounds = append(inbounds, Inbound{
			Tag:      "vless-ws",
			Listen:   listen,
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID}},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network: "ws",
				WSSettings: &WSSettings{
					Path: "/" + cfg.UUID + "-vw",
				},
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoXUPT]; port > 0 {
		inbounds = append(
			inbounds,
			buildXHTTPTLS(
				"xhttp-h3",
				port,
				cfg.UUID,
				"/"+cfg.UUID+"-xu",
				[]string{"h3"},
				certFile,
				keyFile,
			),
		)
	}
	if port := cfg.Ports[config.ProtoXCPT]; port > 0 {
		inbounds = append(
			inbounds,
			buildXHTTPTLS(
				"xhttp-h23",
				port,
				cfg.UUID,
				"/"+cfg.UUID+"-xc",
				[]string{"h2", "http/1.1"},
				certFile,
				keyFile,
			),
		)
	}

	if port := cfg.Ports[config.ProtoVWST]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Tag:      "vless-ws-tls",
			Listen:   "::",
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID}},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network:  "ws",
				Security: "tls",
				TLSSettings: &TLSSettings{
					ALPN: []string{"http/1.1"},
					Certificates: []TLSCertificate{
						{CertificateFile: certFile, KeyFile: keyFile},
					},
				},
				WSSettings: &WSSettings{
					Path: "/" + cfg.UUID + "-vws",
				},
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoVGRT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Tag:      "vless-grpc-reality",
			Listen:   "::",
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID}},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network:         "grpc",
				Security:        "reality",
				RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
				GRPCSettings: &GRPCSettings{
					ServiceName: cfg.UUID + "-grpc",
				},
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoVHPT]; port > 0 {
		inbounds = append(inbounds, Inbound{
			Tag:      "vless-httpupgrade",
			Listen:   "::",
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID}},
				Decryption: keys.Decryption,
			},
			StreamSettings: &StreamSettings{
				Network: "httpupgrade",
				HTTPUpgradeSettings: &HTTPUpgradeSettings{
					Path: "/" + cfg.UUID + "-hu",
				},
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	if port := cfg.Ports[config.ProtoTRRP]; port > 0 {
		pass := cfg.Passwords[config.ProtoTRRP]
		if pass == "" {
			pass = cfg.UUID
		}
		inbounds = append(inbounds, Inbound{
			Tag:      "trojan-reality",
			Listen:   "::",
			Port:     port,
			Protocol: "trojan",
			Settings: &InboundSettings{
				Clients: []InboundClient{{Password: pass}},
			},
			StreamSettings: &StreamSettings{
				Network:         "tcp",
				Security:        "reality",
				RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	outbounds := []Outbound{
		{
			Tag:      "direct",
			Protocol: "freedom",
			StreamSettings: &StreamSettings{
				Sockopt: &Sockopt{
					DomainStrategy: cfg.WarpPolicy.XrayStrat,
				},
			},
		},
		{
			Tag:      "block",
			Protocol: "blackhole",
		},
	}

	rules := []Rule{
		{
			Type: "field",
			IP: []string{
				"127.0.0.0/8",
				"::1/128",
				"169.254.0.0/16",
				"fe80::/10",
			},
			OutboundTag: "block",
		},
	}
	if cfg.WarpPolicy.XrayEnabled && cfg.WarpPriv != "" {
		outbounds = append(outbounds,
			Outbound{
				Tag:      "x-warp-out",
				Protocol: "wireguard",
				Settings: &OutboundSettings{
					SecretKey: cfg.WarpPriv,
					Address:   []string{"172.16.0.2/32", cfg.WarpV6 + "/128"},
					Peers: []WireGuardPeer{
						{
							PublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							AllowedIPs: []string{"0.0.0.0/0", "::/0"},
							Endpoint:   "engage.cloudflareclient.com:2408",
						},
					},
					NoKernelTun: true,
					Reserved:    cfg.WarpRes,
				},
			},
			Outbound{
				Tag:      "warp-out",
				Protocol: "freedom",
				StreamSettings: &StreamSettings{
					Sockopt: &Sockopt{
						DomainStrategy: cfg.WarpPolicy.XrayStrat,
						DialerProxy:    "x-warp-out",
					},
				},
			},
		)
		rules = append(rules, Rule{
			Type:        "field",
			IP:          cfg.WarpPolicy.XrayIPs,
			Network:     "tcp,udp",
			OutboundTag: "warp-out",
		})
	}
	rules = append(rules, Rule{
		Type:        "field",
		Network:     "tcp,udp",
		OutboundTag: "direct",
	})

	return &Config{
		Log:       &Log{LogLevel: "warning"},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing: &Routing{
			DomainStrategy: "IPOnDemand",
			Rules:          rules,
		},
	}
}

// WriteConfig serializes xr.json cleanly with indentation.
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
	outPath := filepath.Join(cfg.BaseDir, "xr.json")
	if err := config.WriteFileAtomic(outPath, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

func newDefaultSniffing() *Sniffing {
	return &Sniffing{
		Enabled:      true,
		DestOverride: []string{"http", "tls", "quic"},
		MetadataOnly: false,
	}
}

func newRealitySettings(sni string, keys *Keys) *RealitySettings {
	return &RealitySettings{
		Target:       sni + ":443",
		ServerNames:  []string{sni},
		PrivateKey:   keys.PrivateKey,
		ShortIDs:     []string{keys.ShortID},
		MinClientVer: "0.0.0",
		MaxTimeDiff:  300000,
		LimitFallbackUpload: &FallbackLimit{
			AfterBytes:       0,
			BytesPerSec:      65536,
			BurstBytesPerSec: 131072,
		},
		LimitFallbackDownload: &FallbackLimit{
			AfterBytes:       0,
			BytesPerSec:      65536,
			BurstBytesPerSec: 131072,
		},
	}
}

func buildXHTTPTLS(
	tag string,
	port int,
	uuid, path string,
	alpn []string,
	certFile, keyFile string,
) Inbound {
	return Inbound{
		Tag:      tag,
		Listen:   "::",
		Port:     port,
		Protocol: "vless",
		Settings: &InboundSettings{
			Clients:    []InboundClient{{ID: uuid}},
			Decryption: "none",
		},
		StreamSettings: &StreamSettings{
			Network:  "xhttp",
			Security: "tls",
			XHTTPSettings: &XHTTPSettings{
				Mode:          "auto",
				Path:          path,
				XPaddingBytes: "100-1000",
			},
			TLSSettings: &TLSSettings{
				ALPN: alpn,
				Certificates: []TLSCertificate{
					{CertificateFile: certFile, KeyFile: keyFile},
				},
			},
		},
		Sniffing: newDefaultSniffing(),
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
