package xray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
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

// EnsureKeys generates or loads X25519 Reality keys (pure Go) and VLESS encryption keys.
func EnsureKeys(cfg *config.Config, xrayBin string) (*Keys, error) {
	kdir := filepath.Join(cfg.BaseDir, "xrk")
	if err := os.MkdirAll(kdir, 0o700); err != nil {
		return nil, err
	}
	k := &Keys{
		PrivateKey: readTrim(filepath.Join(kdir, "private_key")),
		PublicKey:  readTrim(filepath.Join(kdir, "public_key")),
		ShortID:    readTrim(filepath.Join(kdir, "short_id")),
		Decryption: readTrim(filepath.Join(kdir, "dekey")),
		Encryption: readTrim(filepath.Join(kdir, "enkey")),
	}

	needReality := cfg.Ports[config.ProtoVLPT] > 0 ||
		cfg.Ports[config.ProtoXHPT] > 0 ||
		cfg.Ports[config.ProtoVGRT] > 0 ||
		cfg.Ports[config.ProtoTRRP] > 0
	if needReality && (k.PrivateKey == "" || k.PublicKey == "") {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate reality X25519 key: %w", err)
		}
		k.PrivateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
		k.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
		if err := config.WriteFileAtomic(filepath.Join(kdir, "private_key"), []byte(k.PrivateKey+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist Reality private key: %w", err)
		}
		if err := config.WriteFileAtomic(filepath.Join(kdir, "public_key"), []byte(k.PublicKey+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist Reality public key: %w", err)
		}
	}
	if needReality && !validShortID(k.ShortID) {
		shortID, err := generateShortID()
		if err != nil {
			return nil, err
		}
		k.ShortID = shortID
		if err := config.WriteFileAtomic(filepath.Join(kdir, "short_id"), []byte(k.ShortID+"\n"), 0o600); err != nil {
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
		k.Decryption, k.Encryption = "", ""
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
		if err := config.WriteFileAtomic(filepath.Join(kdir, "dekey"), []byte(k.Decryption+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist VLESS decryption setting: %w", err)
		}
		if err := config.WriteFileAtomic(filepath.Join(kdir, "enkey"), []byte(k.Encryption+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("persist VLESS encryption setting: %w", err)
		}
	}
	if k.Decryption == "" {
		k.Decryption = "none"
	}
	return k, nil
}

// BuildConfig constructs a spec-compliant Xray-core configuration.
func BuildConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) *Config {
	inbounds := []Inbound{}
	argoProto, _ := config.NormalizeArgoProto(cfg.ArgoProto)
	listenAddr := func(k config.ProtoKey) string {
		if argoProto == string(k) {
			return "127.0.0.1"
		}
		return "::"
	}
	addVLESS := func(tag, listen string, port int, flow, dec string, stream *StreamSettings) {
		inbounds = append(inbounds, Inbound{
			Tag:      tag,
			Listen:   listen,
			Port:     port,
			Protocol: "vless",
			Settings: &InboundSettings{
				Clients:    []InboundClient{{ID: cfg.UUID, Flow: flow}},
				Decryption: dec,
			},
			StreamSettings: stream,
			Sniffing:       newDefaultSniffing(),
		})
	}
	tlsSettings := func(alpn []string) *TLSSettings {
		return &TLSSettings{
			ALPN:         alpn,
			Certificates: []TLSCertificate{{CertificateFile: certFile, KeyFile: keyFile}},
		}
	}

	if p := cfg.Ports[config.ProtoVLPT]; p > 0 {
		addVLESS("reality-vision", "::", p, "xtls-rprx-vision", keys.Decryption, &StreamSettings{
			Network: "raw", Security: "reality", RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
		})
	}
	if p := cfg.Ports[config.ProtoXHPT]; p > 0 {
		addVLESS("xhttp-reality", "::", p, "", keys.Decryption, &StreamSettings{
			Network: "xhttp", Security: "reality",
			RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
			XHTTPSettings:   &XHTTPSettings{Path: "/" + cfg.UUID + "-xh", Mode: "auto", XPaddingBytes: "100-1000"},
		})
	}
	if p := cfg.Ports[config.ProtoVXPT]; p > 0 {
		addVLESS("vless-xhttp", listenAddr(config.ProtoVXPT), p, "", keys.Decryption, &StreamSettings{
			Network:       "xhttp",
			XHTTPSettings: &XHTTPSettings{Path: "/" + cfg.UUID + "-vx", Mode: "auto", XPaddingBytes: "100-1000"},
		})
	}
	if p := cfg.Ports[config.ProtoVWPT]; p > 0 {
		addVLESS("vless-ws", listenAddr(config.ProtoVWPT), p, "", keys.Decryption, &StreamSettings{
			Network:    "ws",
			WSSettings: &WSSettings{Path: "/" + cfg.UUID + "-vw"},
		})
	}
	if p := cfg.Ports[config.ProtoXUPT]; p > 0 {
		addVLESS("xhttp-h3", "::", p, "", "none", &StreamSettings{
			Network: "xhttp", Security: "tls",
			XHTTPSettings: &XHTTPSettings{Mode: "auto", Path: "/" + cfg.UUID + "-xu", XPaddingBytes: "100-1000"},
			TLSSettings:   tlsSettings([]string{"h3"}),
		})
	}
	if p := cfg.Ports[config.ProtoXCPT]; p > 0 {
		addVLESS("xhttp-h23", "::", p, "", "none", &StreamSettings{
			Network: "xhttp", Security: "tls",
			XHTTPSettings: &XHTTPSettings{Mode: "auto", Path: "/" + cfg.UUID + "-xc", XPaddingBytes: "100-1000"},
			TLSSettings:   tlsSettings([]string{"h2", "http/1.1"}),
		})
	}
	if p := cfg.Ports[config.ProtoVWST]; p > 0 {
		addVLESS("vless-ws-tls", "::", p, "", keys.Decryption, &StreamSettings{
			Network: "ws", Security: "tls",
			TLSSettings: tlsSettings([]string{"http/1.1"}),
			WSSettings:  &WSSettings{Path: "/" + cfg.UUID + "-vws"},
		})
	}
	if p := cfg.Ports[config.ProtoVGRT]; p > 0 {
		addVLESS("vless-grpc-reality", "::", p, "", keys.Decryption, &StreamSettings{
			Network: "grpc", Security: "reality",
			RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
			GRPCSettings:    &GRPCSettings{ServiceName: cfg.UUID + "-grpc"},
		})
	}
	if p := cfg.Ports[config.ProtoVHPT]; p > 0 {
		addVLESS("vless-httpupgrade", "::", p, "", keys.Decryption, &StreamSettings{
			Network:             "httpupgrade",
			HTTPUpgradeSettings: &HTTPUpgradeSettings{Path: "/" + cfg.UUID + "-hu"},
		})
	}
	if p := cfg.Ports[config.ProtoTRRP]; p > 0 {
		pass := cfg.Passwords[config.ProtoTRRP]
		if pass == "" {
			pass = cfg.UUID
		}
		inbounds = append(inbounds, Inbound{
			Tag: "trojan-reality", Listen: "::", Port: p, Protocol: "trojan",
			Settings: &InboundSettings{Clients: []InboundClient{{Password: pass}}},
			StreamSettings: &StreamSettings{
				Network: "raw", Security: "reality", RealitySettings: newRealitySettings(cfg.RealitySNI, keys),
			},
			Sniffing: newDefaultSniffing(),
		})
	}

	outbounds := []Outbound{
		{
			Tag: "direct", Protocol: "freedom",
			StreamSettings: &StreamSettings{Sockopt: &Sockopt{DomainStrategy: cfg.WarpPolicy.XrayStrat}},
		},
		{Tag: "block", Protocol: "blackhole"},
	}

	blockedIPs := []string{"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"}
	if cfg.BlockPrivate {
		blockedIPs = append(blockedIPs,
			"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
			"172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
		)
	}
	rules := []Rule{
		{
			Type:        "field",
			IP:          blockedIPs,
			OutboundTag: "block",
		},
	}
	if cfg.WarpPolicy.XrayEnabled && cfg.WarpPriv != "" {
		outbounds = append(outbounds,
			Outbound{
				Tag: "x-warp-out", Protocol: "wireguard",
				Settings: &OutboundSettings{
					SecretKey: cfg.WarpPriv,
					Address:   []string{"172.16.0.2/32", cfg.WarpV6 + "/128"},
					Peers: []WireGuardPeer{{
						PublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
						AllowedIPs: []string{"0.0.0.0/0", "::/0"},
						Endpoint:   "engage.cloudflareclient.com:2408",
					}},
					NoKernelTun: true,
					Reserved:    cfg.WarpRes,
				},
			},
			Outbound{
				Tag: "warp-out", Protocol: "freedom",
				StreamSettings: &StreamSettings{
					Sockopt: &Sockopt{DomainStrategy: cfg.WarpPolicy.XrayStrat, DialerProxy: "x-warp-out"},
				},
			},
		)
		rules = append(rules, Rule{
			Type: "field", IP: cfg.WarpPolicy.XrayIPs, Network: "tcp,udp", OutboundTag: "warp-out",
		})
	}
	rules = append(rules, Rule{Type: "field", Network: "tcp,udp", OutboundTag: "direct"})

	return &Config{
		Log:       &Log{LogLevel: "warning"},
		Inbounds:  inbounds,
		Outbounds: outbounds,
		Routing:   &Routing{DomainStrategy: "IPOnDemand", Rules: rules},
	}
}

// WriteConfig serializes xr.json cleanly with indentation.
func WriteConfig(cfg *config.Config, keys *Keys, certFile, keyFile string) (string, error) {
	data, err := json.MarshalIndent(BuildConfig(cfg, keys, certFile, keyFile), "", "  ")
	if err != nil {
		return "", err
	}
	outPath := filepath.Join(cfg.BaseDir, "xr.json")
	return outPath, config.WriteFileAtomic(outPath, append(data, '\n'), 0o600)
}

func newDefaultSniffing() *Sniffing {
	return &Sniffing{Enabled: true, DestOverride: []string{"http", "tls", "quic"}}
}

func newRealitySettings(sni string, keys *Keys) *RealitySettings {
	limit := &FallbackLimit{AfterBytes: 0, BytesPerSec: 65536, BurstBytesPerSec: 131072}
	return &RealitySettings{
		Target:                net.JoinHostPort(sni, "443"),
		ServerNames:           []string{sni},
		PrivateKey:            keys.PrivateKey,
		ShortIDs:              []string{keys.ShortID},
		MinClientVer:          "0.0.0",
		MaxTimeDiff:           300000,
		LimitFallbackUpload:   limit,
		LimitFallbackDownload: limit,
	}
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func generateShortID() (string, error) {
	var shortID [8]byte
	if _, err := rand.Read(shortID[:]); err != nil {
		return "", fmt.Errorf("generate Reality short ID: %w", err)
	}
	return hex.EncodeToString(shortID[:]), nil
}

func validShortID(value string) bool {
	if len(value) == 0 || len(value) > 16 || len(value)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func extractJSONStringVal(line string) string {
	_, val, ok := strings.Cut(line, ":")
	if !ok {
		return ""
	}
	v := strings.TrimSuffix(strings.TrimSpace(val), ",")
	return strings.Trim(v, `"`)
}
