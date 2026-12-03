package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"tunx/internal/platform"
)

// ProtoKey identifies a supported protocol environment variable.
type ProtoKey string

const (
	ProtoVLPT ProtoKey = "vlpt" // VLESS-TCP-Reality-ENC
	ProtoXHPT ProtoKey = "xhpt" // VLESS-XHTTP-Reality-ENC
	ProtoVXPT ProtoKey = "vxpt" // VLESS-XHTTP-ENC
	ProtoVWPT ProtoKey = "vwpt" // VLESS-WS-ENC
	ProtoXUPT ProtoKey = "xupt" // VLESS-XHTTP-TLS-UDP
	ProtoXCPT ProtoKey = "xcpt" // VLESS-XHTTP-TLS-TCP/UDP
	ProtoVWST ProtoKey = "vwst" // VLESS-WS-TLS
	ProtoVGRT ProtoKey = "vgrt" // VLESS-gRPC-Reality
	ProtoVHPT ProtoKey = "vhpt" // VLESS-HTTPUpgrade
	ProtoTRRP ProtoKey = "trrp" // Trojan-TCP-Reality

	ProtoVMPT ProtoKey = "vmpt" // VMess-WS
	ProtoVMST ProtoKey = "vmst" // VMess-WS-TLS
	ProtoTRPT ProtoKey = "trpt" // Trojan-TCP-TLS
	ProtoHYPT ProtoKey = "hypt" // Hysteria2
	ProtoTUPT ProtoKey = "tupt" // TUIC
	ProtoANPT ProtoKey = "anpt" // AnyTLS
	ProtoARPT ProtoKey = "arpt" // Any-Reality
	ProtoNVPT ProtoKey = "nvpt" // NaiveProxy
	ProtoSTPT ProtoKey = "stpt" // ShadowTLS v3 + SS2022
	ProtoSSPT ProtoKey = "sspt" // Shadowsocks-2022
	ProtoSOPT ProtoKey = "sopt" // SOCKS5
	ProtoMXPT ProtoKey = "mxpt" // Mixed (SOCKS5 + HTTP)
	ProtoHTPT ProtoKey = "htpt" // HTTP Proxy
	ProtoSNPT ProtoKey = "snpt" // Snell v6

	DefaultSnellMode      = "default"
	DefaultSnellDNSIPPref = "default"
	DefaultHY2JumpPorts   = "20000:30000"
	DefaultHY2HopInterval = "60s"
	DefaultHY2HopSeconds  = 60
)

// WarpPolicy describes how Sing-box and Xray route outbound traffic.
type WarpPolicy struct {
	SingboxEnabled bool
	SingboxIPs     []string // e.g. ["0.0.0.0/0", "::/0"]
	SingboxStrat   string   // prefer_ipv4 | prefer_ipv6 | ipv4_only | ipv6_only
	XrayEnabled    bool
	XrayIPs        []string
	XrayStrat      string // ForceIPv4 | ForceIPv6 | ForceIPv6v4
}

// Config holds all parsed and persisted runtime settings for tunx.
type Config struct {
	BaseDir string
	SubDir  string

	UUID              string
	RealitySNI        string
	CDNDomain         string
	CFIPs             []string
	ALNS              bool
	HYJumpPort        string
	HY2Obfs           string
	NamePrefix        string
	IPExport          string // "", "4", "6"
	OpenPorts         bool
	VLESSEnc          bool
	Hy2_block_private bool

	// Subscription server
	SubEnabled bool
	SubID      string
	SubPort    int

	// Argo tunnel
	ArgoProto  string // vmpt | vwpt | vxpt
	ArgoUDP    bool
	ArgoDomain string
	ArgoToken  string

	// WARP
	WarpRaw    string
	WarpPolicy WarpPolicy
	WarpPriv   string
	WarpV6     string
	WarpRes    []int

	// Snell v6
	SnellMode      string // default | unshaped | unsafe-raw
	SnellDNSIPPref string // default | prefer-ipv4 | prefer-ipv6 | ipv4-only | ipv6-only

	// Enabled protocol ports (0 means disabled; allocated if enabled with empty value)
	Ports     map[ProtoKey]int
	Passwords map[ProtoKey]string
	Usernames map[ProtoKey]string
}

var allProtos = []ProtoKey{
	ProtoVLPT, ProtoXHPT, ProtoVXPT, ProtoVWPT, ProtoXUPT, ProtoXCPT, ProtoVWST, ProtoVGRT, ProtoVHPT, ProtoTRRP,
	ProtoVMPT, ProtoVMST, ProtoTRPT, ProtoHYPT, ProtoTUPT, ProtoANPT, ProtoARPT, ProtoNVPT, ProtoSTPT, ProtoSSPT, ProtoSOPT, ProtoMXPT, ProtoHTPT,
	ProtoSNPT,
}

// EffectiveHY2JumpPorts returns the active Hysteria2 port-hopping specification.
// When Hysteria2 is enabled and no explicit range or opt-out ("off"/"none"/"-")
// is set, it defaults to DefaultHY2JumpPorts ("20000:30000").
func EffectiveHY2JumpPorts(c *Config) string {
	if c == nil || c.Ports[ProtoHYPT] <= 0 {
		return ""
	}
	raw := strings.TrimSpace(c.HYJumpPort)
	if raw == "" {
		return DefaultHY2JumpPorts
	}
	switch strings.ToLower(raw) {
	case "off", "none", "-", "false", "0":
		return ""
	default:
		return raw
	}
}

// FormatSingboxPortRanges converts a tunx port-hopping spec (e.g. "20000:30000 35000 40000-41000")
// into sing-box hysteria2 server_ports entries (e.g. ["20000:30000", "35000", "40000:41000"]).
func FormatSingboxPortRanges(raw string) []string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), ",", " ")
	fields := strings.Fields(cleaned)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, strings.ReplaceAll(f, "-", ":"))
	}
	return out
}

// FormatDashPortRanges converts a tunx port-hopping spec (e.g. "20000:30000 35000")
// into dash-delimited port range entries (e.g. ["20000-30000", "35000"]) for Hysteria2 URIs and Mihomo.
func FormatDashPortRanges(raw string) []string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), ",", " ")
	fields := strings.Fields(cleaned)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, strings.ReplaceAll(f, ":", "-"))
	}
	return out
}

// NormalizeArgoProto maps CLI/env Argo target names to internal ProtoKey values ("vwpt", "vmpt", "vxpt"),
// returning "" when disabled ("off", "none", "-") or empty, or an error for unsupported targets.
func NormalizeArgoProto(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "off", "none", "-", "false", "0":
		return "", nil
	case "vwpt", "vless-ws", "vless_ws":
		return string(ProtoVWPT), nil
	case "vmpt", "vmess-ws", "vmess_ws":
		return string(ProtoVMPT), nil
	case "vxpt", "vless-xhttp", "vless_xhttp":
		return string(ProtoVXPT), nil
	default:
		return "", fmt.Errorf(
			"unsupported argo target %q (use vless-ws, vmess-ws, vless-xhttp, or off)",
			raw,
		)
	}
}

// NormalizeSnellMode validates and normalizes the Snell v6 transport mode.
// Empty input defaults to "default".
func NormalizeSnellMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "default":
		return DefaultSnellMode, nil
	case "unshaped", "unsafe-raw":
		return v, nil
	default:
		return "", fmt.Errorf(
			"unsupported snell mode %q (use default, unshaped, or unsafe-raw)",
			raw,
		)
	}
}

// NormalizeSnellDNSIPPref validates and normalizes the Snell v6 dns-ip-preference setting.
// Empty input defaults to "default".
func NormalizeSnellDNSIPPref(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "default":
		return DefaultSnellDNSIPPref, nil
	case "prefer-ipv4", "prefer-ipv6", "ipv4-only", "ipv6-only":
		return v, nil
	default:
		return "", fmt.Errorf(
			"unsupported snell dns-ip-preference %q (use default, prefer-ipv4, prefer-ipv6, ipv4-only, or ipv6-only)",
			raw,
		)
	}
}

// BaseDir resolves the deployment directory without creating it.
func BaseDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		if platform.IsRoot() {
			home = "/root"
		} else {
			return "", fmt.Errorf("resolve home dir: %w", err)
		}
	}
	return filepath.Join(home, ".tunx"), nil
}

// InitializeFromEnv loads settings and prepares the files needed by deployment.
func InitializeFromEnv() (*Config, error) {
	baseDir, err := BaseDir()
	if err != nil {
		return nil, err
	}
	subDir := filepath.Join(baseDir, "sub")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", baseDir, err)
	}
	if err := os.Chmod(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("secure %s: %w", baseDir, err)
	}

	cfg := &Config{
		BaseDir: baseDir,
		SubDir:  subDir,
		RealitySNI: firstNonEmpty(
			os.Getenv("reym"),
			readFileTrim(filepath.Join(baseDir, "ym_vl_re")),
			"apple.com",
		),
		CDNDomain: firstNonEmpty(
			os.Getenv("cdnym"),
			readFileTrim(filepath.Join(baseDir, "cdnym")),
		),
		ALNS:       os.Getenv("alns") == "y",
		HYJumpPort: os.Getenv("hyjpt"),
		HY2Obfs:    strings.TrimSpace(os.Getenv("hy2_obfs")),
		NamePrefix: os.Getenv("name"),
		IPExport:   os.Getenv("ippz"),
		OpenPorts:  os.Getenv("oap") == "y",
		VLESSEnc:   os.Getenv("vless_enc") == "y",
		SubEnabled: os.Getenv("sub") == "y",
		ArgoProto:  os.Getenv("argo"),
		ArgoUDP:    os.Getenv("agqc") == "y",
		ArgoDomain: os.Getenv("agn"),
		ArgoToken:  os.Getenv("agk"),
		WarpRaw:    strings.TrimSpace(os.Getenv("warp")),
		WarpPriv: firstNonEmpty(
			strings.TrimSpace(os.Getenv("warp_priv")),
			readFileTrim(filepath.Join(baseDir, "warp_priv")),
		),
		WarpV6: firstNonEmpty(
			strings.TrimSpace(os.Getenv("warp_v6")),
			readFileTrim(filepath.Join(baseDir, "warp_v6")),
		),
		SnellMode:      strings.TrimSpace(os.Getenv("snell_mode")),
		SnellDNSIPPref: strings.TrimSpace(os.Getenv("snell_dns_ip_preference")),
		Ports:          make(map[ProtoKey]int),
		Passwords:      make(map[ProtoKey]string),
		Usernames:      make(map[ProtoKey]string),
	}

	if cfip := strings.TrimSpace(os.Getenv("cfip")); cfip != "" {
		cfg.CFIPs = strings.Fields(cfip)
	}

	uuid, err := ensureUUID(baseDir, os.Getenv("uuid"))
	if err != nil {
		return nil, err
	}
	cfg.UUID = uuid
	cfg.SubID = firstNonEmpty(os.Getenv("subid"), uuid)

	usedPorts := make(map[int]bool)
	if cfg.SubEnabled {
		p, err := ensurePortAvoiding(baseDir, "subport.log", os.Getenv("subpt"), usedPorts)
		if err != nil {
			return nil, err
		}
		cfg.SubPort = p
		usedPorts[p] = true
	}

	for _, k := range allProtos {
		raw, set := os.LookupEnv(string(k))
		if !set {
			continue
		}
		p, err := ensurePortAvoiding(baseDir, "port_"+string(k), raw, usedPorts)
		if err != nil {
			return nil, fmt.Errorf("protocol %s port: %w", k, err)
		}
		cfg.Ports[k] = p
		usedPorts[p] = true
	}

	if err := EnsureCredentials(cfg); err != nil {
		return nil, err
	}

	if cfg.SnellMode != "" {
		mode, err := NormalizeSnellMode(cfg.SnellMode)
		if err != nil {
			return nil, err
		}
		cfg.SnellMode = mode
	}
	if cfg.SnellDNSIPPref != "" {
		pref, err := NormalizeSnellDNSIPPref(cfg.SnellDNSIPPref)
		if err != nil {
			return nil, err
		}
		cfg.SnellDNSIPPref = pref
	}

	cfg.WarpPolicy = ParseWarpPolicy(cfg.WarpRaw)
	if cfg.WarpRaw != "" && !cfg.WarpPolicy.SingboxEnabled &&
		!cfg.WarpPolicy.XrayEnabled {
		return nil, fmt.Errorf("unsupported warp mode %q", cfg.WarpRaw)
	}
	if (cfg.WarpPolicy.SingboxEnabled || cfg.WarpPolicy.XrayEnabled) &&
		cfg.WarpPriv != "" {
		warp_v6 := net.ParseIP(cfg.WarpV6)
		if warp_v6 == nil || warp_v6.To4() != nil {
			return nil, fmt.Errorf(
				"warp_v6 must be an IPv6 address without a prefix",
			)
		}
		rawRes := firstNonEmpty(
			os.Getenv("warp_res"),
			readFileTrim(filepath.Join(baseDir, "warp_res")),
		)
		cfg.WarpRes, err = parse_warp_reserved(rawRes)
		if err != nil {
			return nil, err
		}
	}
	if cfg.RealitySNI != "" {
		sniPath := filepath.Join(baseDir, "ym_vl_re")
		if readFileTrim(sniPath) != cfg.RealitySNI {
			_ = WriteFileAtomic(sniPath, []byte(cfg.RealitySNI+"\n"), 0o600)
		}
	}
	if cfg.CDNDomain != "" {
		cdnPath := filepath.Join(baseDir, "cdnym")
		if readFileTrim(cdnPath) != cfg.CDNDomain {
			_ = WriteFileAtomic(cdnPath, []byte(cfg.CDNDomain+"\n"), 0o600)
		}
	}

	return cfg, nil
}

// ValidateConfig verifies port bounds, port uniqueness, and rejects control characters
// or unsupported enum values in runtime configuration.
func ValidateConfig(c *Config) error {
	if c == nil {
		return fmt.Errorf("config must not be nil")
	}
	for name, val := range map[string]string{
		"reality_sni":    c.RealitySNI,
		"cdn_domain":     c.CDNDomain,
		"name_prefix":    c.NamePrefix,
		"argo_domain":    c.ArgoDomain,
		"hy2_jump_ports": c.HYJumpPort,
		"hy2_obfs":       c.HY2Obfs,
	} {
		if strings.ContainsAny(val, "\x00\r\n") {
			return fmt.Errorf("%s must not contain control characters or newlines", name)
		}
	}
	if c.IPExport != "" && c.IPExport != "4" && c.IPExport != "6" {
		return fmt.Errorf("unsupported ip export stack %q (use 4, 6, or empty)", c.IPExport)
	}
	if c.WarpRaw != "" && !c.WarpPolicy.SingboxEnabled && !c.WarpPolicy.XrayEnabled {
		return fmt.Errorf("unsupported warp mode %q", c.WarpRaw)
	}
	usedPorts := make(map[int]string, len(c.Ports)+1)
	for _, k := range allProtos {
		p := c.Ports[k]
		if p == 0 {
			continue
		}
		if p < 1 || p > 65535 {
			return fmt.Errorf("protocol %s has invalid port %d", k, p)
		}
		if prev, dup := usedPorts[p]; dup {
			return fmt.Errorf("port %d is assigned to both %s and %s", p, prev, k)
		}
		usedPorts[p] = string(k)
	}
	if c.SubEnabled {
		if c.SubPort < 1 || c.SubPort > 65535 {
			return fmt.Errorf("invalid subscription port %d", c.SubPort)
		}
		if prev, dup := usedPorts[c.SubPort]; dup {
			return fmt.Errorf("subscription port %d conflicts with protocol %s", c.SubPort, prev)
		}
	}
	return nil
}

// HasXray returns true if any Xray-core protocol is enabled.
func (c *Config) HasXray() bool {
	for _, k := range []ProtoKey{ProtoVLPT, ProtoXHPT, ProtoVXPT, ProtoVWPT, ProtoXUPT, ProtoXCPT, ProtoVWST, ProtoVGRT, ProtoVHPT, ProtoTRRP} {
		if c.Ports[k] > 0 {
			return true
		}
	}
	return false
}

// HasSingbox returns true if any Sing-box protocol is enabled.
func (c *Config) HasSingbox() bool {
	for _, k := range []ProtoKey{ProtoVMPT, ProtoVMST, ProtoTRPT, ProtoHYPT, ProtoTUPT, ProtoANPT, ProtoARPT, ProtoNVPT, ProtoSTPT, ProtoSSPT, ProtoSOPT, ProtoMXPT, ProtoHTPT} {
		if c.Ports[k] > 0 {
			return true
		}
	}
	return false
}

// HasSnell returns true if Snell v6 is enabled.
func (c *Config) HasSnell() bool {
	return c.Ports[ProtoSNPT] > 0
}

// ParseWarpPolicy maps the 15 WARP routing modes into explicit Sing-box & Xray policies.
func ParseWarpPolicy(mode string) WarpPolicy {
	all := []string{"0.0.0.0/0", "::/0"}
	v4 := []string{"0.0.0.0/0"}
	v6 := []string{"::/0"}

	p := WarpPolicy{
		SingboxStrat: "ipv4_only",
		XrayStrat:    "ForceIPv4",
	}

	switch mode {
	case "sx", "xs":
		p.SingboxEnabled, p.SingboxIPs = true, all
		p.XrayEnabled, p.XrayIPs = true, all
	case "s":
		p.SingboxEnabled, p.SingboxIPs = true, all
	case "s4":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v4, "prefer_ipv4"
	case "s6":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v6, "prefer_ipv6"
	case "x":
		p.XrayEnabled, p.XrayIPs = true, all
	case "x4":
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v4, "ForceIPv4"
	case "x6":
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v6, "ForceIPv6"
	case "s4x4", "x4s4":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v4, "prefer_ipv4"
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v4, "ForceIPv4"
	case "s4x6", "x6s4":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v4, "prefer_ipv4"
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v6, "ForceIPv6"
	case "s6x4", "x4s6":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v6, "prefer_ipv6"
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v4, "ForceIPv4"
	case "s6x6", "x6s6":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v6, "prefer_ipv6"
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v6, "ForceIPv6"
	case "sx4", "x4s":
		p.SingboxEnabled, p.SingboxIPs = true, all
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v4, "ForceIPv4"
	case "sx6", "x6s":
		p.SingboxEnabled, p.SingboxIPs = true, all
		p.XrayEnabled, p.XrayIPs, p.XrayStrat = true, v6, "ForceIPv6"
	case "xs4", "s4x":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v4, "prefer_ipv4"
		p.XrayEnabled, p.XrayIPs = true, all
	case "xs6", "s6x":
		p.SingboxEnabled, p.SingboxIPs, p.SingboxStrat = true, v6, "prefer_ipv6"
		p.XrayEnabled, p.XrayIPs = true, all
	}
	return p
}

func parse_warp_reserved(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	parts := strings.Split(raw, ",")
	if len(parts) != 3 {
		return nil, fmt.Errorf(
			"warp_res must contain three comma-separated bytes",
		)
	}

	reserved := make([]int, len(parts))
	for index, part := range parts {
		value, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || value < 0 || value > 255 {
			return nil, fmt.Errorf(
				"warp_res values must be integers from 0 to 255",
			)
		}
		reserved[index] = value
	}
	return reserved, nil
}

// SaveWarpCredentials persists WARP WireGuard credentials under baseDir with 0600 permissions.
func SaveWarpCredentials(baseDir, priv, v6 string, res []int) error {
	if err := WriteFileAtomic(filepath.Join(baseDir, "warp_priv"), []byte(strings.TrimSpace(priv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(baseDir, "warp_v6"), []byte(strings.TrimSpace(v6)+"\n"), 0o600); err != nil {
		return err
	}
	parts := make([]string, len(res))
	for i, v := range res {
		parts[i] = strconv.Itoa(v)
	}
	return WriteFileAtomic(
		filepath.Join(baseDir, "warp_res"),
		[]byte(strings.Join(parts, ",")+"\n"),
		0o600,
	)
}

func ensureUUID(baseDir, raw string) (string, error) {
	uuidFile := filepath.Join(baseDir, "uuid")
	if raw = strings.TrimSpace(raw); raw != "" {
		if err := WriteFileAtomic(uuidFile, []byte(raw+"\n"), 0o600); err != nil {
			return "", err
		}
		return raw, nil
	}
	if existing := readFileTrim(uuidFile); existing != "" {
		return existing, nil
	}
	u, err := GenerateUUIDv4()
	if err != nil {
		return "", err
	}
	if err := WriteFileAtomic(uuidFile, []byte(u+"\n"), 0o600); err != nil {
		return "", err
	}
	return u, nil
}

func ensurePort(baseDir, fileName, raw string) (int, error) {
	return ensurePortAvoiding(baseDir, fileName, raw, nil)
}

func ensurePortAvoiding(baseDir, fileName, raw string, used map[int]bool) (int, error) {
	portFile := filepath.Join(baseDir, fileName)
	if raw = strings.TrimSpace(raw); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 65535 {
			return 0, fmt.Errorf("invalid port %q", raw)
		}
		if err := WriteFileAtomic(portFile, []byte(strconv.Itoa(p)+"\n"), 0o600); err != nil {
			return 0, err
		}
		return p, nil
	}
	if existing := readFileTrim(portFile); existing != "" {
		if p, err := strconv.Atoi(existing); err == nil && p >= 1 &&
			p <= 65535 {
			return p, nil
		}
	}
	for range 64 {
		n, err := rand.Int(rand.Reader, big.NewInt(55535))
		if err != nil {
			return 0, err
		}
		p := int(n.Int64()) + 10000
		if used != nil && used[p] {
			continue
		}
		if err := WriteFileAtomic(portFile, []byte(strconv.Itoa(p)+"\n"), 0o600); err != nil {
			return 0, err
		}
		return p, nil
	}
	return 0, fmt.Errorf("failed to allocate unused port for %s", fileName)
}

func ensureSecret(
	baseDir, fileName, envKey string,
	byteLen int,
) (string, error) {
	secretFile := filepath.Join(baseDir, fileName)
	if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
		if err := WriteFileAtomic(secretFile, []byte(raw+"\n"), 0o600); err != nil {
			return "", err
		}
		return raw, nil
	}
	if existing := readFileTrim(secretFile); existing != "" {
		return existing, nil
	}
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	val := hex.EncodeToString(b)
	if err := WriteFileAtomic(secretFile, []byte(val+"\n"), 0o600); err != nil {
		return "", err
	}
	return val, nil
}

// GenerateUUIDv4 creates a random RFC 4122 v4 UUID.
func GenerateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf(
		"%s-%s-%s-%s-%s",
		h[0:8],
		h[8:12],
		h[12:16],
		h[16:20],
		h[20:32],
	), nil
}

func readFileTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
