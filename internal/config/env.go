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

type ProtoKey string

const (
	ProtoVLPT ProtoKey = "vlpt"
	ProtoXHPT ProtoKey = "xhpt"
	ProtoVXPT ProtoKey = "vxpt"
	ProtoVWPT ProtoKey = "vwpt"
	ProtoXUPT ProtoKey = "xupt"
	ProtoXCPT ProtoKey = "xcpt"
	ProtoVWST ProtoKey = "vwst"
	ProtoVGRT ProtoKey = "vgrt"
	ProtoVHPT ProtoKey = "vhpt"
	ProtoTRRP ProtoKey = "trrp"

	ProtoVMPT ProtoKey = "vmpt"
	ProtoVMST ProtoKey = "vmst"
	ProtoTRPT ProtoKey = "trpt"
	ProtoHYPT ProtoKey = "hypt"
	ProtoTUPT ProtoKey = "tupt"
	ProtoANPT ProtoKey = "anpt"
	ProtoARPT ProtoKey = "arpt"
	ProtoNVPT ProtoKey = "nvpt"
	ProtoSTPT ProtoKey = "stpt"
	ProtoSSPT ProtoKey = "sspt"
	ProtoSOPT ProtoKey = "sopt"
	ProtoMXPT ProtoKey = "mxpt"
	ProtoHTPT ProtoKey = "htpt"
	ProtoSNPT ProtoKey = "snpt"

	DefaultSnellMode      = "default"
	DefaultSnellDNSIPPref = "default"
	DefaultHY2JumpPorts   = "20000:30000"
	DefaultHY2HopInterval = "60s"
	DefaultHY2HopSeconds  = 60
)

type WarpPolicy struct {
	SingboxEnabled bool
	SingboxIPs     []string
	SingboxStrat   string
	XrayEnabled    bool
	XrayIPs        []string
	XrayStrat      string
}

type Config struct {
	BaseDir string
	SubDir  string

	UUID            string
	RealitySNI      string
	TLSName         string
	TLSCert         string
	TLSKey          string
	ACME            *ACMEConfig
	DisableRenewal  bool
	CDNDomain       string
	CFIPs           []string
	ALNS            bool
	HYJumpPort      string
	HY2Obfs         string
	NamePrefix      string
	IPExport        string
	OpenPorts       bool
	VLESSEnc        bool
	BlockPrivate    bool
	HY2BlockPrivate bool
	HY2Realtime     bool

	SubEnabled bool
	SubID      string
	SubPort    int

	ArgoProto  string
	ArgoUDP    bool
	ArgoDomain string
	ArgoToken  string

	WarpRaw    string
	WarpPolicy WarpPolicy
	WarpPriv   string
	WarpV6     string
	WarpRes    []int

	SnellMode      string
	SnellDNSIPPref string

	Ports     map[ProtoKey]int
	Passwords map[ProtoKey]string
	Usernames map[ProtoKey]string
}

// RealityServerName returns the SNI used for Reality and ShadowTLS handshakes.
func (c *Config) RealityServerName() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.RealitySNI)
}

// TLSServerName returns the domain used for TLS certificates, Naive cover site, and Hysteria2 masquerade.
// It falls back to ACME.Domain or RealitySNI when TLSName is not explicitly configured.
func (c *Config) TLSServerName() string {
	if c == nil {
		return ""
	}
	if v := strings.TrimSpace(c.TLSName); v != "" {
		return v
	}
	if c.ACME != nil && strings.TrimSpace(c.ACME.Domain) != "" {
		return strings.TrimSpace(c.ACME.Domain)
	}
	return strings.TrimSpace(c.RealitySNI)
}

func (c *Config) CertPath() string {
	if c != nil && c.ACME != nil {
		return filepath.Join(c.BaseDir, "managed-"+c.ACME.Domain+".crt")
	}
	if c != nil && strings.TrimSpace(c.TLSCert) != "" {
		return strings.TrimSpace(c.TLSCert)
	}
	if c == nil {
		return "cert.crt"
	}
	return filepath.Join(c.BaseDir, "cert.crt")
}

func (c *Config) KeyPath() string {
	if c != nil && c.ACME != nil {
		return filepath.Join(c.BaseDir, "managed-"+c.ACME.Domain+".key")
	}
	if c != nil && strings.TrimSpace(c.TLSKey) != "" {
		return strings.TrimSpace(c.TLSKey)
	}
	if c == nil {
		return "private.key"
	}
	return filepath.Join(c.BaseDir, "private.key")
}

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

func formatPortRanges(raw, oldSep, newSep string) []string {
	fields := strings.Fields(strings.ReplaceAll(strings.TrimSpace(raw), ",", " "))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		out = append(out, strings.ReplaceAll(f, oldSep, newSep))
	}
	return out
}

func FormatSingboxPortRanges(raw string) []string {
	return formatPortRanges(raw, "-", ":")
}

func FormatDashPortRanges(raw string) []string {
	return formatPortRanges(raw, ":", "-")
}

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

// EnvLookup abstracts environment variable lookup so config resolution is pure and testable.
type EnvLookup func(key string) (string, bool)

func envGet(env EnvLookup, key string) string {
	if env == nil {
		return ""
	}
	v, _ := env(key)
	return v
}

// InitBaseConfig initializes a base Config for baseDir using env and legacy flat-file fallbacks.
// It creates and secures baseDir, ensures a persistent UUID, and leaves port allocation/normalization to callers.
func InitBaseConfig(baseDir string, env EnvLookup) (*Config, error) {
	if strings.TrimSpace(baseDir) == "" {
		var err error
		baseDir, err = BaseDir()
		if err != nil {
			return nil, err
		}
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
			envGet(env, "reym"),
			readFileTrim(filepath.Join(baseDir, "ym_vl_re")),
			"apple.com",
		),
		CDNDomain: firstNonEmpty(
			envGet(env, "cdnym"),
			readFileTrim(filepath.Join(baseDir, "cdnym")),
		),
		ALNS:       envGet(env, "alns") == "y",
		HYJumpPort: envGet(env, "hyjpt"),
		HY2Obfs:    strings.TrimSpace(envGet(env, "hy2_obfs")),
		NamePrefix: envGet(env, "name"),
		IPExport:   envGet(env, "ippz"),
		OpenPorts:  envGet(env, "oap") == "y",
		VLESSEnc:   envGet(env, "vless_enc") == "y",
		SubEnabled: envGet(env, "sub") == "y",
		ArgoProto:  envGet(env, "argo"),
		ArgoUDP:    envGet(env, "agqc") == "y",
		ArgoDomain: envGet(env, "agn"),
		ArgoToken:  envGet(env, "agk"),
		WarpRaw:    strings.TrimSpace(envGet(env, "warp")),
		WarpPriv: firstNonEmpty(
			strings.TrimSpace(envGet(env, "warp_priv")),
			readFileTrim(filepath.Join(baseDir, "warp_priv")),
		),
		WarpV6: firstNonEmpty(
			strings.TrimSpace(envGet(env, "warp_v6")),
			readFileTrim(filepath.Join(baseDir, "warp_v6")),
		),
		SnellMode:       strings.TrimSpace(envGet(env, "snell_mode")),
		SnellDNSIPPref:  strings.TrimSpace(envGet(env, "snell_dns_ip_preference")),
		TLSCert:         strings.TrimSpace(envGet(env, "tls_cert")),
		TLSKey:          strings.TrimSpace(envGet(env, "tls_key")),
		BlockPrivate:    true,
		HY2BlockPrivate: true,
		Ports:           make(map[ProtoKey]int),
		Passwords:       make(map[ProtoKey]string),
		Usernames:       make(map[ProtoKey]string),
	}

	if cfip := strings.TrimSpace(envGet(env, "cfip")); cfip != "" {
		cfg.CFIPs = strings.Fields(cfip)
	}

	uuid, err := ensureUUID(baseDir, envGet(env, "uuid"))
	if err != nil {
		return nil, err
	}
	cfg.UUID = uuid
	cfg.SubID = firstNonEmpty(envGet(env, "subid"), uuid)
	return cfg, nil
}

func InitializeFromEnv() (*Config, error) {
	baseDir, err := BaseDir()
	if err != nil {
		return nil, err
	}
	cfg, err := InitBaseConfig(baseDir, os.LookupEnv)
	if err != nil {
		return nil, err
	}

	usedPorts := make(map[int]bool)
	if cfg.SubEnabled {
		p, err := ensurePortAvoiding(baseDir, "subport.log", os.Getenv("subpt"), usedPorts)
		if err != nil {
			return nil, err
		}
		cfg.SubPort = p
		usedPorts[p] = true
	}

	for _, s := range AllProtocolSpecs {
		k := s.Key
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
	if err := cfg.ResolveHY2Obfs(); err != nil {
		return nil, err
	}

	if cfg.ArgoProto != "" {
		argoProto, err := NormalizeArgoProto(cfg.ArgoProto)
		if err != nil {
			return nil, err
		}
		cfg.ArgoProto = argoProto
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
	if cfg.WarpPriv != "" {
		rawRes := firstNonEmpty(
			os.Getenv("warp_res"),
			readFileTrim(filepath.Join(baseDir, "warp_res")),
		)
		if rawRes != "" {
			cfg.WarpRes, err = parseWarpReserved(rawRes)
			if err != nil {
				return nil, err
			}
		}
	}
	if (cfg.WarpPolicy.SingboxEnabled || cfg.WarpPolicy.XrayEnabled) &&
		cfg.WarpPriv != "" {
		warpV6 := net.ParseIP(cfg.WarpV6)
		if warpV6 == nil || warpV6.To4() != nil {
			return nil, fmt.Errorf(
				"warp_v6 must be an IPv6 address without a prefix",
			)
		}
		if len(cfg.WarpRes) != 3 {
			return nil, fmt.Errorf(
				"warp_res must contain three comma-separated bytes",
			)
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

func (c *Config) ResolveHY2Obfs() error {
	if c == nil {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(c.HY2Obfs), "auto") {
		return nil
	}
	if strings.TrimSpace(c.BaseDir) == "" {
		return fmt.Errorf("cannot resolve hy2_obfs=auto without a base directory")
	}
	path := filepath.Join(c.BaseDir, "obfs_hy2")
	if existing := readFileTrim(path); existing != "" && !strings.EqualFold(existing, "auto") {
		c.HY2Obfs = existing
		return nil
	}
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("generate Hysteria2 obfs secret: %w", err)
	}
	val := hex.EncodeToString(raw[:])
	if err := WriteFileAtomic(path, []byte(val+"\n"), 0o600); err != nil {
		return fmt.Errorf("persist Hysteria2 obfs secret: %w", err)
	}
	c.HY2Obfs = val
	return nil
}

func validSNIHostname(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " \t\r\n/\\:*") {
		return false
	}
	if net.ParseIP(name) != nil {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
			if !ok || (r == '-' && (i == 0 || i == len(label)-1)) {
				return false
			}
		}
	}
	return true
}

func ValidateSubID(id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("subscription token (subid) must not be empty")
	}
	if strings.ContainsAny(id, "/\\\r\n\x00") ||
		strings.Contains(id, "..") ||
		id == "." ||
		!filepath.IsLocal(id) ||
		filepath.Base(id) != id {
		return fmt.Errorf("invalid subscription token %q: must be a single safe path segment", id)
	}
	return nil
}

type portRange struct {
	start int
	end   int
}

func parsePortStrict(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

func parseHY2JumpPortRanges(raw string) ([]portRange, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	switch strings.ToLower(trimmed) {
	case "off", "none", "-", "false", "0":
		return nil, nil
	}
	fields := strings.Fields(strings.ReplaceAll(trimmed, ",", " "))
	if len(fields) == 0 {
		return nil, fmt.Errorf("invalid hy2_jump_ports %q", raw)
	}
	ranges := make([]portRange, 0, len(fields))
	for _, f := range fields {
		norm := strings.ReplaceAll(f, "-", ":")
		if strings.Contains(norm, ":") {
			parts := strings.Split(norm, ":")
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid hy2_jump_ports range %q", f)
			}
			start, err1 := parsePortStrict(parts[0])
			end, err2 := parsePortStrict(parts[1])
			if err1 != nil || err2 != nil || start > end {
				return nil, fmt.Errorf("invalid hy2_jump_ports range %q", f)
			}
			ranges = append(ranges, portRange{start: start, end: end})
			continue
		}
		p, err := parsePortStrict(norm)
		if err != nil {
			return nil, fmt.Errorf("invalid hy2_jump_ports port %q", f)
		}
		ranges = append(ranges, portRange{start: p, end: p})
	}
	return ranges, nil
}

func ValidateConfig(c *Config) error {
	if c == nil {
		return fmt.Errorf("config must not be nil")
	}
	for name, val := range map[string]string{
		"reality_sni":    c.RealitySNI,
		"tls_cert":       c.TLSCert,
		"tls_key":        c.TLSKey,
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
	if (strings.TrimSpace(c.TLSCert) == "") != (strings.TrimSpace(c.TLSKey) == "") {
		return fmt.Errorf("tls_cert and tls_key must both be set")
	}
	if c.RealitySNI != "" && !validSNIHostname(c.RealitySNI) {
		return fmt.Errorf("reality_sni must be a bare hostname (no IP, port, wildcard, or path): %q", c.RealitySNI)
	}
	if c.NeedsSNI() && strings.TrimSpace(c.RealitySNI) == "" {
		return fmt.Errorf("reality_sni is required when an SNI-based protocol is enabled")
	}
	if err := c.ValidateACME(); err != nil {
		return err
	}
	if c.IPExport != "" && c.IPExport != "4" && c.IPExport != "6" {
		return fmt.Errorf("unsupported ip export stack %q (use 4, 6, or empty)", c.IPExport)
	}
	if c.WarpRaw != "" && !c.WarpPolicy.SingboxEnabled && !c.WarpPolicy.XrayEnabled {
		return fmt.Errorf("unsupported warp mode %q", c.WarpRaw)
	}
	if (c.WarpPolicy.SingboxEnabled || c.WarpPolicy.XrayEnabled) && c.WarpPriv != "" {
		warpV6 := net.ParseIP(c.WarpV6)
		if warpV6 == nil || warpV6.To4() != nil {
			return fmt.Errorf("warp_v6 must be an IPv6 address without a prefix")
		}
	}
	argoProto, err := NormalizeArgoProto(c.ArgoProto)
	if err != nil {
		return err
	}
	if !c.VLESSEnc {
		if c.Ports[ProtoVHPT] > 0 {
			return fmt.Errorf("vless-httpupgrade (vhpt) requires vless_enc because it has no outer TLS/REALITY layer")
		}
		if c.Ports[ProtoVWPT] > 0 && argoProto != string(ProtoVWPT) {
			return fmt.Errorf("vless-ws (vwpt) without Argo tunnel requires vless_enc because it has no outer TLS/REALITY layer")
		}
		if c.Ports[ProtoVXPT] > 0 && argoProto != string(ProtoVXPT) {
			return fmt.Errorf("vless-xhttp (vxpt) without Argo tunnel requires vless_enc because it has no outer TLS/REALITY layer")
		}
	}
	if _, err := parseHY2JumpPortRanges(c.HYJumpPort); err != nil {
		return err
	}
	usedPorts := make(map[int]string, len(c.Ports)+1)
	for _, s := range AllProtocolSpecs {
		k := s.Key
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
	if jump := EffectiveHY2JumpPorts(c); jump != "" {
		ranges, err := parseHY2JumpPortRanges(jump)
		if err != nil {
			return err
		}
		for _, k := range []ProtoKey{ProtoTUPT, ProtoXUPT} {
			p := c.Ports[k]
			if p <= 0 {
				continue
			}
			for _, r := range ranges {
				if p >= r.start && p <= r.end {
					return fmt.Errorf(
						"hy2_jump_ports range %d:%d overlaps with UDP protocol %s port %d",
						r.start, r.end, k, p,
					)
				}
			}
		}
	}
	if c.SubEnabled {
		if err := ValidateSubID(c.SubID); err != nil {
			return err
		}
		if c.SubPort < 1 || c.SubPort > 65535 {
			return fmt.Errorf("invalid subscription port %d", c.SubPort)
		}
		if prev, dup := usedPorts[c.SubPort]; dup {
			return fmt.Errorf("subscription port %d conflicts with protocol %s", c.SubPort, prev)
		}
	} else if c.SubID != "" {
		if err := ValidateSubID(c.SubID); err != nil {
			return err
		}
	}
	return nil
}

func ParseWarpPolicy(mode string) WarpPolicy {
	all := []string{"0.0.0.0/0", "::/0"}
	v4 := []string{"0.0.0.0/0"}
	v6 := []string{"::/0"}

	p := WarpPolicy{
		SingboxStrat: "ipv4_only",
		XrayStrat:    "ForceIPv4",
	}
	i := 0
	for i < len(mode) {
		ch := mode[i]
		if ch != 's' && ch != 'x' {
			return WarpPolicy{SingboxStrat: "ipv4_only", XrayStrat: "ForceIPv4"}
		}
		i++
		var fam byte
		if i < len(mode) && (mode[i] == '4' || mode[i] == '6') {
			fam = mode[i]
			i++
		}
		if ch == 's' {
			if p.SingboxEnabled {
				return WarpPolicy{SingboxStrat: "ipv4_only", XrayStrat: "ForceIPv4"}
			}
			p.SingboxEnabled = true
			switch fam {
			case '4':
				p.SingboxIPs, p.SingboxStrat = v4, "prefer_ipv4"
			case '6':
				p.SingboxIPs, p.SingboxStrat = v6, "prefer_ipv6"
			default:
				p.SingboxIPs = all
			}
		} else {
			if p.XrayEnabled {
				return WarpPolicy{SingboxStrat: "ipv4_only", XrayStrat: "ForceIPv4"}
			}
			p.XrayEnabled = true
			switch fam {
			case '4':
				p.XrayIPs, p.XrayStrat = v4, "ForceIPv4"
			case '6':
				p.XrayIPs, p.XrayStrat = v6, "ForceIPv6"
			default:
				p.XrayIPs = all
			}
		}
	}
	return p
}

func parseWarpReserved(raw string) ([]int, error) {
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
			p <= 65535 && (used == nil || !used[p]) {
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
