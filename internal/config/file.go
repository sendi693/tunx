package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FriendlyToProtoKey maps human-readable config/CLI names to internal ProtoKey.
var FriendlyToProtoKey = map[string]ProtoKey{
	"vless_reality":       ProtoVLPT,
	"vless_xhttp_reality": ProtoXHPT,
	"vless_xhttp":         ProtoVXPT,
	"vless_ws":            ProtoVWPT,
	"vless_xhttp_h3":      ProtoXUPT,
	"vless_xhttp_h2":      ProtoXCPT,
	"vless_ws_tls":        ProtoVWST,
	"vless_grpc_reality":  ProtoVGRT,
	"vless_httpupgrade":   ProtoVHPT,
	"trojan_reality":      ProtoTRRP,
	"vmess_ws":            ProtoVMPT,
	"vmess_ws_tls":        ProtoVMST,
	"trojan":              ProtoTRPT,
	"hysteria2":           ProtoHYPT,
	"tuic":                ProtoTUPT,
	"anytls":              ProtoANPT,
	"any_reality":         ProtoARPT,
	"naive":               ProtoNVPT,
	"shadowtls":           ProtoSTPT,
	"ss2022":              ProtoSSPT,
	"socks5":              ProtoSOPT,
	"mixed":               ProtoMXPT,
	"http":                ProtoHTPT,
	"snell":               ProtoSNPT,
}

var protoKeyToFriendly = func() map[ProtoKey]string {
	m := make(map[ProtoKey]string, len(FriendlyToProtoKey))
	for k, v := range FriendlyToProtoKey {
		m[v] = k
	}
	return m
}()

// ArgoConfig represents Cloudflare Argo tunnel settings in ~/.tunx/tunx.json.
type ArgoConfig struct {
	Protocol string `json:"protocol,omitempty"`
	UDP      bool   `json:"udp,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Token    string `json:"token,omitempty"`
}

// FileConfig represents ~/.tunx/tunx.json.
type FileConfig struct {
	Protocols    map[string]int `json:"protocols"`
	Subscription struct {
		Enabled bool   `json:"enabled"`
		Port    int    `json:"port,omitempty"`
		Token   string `json:"token,omitempty"`
	} `json:"subscription"`
	RealitySNI        string      `json:"reality_sni,omitempty"`
	Warp              string      `json:"warp,omitempty"`
	HY2JumpPorts      string      `json:"hy2_jump_ports,omitempty"`
	HY2Obfs           string      `json:"hy2_obfs,omitempty"`
	CDNDomain         string      `json:"cdn_domain,omitempty"`
	NamePrefix        string      `json:"name_prefix,omitempty"`
	IPExport          string      `json:"ip_export,omitempty"`
	ALNS              bool        `json:"alns,omitempty"`
	VLESSEnc          bool        `json:"vless_enc,omitempty"`
	Hy2_block_private bool        `json:"hy2_block_private,omitempty"`
	SnellMode         string      `json:"snell_mode,omitempty"`
	SnellDNSIPPref    string      `json:"snell_dns_ip_preference,omitempty"`
	CFIPs             []string    `json:"cf_ips,omitempty"`
	Argo              *ArgoConfig `json:"argo,omitempty"`
}

// WriteFileAtomic writes data to path atomically by writing to a temporary file
// in the same directory, syncing it to disk, and renaming it into place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return WriteFileAtomicWithValidate(path, data, perm, nil)
}

// WriteFileAtomicWithValidate writes data to a temporary file in path's directory
// (preserving the file extension), runs an optional validator on the temp path,
// and atomically renames it into place.
func WriteFileAtomicWithValidate(
	path string,
	data []byte,
	perm os.FileMode,
	validate func(tmpPath string) error,
) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	tmp, err := os.CreateTemp(dir, stem+".tmp.*"+ext)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if validate != nil {
		if err := validate(tmpPath); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ConfigFilePath returns ~/.tunx/tunx.json.
func ConfigFilePath(baseDir string) string {
	return filepath.Join(baseDir, "tunx.json")
}

// LoadFileConfig reads ~/.tunx/tunx.json if present.
func LoadFileConfig(baseDir string) (*FileConfig, error) {
	b, err := os.ReadFile(ConfigFilePath(baseDir))
	if err != nil {
		return nil, err
	}
	var fc FileConfig
	if err := json.Unmarshal(b, &fc); err != nil {
		return nil, err
	}
	if fc.Protocols == nil {
		fc.Protocols = make(map[string]int)
	}
	return &fc, nil
}

// SaveToFile writes the current Config to ~/.tunx/tunx.json.
func SaveToFile(c *Config) error {
	fc := FileConfig{
		Protocols:         make(map[string]int),
		RealitySNI:        c.RealitySNI,
		Warp:              c.WarpRaw,
		HY2JumpPorts:      c.HYJumpPort,
		HY2Obfs:           c.HY2Obfs,
		CDNDomain:         c.CDNDomain,
		NamePrefix:        c.NamePrefix,
		IPExport:          c.IPExport,
		ALNS:              c.ALNS,
		VLESSEnc:          c.VLESSEnc,
		Hy2_block_private: c.Hy2_block_private,
		SnellMode:         c.SnellMode,
		SnellDNSIPPref:    c.SnellDNSIPPref,
		CFIPs:             c.CFIPs,
	}
	for k, p := range c.Ports {
		if p > 0 {
			if name, ok := protoKeyToFriendly[k]; ok {
				fc.Protocols[name] = p
			}
		}
	}
	fc.Subscription.Enabled = c.SubEnabled
	fc.Subscription.Port = c.SubPort
	if c.SubID != "" && c.SubID != c.UUID {
		fc.Subscription.Token = c.SubID
	}
	if c.ArgoProto != "" || c.ArgoUDP || c.ArgoDomain != "" ||
		c.ArgoToken != "" {
		fc.Argo = &ArgoConfig{
			Protocol: c.ArgoProto,
			UDP:      c.ArgoUDP,
			Domain:   c.ArgoDomain,
			Token:    c.ArgoToken,
		}
	}

	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(c.BaseDir, 0o700); err != nil {
		return err
	}
	return WriteFileAtomic(ConfigFilePath(c.BaseDir), data, 0o600)
}

// ApplyFileConfig merges ~/.tunx/tunx.json into Config for fields not overridden by env.
func ApplyFileConfig(c *Config, fc *FileConfig) error {
	if fc == nil {
		return nil
	}
	for name, port := range fc.Protocols {
		k, ok := FriendlyToProtoKey[name]
		if !ok || port == 0 {
			continue
		}
		if port < 0 || port > 65535 {
			return fmt.Errorf("protocol %s has invalid port %d", name, port)
		}
		if c.Ports[k] == 0 {
			c.Ports[k] = port
		}
	}
	if !c.SubEnabled && fc.Subscription.Enabled {
		c.SubEnabled = true
		if fc.Subscription.Port != 0 {
			if fc.Subscription.Port < 1 || fc.Subscription.Port > 65535 {
				return fmt.Errorf("invalid subscription port %d", fc.Subscription.Port)
			}
			c.SubPort = fc.Subscription.Port
		} else if c.SubPort == 0 {
			p, err := ensurePort(c.BaseDir, "subport.log", "")
			if err != nil {
				return err
			}
			c.SubPort = p
		}
		if fc.Subscription.Token != "" && os.Getenv("subid") == "" {
			c.SubID = fc.Subscription.Token
		}
	}
	if os.Getenv("reym") == "" && fc.RealitySNI != "" {
		c.RealitySNI = fc.RealitySNI
	}
	if os.Getenv("warp") == "" && fc.Warp != "" {
		c.WarpRaw = strings.TrimSpace(fc.Warp)
		c.WarpPolicy = ParseWarpPolicy(c.WarpRaw)
		if !c.WarpPolicy.SingboxEnabled && !c.WarpPolicy.XrayEnabled {
			return fmt.Errorf("unsupported warp mode %q", fc.Warp)
		}
	}
	if os.Getenv("alns") == "" && fc.ALNS {
		c.ALNS = true
	}
	if os.Getenv("hyjpt") == "" && fc.HY2JumpPorts != "" {
		c.HYJumpPort = fc.HY2JumpPorts
	}
	if os.Getenv("hy2_obfs") == "" && fc.HY2Obfs != "" {
		c.HY2Obfs = fc.HY2Obfs
	}
	if os.Getenv("cdnym") == "" && fc.CDNDomain != "" {
		c.CDNDomain = fc.CDNDomain
	}
	if os.Getenv("name") == "" && fc.NamePrefix != "" {
		c.NamePrefix = fc.NamePrefix
	}
	if os.Getenv("ippz") == "" && fc.IPExport != "" {
		c.IPExport = fc.IPExport
	}
	if os.Getenv("vless_enc") == "" && fc.VLESSEnc {
		c.VLESSEnc = true
	}
	c.Hy2_block_private = fc.Hy2_block_private
	if os.Getenv("snell_mode") == "" && fc.SnellMode != "" {
		mode, err := NormalizeSnellMode(fc.SnellMode)
		if err != nil {
			return err
		}
		c.SnellMode = mode
	}
	if os.Getenv("snell_dns_ip_preference") == "" && fc.SnellDNSIPPref != "" {
		pref, err := NormalizeSnellDNSIPPref(fc.SnellDNSIPPref)
		if err != nil {
			return err
		}
		c.SnellDNSIPPref = pref
	}
	if os.Getenv("cfip") == "" && len(fc.CFIPs) > 0 {
		c.CFIPs = append([]string(nil), fc.CFIPs...)
	}
	if fc.Argo != nil {
		if os.Getenv("argo") == "" && fc.Argo.Protocol != "" {
			c.ArgoProto = fc.Argo.Protocol
		}
		if os.Getenv("agqc") == "" && fc.Argo.UDP {
			c.ArgoUDP = true
		}
		if os.Getenv("agn") == "" && fc.Argo.Domain != "" {
			c.ArgoDomain = fc.Argo.Domain
		}
		if os.Getenv("agk") == "" && fc.Argo.Token != "" {
			c.ArgoToken = fc.Argo.Token
		}
	}
	if err := EnsureCredentials(c); err != nil {
		return err
	}
	return nil
}

// EnsureCredentials allocates or loads independent passwords/usernames for enabled protocols.
func EnsureCredentials(c *Config) error {
	for _, k := range []ProtoKey{ProtoHYPT, ProtoTUPT, ProtoANPT, ProtoARPT, ProtoNVPT, ProtoSOPT, ProtoTRPT, ProtoTRRP, ProtoSTPT, ProtoMXPT, ProtoHTPT, ProtoSNPT} {
		if c.Ports[k] == 0 || c.Passwords[k] != "" {
			continue
		}
		pass, err := ensureSecret(
			c.BaseDir,
			"pass_"+string(k),
			string(k)+"_pass",
			16,
		)
		if err != nil {
			return err
		}
		c.Passwords[k] = pass
	}
	for _, k := range []ProtoKey{ProtoNVPT, ProtoSOPT, ProtoMXPT, ProtoHTPT} {
		if c.Ports[k] == 0 || c.Usernames[k] != "" {
			continue
		}
		user, err := ensureSecret(
			c.BaseDir,
			"user_"+string(k),
			string(k)+"_user",
			8,
		)
		if err != nil {
			return err
		}
		c.Usernames[k] = user
	}
	return nil
}
