package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

type ArgoConfig struct {
	Protocol string `json:"protocol,omitempty"`
	UDP      bool   `json:"udp,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Token    string `json:"token,omitempty"`
	TokenSet bool   `json:"token_set,omitempty"`
}

type FileConfig struct {
	Protocols    map[string]int `json:"protocols"`
	Subscription struct {
		Enabled bool   `json:"enabled"`
		Port    int    `json:"port,omitempty"`
		Token   string `json:"token,omitempty"`
	} `json:"subscription"`
	RealitySNI      string      `json:"reality_sni,omitempty"`
	TLSServerName   string      `json:"tls_server_name,omitempty"`
	TLSCert         string      `json:"tls_cert,omitempty"`
	TLSKey          string      `json:"tls_key,omitempty"`
	ACME            *ACMEConfig `json:"acme,omitempty"`
	DisableRenewal  bool        `json:"disable_renewal,omitempty"`
	Warp            string      `json:"warp,omitempty"`
	HY2JumpPorts    string      `json:"hy2_jump_ports,omitempty"`
	HY2Obfs         string      `json:"hy2_obfs,omitempty"`
	CDNDomain       string      `json:"cdn_domain,omitempty"`
	NamePrefix      string      `json:"name_prefix,omitempty"`
	IPExport        string      `json:"ip_export,omitempty"`
	ALNS            bool        `json:"alns,omitempty"`
	VLESSEnc        bool        `json:"vless_enc,omitempty"`
	BlockPrivate    *bool       `json:"block_private,omitempty"`
	HY2BlockPrivate *bool       `json:"hy2_block_private,omitempty"`
	HY2Realtime     bool        `json:"hy2_realtime,omitempty"`
	SnellMode       string      `json:"snell_mode,omitempty"`
	SnellDNSIPPref  string      `json:"snell_dns_ip_preference,omitempty"`
	CFIPs           []string    `json:"cf_ips,omitempty"`
	Argo            *ArgoConfig `json:"argo,omitempty"`
}

func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return WriteFileAtomicWithValidate(path, data, perm, nil)
}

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

func ConfigFilePath(baseDir string) string {
	return filepath.Join(baseDir, "tunx.json")
}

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

func SaveToFile(c *Config) error {
	fc := FileConfig{
		Protocols:       make(map[string]int),
		RealitySNI:      c.RealitySNI,
		TLSServerName:   c.TLSName,
		TLSCert:         strings.TrimSpace(c.TLSCert),
		TLSKey:          strings.TrimSpace(c.TLSKey),
		ACME:            c.ACME,
		DisableRenewal:  c.DisableRenewal,
		Warp:            c.WarpRaw,
		HY2JumpPorts:    c.HYJumpPort,
		HY2Obfs:         c.HY2Obfs,
		CDNDomain:       c.CDNDomain,
		NamePrefix:      c.NamePrefix,
		IPExport:        c.IPExport,
		ALNS:            c.ALNS,
		VLESSEnc:        c.VLESSEnc,
		BlockPrivate:    boolPtr(c.BlockPrivate),
		HY2BlockPrivate: boolPtr(c.HY2BlockPrivate),
		HY2Realtime:     c.HY2Realtime,
		SnellMode:       c.SnellMode,
		SnellDNSIPPref:  c.SnellDNSIPPref,
		CFIPs:           c.CFIPs,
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

// ValidationError marks user-supplied config errors so HTTP/CLI boundaries can distinguish them from internal failures.
type ValidationError struct {
	Err error
}

func (e ValidationError) Error() string { return e.Err.Error() }
func (e ValidationError) Unwrap() error { return e.Err }

func ApplyFileConfig(c *Config, fc *FileConfig) error {
	return ApplyFileConfigWithEnv(c, fc, os.LookupEnv)
}

func ApplyFileConfigWithEnv(c *Config, fc *FileConfig, env EnvLookup) error {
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
			usedPorts := make(map[int]bool, len(c.Ports))
			for _, p := range c.Ports {
				if p > 0 {
					usedPorts[p] = true
				}
			}
			p, err := ensurePortAvoiding(c.BaseDir, "subport.log", "", usedPorts)
			if err != nil {
				return err
			}
			c.SubPort = p
		}
	}
	if fc.Subscription.Token != "" && (c.SubID == "" || strings.TrimSpace(envGet(env, "subid")) == "") {
		c.SubID = fc.Subscription.Token
	}
	if envGet(env, "reym") == "" && fc.RealitySNI != "" {
		c.RealitySNI = fc.RealitySNI
	}
	if fc.TLSServerName != "" {
		c.TLSName = strings.TrimSpace(fc.TLSServerName)
	}
	if envGet(env, "tls_cert") == "" && fc.TLSCert != "" {
		c.TLSCert = strings.TrimSpace(fc.TLSCert)
	}
	if envGet(env, "tls_key") == "" && fc.TLSKey != "" {
		c.TLSKey = strings.TrimSpace(fc.TLSKey)
	}
	c.ACME, c.DisableRenewal = fc.ACME, fc.DisableRenewal
	if envGet(env, "warp") == "" && fc.Warp != "" {
		c.WarpRaw = strings.TrimSpace(fc.Warp)
		c.WarpPolicy = ParseWarpPolicy(c.WarpRaw)
		if !c.WarpPolicy.SingboxEnabled && !c.WarpPolicy.XrayEnabled {
			return fmt.Errorf("unsupported warp mode %q", fc.Warp)
		}
		if c.WarpPriv != "" && len(c.WarpRes) == 0 {
			rawRes := firstNonEmpty(
				envGet(env, "warp_res"),
				readFileTrim(filepath.Join(c.BaseDir, "warp_res")),
			)
			if rawRes != "" {
				res, err := parseWarpReserved(rawRes)
				if err != nil {
					return err
				}
				c.WarpRes = res
			}
		}
	}
	if envGet(env, "alns") == "" && fc.ALNS {
		c.ALNS = true
	}
	if envGet(env, "hyjpt") == "" && fc.HY2JumpPorts != "" {
		c.HYJumpPort = fc.HY2JumpPorts
	}
	if envGet(env, "hy2_obfs") == "" && fc.HY2Obfs != "" {
		c.HY2Obfs = fc.HY2Obfs
	}
	if envGet(env, "cdnym") == "" && fc.CDNDomain != "" {
		c.CDNDomain = fc.CDNDomain
	}
	if envGet(env, "name") == "" && fc.NamePrefix != "" {
		c.NamePrefix = fc.NamePrefix
	}
	if envGet(env, "ippz") == "" && fc.IPExport != "" {
		c.IPExport = fc.IPExport
	}
	if envGet(env, "vless_enc") == "" && fc.VLESSEnc {
		c.VLESSEnc = true
	}

	if fc.BlockPrivate != nil {
		c.BlockPrivate = *fc.BlockPrivate
	} else {
		c.BlockPrivate = false
	}
	if fc.HY2BlockPrivate != nil {
		c.HY2BlockPrivate = *fc.HY2BlockPrivate
	} else {
		c.HY2BlockPrivate = false
	}
	c.HY2Realtime = fc.HY2Realtime
	if envGet(env, "snell_mode") == "" && fc.SnellMode != "" {
		mode, err := NormalizeSnellMode(fc.SnellMode)
		if err != nil {
			return err
		}
		c.SnellMode = mode
	}
	if envGet(env, "snell_dns_ip_preference") == "" && fc.SnellDNSIPPref != "" {
		pref, err := NormalizeSnellDNSIPPref(fc.SnellDNSIPPref)
		if err != nil {
			return err
		}
		c.SnellDNSIPPref = pref
	}
	if envGet(env, "cfip") == "" && len(fc.CFIPs) > 0 {
		c.CFIPs = append([]string(nil), fc.CFIPs...)
	}
	if fc.Argo != nil {
		if strings.TrimSpace(envGet(env, "argo")) == "" && fc.Argo.Protocol != "" {
			argoProto, err := NormalizeArgoProto(fc.Argo.Protocol)
			if err != nil {
				return err
			}
			c.ArgoProto = argoProto
		}
		if envGet(env, "agqc") == "" && fc.Argo.UDP {
			c.ArgoUDP = true
		}
		if envGet(env, "agn") == "" && fc.Argo.Domain != "" {
			c.ArgoDomain = fc.Argo.Domain
		}
		if envGet(env, "agk") == "" && fc.Argo.Token != "" {
			c.ArgoToken = fc.Argo.Token
		}
	}
	if err := EnsureCredentials(c); err != nil {
		return err
	}
	if err := c.ResolveHY2Obfs(); err != nil {
		return err
	}
	return nil
}

// ResolveFileConfig merges a submitted FileConfig with preserved fields from any existing tunx.json,
// normalizes and validates the resulting Config, and ensures required credentials exist.
func ResolveFileConfig(baseDir string, fc *FileConfig, env EnvLookup) (*Config, error) {
	if fc == nil {
		return nil, ValidationError{Err: errors.New("config payload is required")}
	}
	merged := *fc
	if existing, err := LoadFileConfig(baseDir); err == nil {
		if merged.Argo == nil && existing.Argo != nil {
			merged.Argo = existing.Argo
		} else if merged.Argo != nil && merged.Argo.Protocol != "" && merged.Argo.Token == "" && existing.Argo != nil && existing.Argo.Token != "" {
			cp := *merged.Argo
			cp.Token = existing.Argo.Token
			merged.Argo = &cp
		}
		if merged.CFIPs == nil && len(existing.CFIPs) > 0 {
			merged.CFIPs = existing.CFIPs
		}
		if merged.CDNDomain == "" && existing.CDNDomain != "" {
			merged.CDNDomain = existing.CDNDomain
		}
		if !merged.ALNS && existing.ALNS {
			merged.ALNS = existing.ALNS
		}
		if merged.Subscription.Token == "" && existing.Subscription.Token != "" {
			merged.Subscription.Token = existing.Subscription.Token
		}
		if merged.TLSCert == "" && existing.TLSCert != "" {
			merged.TLSCert = existing.TLSCert
		}
		if merged.TLSServerName == "" && existing.TLSServerName != "" {
			merged.TLSServerName = existing.TLSServerName
		}
		if merged.TLSKey == "" && existing.TLSKey != "" {
			merged.TLSKey = existing.TLSKey
		}
		merged.ACME, merged.DisableRenewal = existing.ACME, existing.DisableRenewal
	}

	cfg, err := InitBaseConfig(baseDir, env)
	if err != nil {
		return nil, err
	}
	cfg.Ports = make(map[ProtoKey]int)
	cfg.SubEnabled = false
	if err := ApplyFileConfigWithEnv(cfg, &merged, env); err != nil {
		return nil, ValidationError{Err: err}
	}
	if merged.Argo != nil && strings.TrimSpace(merged.Argo.Protocol) == "" {
		cfg.ArgoProto = ""
		cfg.ArgoDomain = ""
		cfg.ArgoToken = ""
		cfg.ArgoUDP = false
	}
	if cfg.ArgoProto != "" {
		EnsureArgoTargetPort(cfg)
	}
	if merged.CFIPs != nil && len(merged.CFIPs) == 0 {
		cfg.CFIPs = nil
	}
	if merged.RealitySNI != "" {
		cfg.RealitySNI = strings.TrimSpace(merged.RealitySNI)
	}
	cfg.WarpRaw = strings.TrimSpace(merged.Warp)
	cfg.WarpPolicy = ParseWarpPolicy(cfg.WarpRaw)
	if (cfg.WarpPolicy.SingboxEnabled || cfg.WarpPolicy.XrayEnabled) && cfg.WarpPriv != "" {
		warpV6 := net.ParseIP(cfg.WarpV6)
		if warpV6 == nil || warpV6.To4() != nil {
			return nil, ValidationError{Err: errors.New("warp_v6 must be an IPv6 address without a prefix")}
		}
		rawRes := firstNonEmpty(
			envGet(env, "warp_res"),
			readFileTrim(filepath.Join(cfg.BaseDir, "warp_res")),
		)
		warpRes, err := parseWarpReserved(rawRes)
		if err != nil {
			return nil, ValidationError{Err: err}
		}
		cfg.WarpRes = warpRes
	}
	cfg.HYJumpPort = strings.TrimSpace(merged.HY2JumpPorts)
	cfg.HY2Obfs = strings.TrimSpace(merged.HY2Obfs)
	if err := cfg.ResolveHY2Obfs(); err != nil {
		return nil, err
	}
	cfg.VLESSEnc = merged.VLESSEnc
	cfg.NamePrefix = strings.TrimSpace(merged.NamePrefix)
	cfg.IPExport = strings.TrimSpace(merged.IPExport)
	if merged.SnellMode != "" {
		mode, err := NormalizeSnellMode(merged.SnellMode)
		if err != nil {
			return nil, ValidationError{Err: err}
		}
		cfg.SnellMode = mode
	} else {
		cfg.SnellMode = ""
	}
	if merged.SnellDNSIPPref != "" {
		pref, err := NormalizeSnellDNSIPPref(merged.SnellDNSIPPref)
		if err != nil {
			return nil, ValidationError{Err: err}
		}
		cfg.SnellDNSIPPref = pref
	} else {
		cfg.SnellDNSIPPref = ""
	}

	if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
		return nil, ValidationError{Err: errors.New("at least one protocol must be enabled")}
	}
	if err := ValidateConfig(cfg); err != nil {
		return nil, ValidationError{Err: err}
	}
	if err := EnsureCredentials(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func EnsureCredentials(c *Config) error {
	for _, s := range AllProtocolSpecs {
		if c.Ports[s.Key] == 0 {
			continue
		}
		if s.NeedsPass && c.Passwords[s.Key] == "" {
			pass, err := ensureSecret(c.BaseDir, "pass_"+string(s.Key), string(s.Key)+"_pass", 16)
			if err != nil {
				return err
			}
			c.Passwords[s.Key] = pass
		}
		if s.NeedsUser && c.Usernames[s.Key] == "" {
			user, err := ensureSecret(c.BaseDir, "user_"+string(s.Key), string(s.Key)+"_user", 8)
			if err != nil {
				return err
			}
			c.Usernames[s.Key] = user
		}
	}
	return nil
}

func boolPtr(v bool) *bool { return &v }

// EnsureArgoTargetPort assigns the default loopback port for cfg.ArgoProto if not already configured.
func EnsureArgoTargetPort(cfg *Config) {
	if cfg == nil || cfg.ArgoProto == "" {
		return
	}
	k := ProtoKey(cfg.ArgoProto)
	if cfg.Ports[k] != 0 {
		return
	}
	switch k {
	case ProtoVWPT:
		cfg.Ports[k] = 2086
	case ProtoVMPT:
		cfg.Ports[k] = 2095
	case ProtoVXPT:
		cfg.Ports[k] = 2082
	}
}
