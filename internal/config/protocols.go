package config

// ProtocolSpec is the single source of truth for every protocol supported by tunx.
type ProtocolSpec struct {
	Key          ProtoKey
	FriendlyName string
	CLIFlag      string
	Description  string
	Core         string // "hysteria2" | "xray" | "sing-box" | "snell"
	NeedsSNI     bool
	NeedsPass    bool
	NeedsUser    bool
}

// AllProtocolSpecs lists every supported protocol in canonical order.
var AllProtocolSpecs = []ProtocolSpec{
	// Xray-core protocols
	{Key: ProtoVLPT, FriendlyName: "vless_reality", CLIFlag: "vless-reality", Description: "VLESS-TCP-Reality port", Core: "xray", NeedsSNI: true},
	{Key: ProtoXHPT, FriendlyName: "vless_xhttp_reality", CLIFlag: "vless-xhttp-reality", Description: "VLESS-XHTTP-Reality port", Core: "xray", NeedsSNI: true},
	{Key: ProtoVXPT, FriendlyName: "vless_xhttp", CLIFlag: "vless-xhttp", Description: "VLESS-XHTTP port", Core: "xray"},
	{Key: ProtoVWPT, FriendlyName: "vless_ws", CLIFlag: "vless-ws", Description: "VLESS-WS port", Core: "xray"},
	{Key: ProtoXUPT, FriendlyName: "vless_xhttp_h3", CLIFlag: "vless-xhttp-h3", Description: "VLESS-XHTTP-TLS-H3 port", Core: "xray", NeedsSNI: true},
	{Key: ProtoXCPT, FriendlyName: "vless_xhttp_h2", CLIFlag: "vless-xhttp-h2", Description: "VLESS-XHTTP-TLS-H2 port", Core: "xray", NeedsSNI: true},
	{Key: ProtoVWST, FriendlyName: "vless_ws_tls", CLIFlag: "vless-ws-tls", Description: "VLESS-WS-TLS port", Core: "xray", NeedsSNI: true},
	{Key: ProtoVGRT, FriendlyName: "vless_grpc_reality", CLIFlag: "vless-grpc-reality", Description: "VLESS-gRPC-Reality port", Core: "xray", NeedsSNI: true},
	{Key: ProtoVHPT, FriendlyName: "vless_httpupgrade", CLIFlag: "vless-httpupgrade", Description: "VLESS-HTTPUpgrade port", Core: "xray"},
	{Key: ProtoTRRP, FriendlyName: "trojan_reality", CLIFlag: "trojan-reality", Description: "Trojan-TCP-Reality port", Core: "xray", NeedsSNI: true, NeedsPass: true},

	// Official Hysteria 2 server
	{Key: ProtoHYPT, FriendlyName: "hysteria2", CLIFlag: "hy2", Description: "Hysteria2 port", Core: "hysteria2", NeedsSNI: true, NeedsPass: true},

	// Sing-box protocols
	{Key: ProtoVMPT, FriendlyName: "vmess_ws", CLIFlag: "vmess-ws", Description: "VMess-WS port", Core: "sing-box"},
	{Key: ProtoVMST, FriendlyName: "vmess_ws_tls", CLIFlag: "vmess-ws-tls", Description: "VMess-WS-TLS port", Core: "sing-box", NeedsSNI: true},
	{Key: ProtoTRPT, FriendlyName: "trojan", CLIFlag: "trojan", Description: "Trojan-TCP-TLS port", Core: "sing-box", NeedsSNI: true, NeedsPass: true},
	{Key: ProtoTUPT, FriendlyName: "tuic", CLIFlag: "tuic", Description: "TUIC v5 port", Core: "sing-box", NeedsSNI: true, NeedsPass: true},
	{Key: ProtoANPT, FriendlyName: "anytls", CLIFlag: "anytls", Description: "AnyTLS port", Core: "sing-box", NeedsSNI: true, NeedsPass: true},
	{Key: ProtoARPT, FriendlyName: "any_reality", CLIFlag: "any-reality", Description: "Any-Reality port", Core: "sing-box", NeedsSNI: true, NeedsPass: true},
	{Key: ProtoNVPT, FriendlyName: "naive", CLIFlag: "naive", Description: "NaiveProxy port", Core: "naive", NeedsSNI: true, NeedsPass: true, NeedsUser: true},
	{Key: ProtoSTPT, FriendlyName: "shadowtls", CLIFlag: "shadowtls", Description: "ShadowTLS v3 + Shadowsocks-2022 port", Core: "sing-box", NeedsSNI: true, NeedsPass: true},
	{Key: ProtoSSPT, FriendlyName: "ss2022", CLIFlag: "ss2022", Description: "Shadowsocks-2022 port", Core: "sing-box"},
	{Key: ProtoSOPT, FriendlyName: "socks5", CLIFlag: "socks5", Description: "SOCKS5 port", Core: "sing-box", NeedsPass: true, NeedsUser: true},
	{Key: ProtoMXPT, FriendlyName: "mixed", CLIFlag: "mixed", Description: "Mixed (SOCKS5 + HTTP) port", Core: "sing-box", NeedsPass: true, NeedsUser: true},
	{Key: ProtoHTPT, FriendlyName: "http", CLIFlag: "http", Description: "HTTP(S) proxy port", Core: "sing-box", NeedsSNI: true, NeedsPass: true, NeedsUser: true},

	// Snell v6
	{Key: ProtoSNPT, FriendlyName: "snell", CLIFlag: "snell", Description: "Snell v6 port", Core: "snell", NeedsPass: true},
}

// FriendlyToProtoKey maps human-readable config/CLI names to internal ProtoKey.
var FriendlyToProtoKey = func() map[string]ProtoKey {
	m := make(map[string]ProtoKey, len(AllProtocolSpecs))
	for _, s := range AllProtocolSpecs {
		m[s.FriendlyName] = s.Key
	}
	return m
}()

var protoKeyToFriendly = func() map[ProtoKey]string {
	m := make(map[ProtoKey]string, len(AllProtocolSpecs))
	for _, s := range AllProtocolSpecs {
		m[s.Key] = s.FriendlyName
	}
	return m
}()

func (c *Config) hasCore(coreName string) bool {
	if c == nil {
		return false
	}
	for _, s := range AllProtocolSpecs {
		if s.Core == coreName && c.Ports[s.Key] > 0 {
			return true
		}
	}
	return false
}

// HasXray returns true if any Xray-core protocol is enabled.
func (c *Config) HasXray() bool { return c.hasCore("xray") }

func (c *Config) HasHysteria2() bool { return c.hasCore("hysteria2") }

// HasSingbox returns true if any Sing-box protocol is enabled.
func (c *Config) HasSingbox() bool { return c.hasCore("sing-box") }

// HasSnell returns true if Snell v6 is enabled.
func (c *Config) HasSnell() bool { return c.hasCore("snell") }

// HasNaive returns true if the standalone Caddy/NaiveProxy server is enabled.
func (c *Config) HasNaive() bool { return c.hasCore("naive") }

// NeedsSNI returns true if any enabled protocol uses TLS or Reality SNI.
func (c *Config) NeedsSNI() bool {
	if c == nil {
		return false
	}
	for _, s := range AllProtocolSpecs {
		if s.NeedsSNI && c.Ports[s.Key] > 0 {
			return true
		}
	}
	return false
}
