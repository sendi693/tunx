package xray

// Config represents the top-level Xray-core server configuration (xr.json).
type Config struct {
	Log       *Log       `json:"log,omitempty"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Routing   *Routing   `json:"routing,omitempty"`
}

// Log configures Xray-core logging.
type Log struct {
	LogLevel string `json:"loglevel,omitempty"`
}

// Inbound describes a single Xray-core inbound listener.
type Inbound struct {
	Tag            string           `json:"tag,omitempty"`
	Listen         string           `json:"listen,omitempty"`
	Port           int              `json:"port,omitempty"`
	Protocol       string           `json:"protocol"`
	Settings       *InboundSettings `json:"settings,omitempty"`
	StreamSettings *StreamSettings  `json:"streamSettings,omitempty"`
	Sniffing       *Sniffing        `json:"sniffing,omitempty"`
}

// InboundSettings holds protocol-specific inbound settings (VLESS / Trojan).
type InboundSettings struct {
	Clients    []InboundClient `json:"clients,omitempty"`
	Decryption string          `json:"decryption,omitempty"`
}

// InboundClient describes an authorized client on a VLESS or Trojan inbound.
type InboundClient struct {
	ID       string `json:"id,omitempty"`
	Flow     string `json:"flow,omitempty"`
	Password string `json:"password,omitempty"`
}

// Sniffing configures traffic protocol sniffing for an inbound.
type Sniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride,omitempty"`
	MetadataOnly bool     `json:"metadataOnly"`
}

// StreamSettings configures transport, security, and socket options for an inbound or outbound.
type StreamSettings struct {
	Network             string               `json:"network,omitempty"`
	Security            string               `json:"security,omitempty"`
	RealitySettings     *RealitySettings     `json:"realitySettings,omitempty"`
	TLSSettings         *TLSSettings         `json:"tlsSettings,omitempty"`
	WSSettings          *WSSettings          `json:"wsSettings,omitempty"`
	GRPCSettings        *GRPCSettings        `json:"grpcSettings,omitempty"`
	XHTTPSettings       *XHTTPSettings       `json:"xhttpSettings,omitempty"`
	HTTPUpgradeSettings *HTTPUpgradeSettings `json:"httpupgradeSettings,omitempty"`
	Sockopt             *Sockopt             `json:"sockopt,omitempty"`
}

// RealitySettings configures Xray REALITY TLS disguise parameters.
type RealitySettings struct {
	Target                string         `json:"target,omitempty"`
	ServerNames           []string       `json:"serverNames,omitempty"`
	PrivateKey            string         `json:"privateKey,omitempty"`
	ShortIDs              []string       `json:"shortIds,omitempty"`
	MinClientVer          string         `json:"minClientVer,omitempty"`
	MaxTimeDiff           int            `json:"maxTimeDiff,omitempty"`
	LimitFallbackUpload   *FallbackLimit `json:"limitFallbackUpload,omitempty"`
	LimitFallbackDownload *FallbackLimit `json:"limitFallbackDownload,omitempty"`
}

// FallbackLimit throttles REALITY fallback traffic.
type FallbackLimit struct {
	AfterBytes       int `json:"afterBytes"`
	BytesPerSec      int `json:"bytesPerSec"`
	BurstBytesPerSec int `json:"burstBytesPerSec"`
}

// TLSSettings configures standard TLS certificates and ALPN.
type TLSSettings struct {
	ALPN         []string         `json:"alpn,omitempty"`
	Certificates []TLSCertificate `json:"certificates,omitempty"`
}

// TLSCertificate pairs a certificate file path with its private key file path.
type TLSCertificate struct {
	CertificateFile string `json:"certificateFile,omitempty"`
	KeyFile         string `json:"keyFile,omitempty"`
}

// WSSettings configures WebSocket transport.
type WSSettings struct {
	Path string `json:"path,omitempty"`
}

// GRPCSettings configures gRPC transport.
type GRPCSettings struct {
	ServiceName string `json:"serviceName,omitempty"`
}

// XHTTPSettings configures XHTTP (SplitHTTP) transport.
type XHTTPSettings struct {
	Path          string `json:"path,omitempty"`
	Mode          string `json:"mode,omitempty"`
	XPaddingBytes string `json:"xPaddingBytes,omitempty"`
}

// HTTPUpgradeSettings configures HTTPUpgrade transport.
type HTTPUpgradeSettings struct {
	Path string `json:"path,omitempty"`
}

// Sockopt configures outbound socket options.
type Sockopt struct {
	DomainStrategy string `json:"domainStrategy,omitempty"`
	DialerProxy    string `json:"dialerProxy,omitempty"`
}

// Outbound describes a single Xray-core outbound handler.
type Outbound struct {
	Tag            string            `json:"tag,omitempty"`
	Protocol       string            `json:"protocol"`
	Settings       *OutboundSettings `json:"settings,omitempty"`
	StreamSettings *StreamSettings   `json:"streamSettings,omitempty"`
}

// OutboundSettings holds protocol-specific outbound settings (e.g., WireGuard WARP).
type OutboundSettings struct {
	SecretKey   string          `json:"secretKey,omitempty"`
	Address     []string        `json:"address,omitempty"`
	Peers       []WireGuardPeer `json:"peers,omitempty"`
	NoKernelTun bool            `json:"noKernelTun,omitempty"`
	Reserved    []int           `json:"reserved,omitempty"`
}

// WireGuardPeer describes a remote WireGuard peer endpoint.
type WireGuardPeer struct {
	PublicKey  string   `json:"publicKey,omitempty"`
	AllowedIPs []string `json:"allowedIPs,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
}

// Routing configures Xray-core outbound routing rules.
type Routing struct {
	DomainStrategy string `json:"domainStrategy,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule describes a single Xray-core routing rule.
type Rule struct {
	Type        string   `json:"type,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Network     string   `json:"network,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
}
