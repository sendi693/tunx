package xray

type Config struct {
	Log       *Log       `json:"log,omitempty"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Routing   *Routing   `json:"routing,omitempty"`
}

type Log struct {
	LogLevel string `json:"loglevel,omitempty"`
}

type Inbound struct {
	Tag            string           `json:"tag,omitempty"`
	Listen         string           `json:"listen,omitempty"`
	Port           int              `json:"port,omitempty"`
	Protocol       string           `json:"protocol"`
	Settings       *InboundSettings `json:"settings,omitempty"`
	StreamSettings *StreamSettings  `json:"streamSettings,omitempty"`
	Sniffing       *Sniffing        `json:"sniffing,omitempty"`
}

type InboundSettings struct {
	Clients    []InboundClient `json:"clients,omitempty"`
	Decryption string          `json:"decryption,omitempty"`
}

type InboundClient struct {
	ID       string `json:"id,omitempty"`
	Flow     string `json:"flow,omitempty"`
	Password string `json:"password,omitempty"`
}

type Sniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride,omitempty"`
	MetadataOnly bool     `json:"metadataOnly"`
}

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

type FallbackLimit struct {
	AfterBytes       int `json:"afterBytes"`
	BytesPerSec      int `json:"bytesPerSec"`
	BurstBytesPerSec int `json:"burstBytesPerSec"`
}

type TLSSettings struct {
	ALPN         []string         `json:"alpn,omitempty"`
	Certificates []TLSCertificate `json:"certificates,omitempty"`
}

type TLSCertificate struct {
	CertificateFile string `json:"certificateFile,omitempty"`
	KeyFile         string `json:"keyFile,omitempty"`
}

type WSSettings struct {
	Path string `json:"path,omitempty"`
}

type GRPCSettings struct {
	ServiceName string `json:"serviceName,omitempty"`
}

type XHTTPSettings struct {
	Path          string `json:"path,omitempty"`
	Mode          string `json:"mode,omitempty"`
	XPaddingBytes string `json:"xPaddingBytes,omitempty"`
}

type HTTPUpgradeSettings struct {
	Path string `json:"path,omitempty"`
}

type Sockopt struct {
	DomainStrategy string `json:"domainStrategy,omitempty"`
	DialerProxy    string `json:"dialerProxy,omitempty"`
}

type Outbound struct {
	Tag            string            `json:"tag,omitempty"`
	Protocol       string            `json:"protocol"`
	Settings       *OutboundSettings `json:"settings,omitempty"`
	StreamSettings *StreamSettings   `json:"streamSettings,omitempty"`
}

type OutboundSettings struct {
	SecretKey   string          `json:"secretKey,omitempty"`
	Address     []string        `json:"address,omitempty"`
	Peers       []WireGuardPeer `json:"peers,omitempty"`
	NoKernelTun bool            `json:"noKernelTun,omitempty"`
	Reserved    []int           `json:"reserved,omitempty"`
}

type WireGuardPeer struct {
	PublicKey  string   `json:"publicKey,omitempty"`
	AllowedIPs []string `json:"allowedIPs,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
}

type Routing struct {
	DomainStrategy string `json:"domainStrategy,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

type Rule struct {
	Type        string   `json:"type,omitempty"`
	IP          []string `json:"ip,omitempty"`
	Network     string   `json:"network,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
}
