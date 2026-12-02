package singbox

// Config represents the top-level Sing-box server configuration.
type Config struct {
	Log       *Log       `json:"log,omitempty"`
	DNS       *DNS       `json:"dns,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Route     *Route     `json:"route,omitempty"`
}

// Log configures Sing-box logging output.
type Log struct {
	Disabled  bool   `json:"disabled"`
	Level     string `json:"level,omitempty"`
	Timestamp bool   `json:"timestamp"`
}

// DNS configures Sing-box DNS servers.
type DNS struct {
	Servers []DNSServer `json:"servers,omitempty"`
}

// DNSServer defines a single DNS server entry.
type DNSServer struct {
	Type string `json:"type"`
	Tag  string `json:"tag,omitempty"`
}

// Inbound defines a Sing-box server inbound listener across all supported protocols.
type Inbound struct {
	Type                  string     `json:"type"`
	Tag                   string     `json:"tag,omitempty"`
	Listen                string     `json:"listen,omitempty"`
	ListenPort            int        `json:"listen_port,omitempty"`
	Version               int        `json:"version,omitempty"`
	Users                 []User     `json:"users,omitempty"`
	Method                string     `json:"method,omitempty"`
	Password              string     `json:"password,omitempty"`
	CongestionControl     string     `json:"congestion_control,omitempty"`
	IgnoreClientBandwidth *bool      `json:"ignore_client_bandwidth,omitempty"`
	PaddingScheme         []string   `json:"padding_scheme,omitempty"`
	Masquerade            string     `json:"masquerade,omitempty"`
	Obfs                  *Obfs      `json:"obfs,omitempty"`
	Transport             *Transport `json:"transport,omitempty"`
	Handshake             *Handshake `json:"handshake,omitempty"`
	StrictMode            bool       `json:"strict_mode,omitempty"`
	Detour                string     `json:"detour,omitempty"`
	TLS                   *TLS       `json:"tls,omitempty"`
}

// User represents an inbound authentication credential.
type User struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	UUID     string `json:"uuid,omitempty"`
	AlterID  *int   `json:"alterId,omitempty"`
}

// Transport configures an inbound stream transport (e.g., WebSocket).
type Transport struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

// Obfs configures Hysteria2 Salamander obfuscation.
type Obfs struct {
	Type     string `json:"type"`
	Password string `json:"password,omitempty"`
}

// Handshake configures a TLS/Reality/ShadowTLS handshake target.
type Handshake struct {
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
}

// Reality configures TLS Reality settings for an inbound.
type Reality struct {
	Enabled    bool       `json:"enabled"`
	Handshake  *Handshake `json:"handshake,omitempty"`
	PrivateKey string     `json:"private_key"`
	ShortID    []string   `json:"short_id,omitempty"`
}

// TLS configures server TLS settings for an inbound.
type TLS struct {
	Enabled         bool     `json:"enabled"`
	ServerName      string   `json:"server_name,omitempty"`
	ALPN            []string `json:"alpn,omitempty"`
	CertificatePath string   `json:"certificate_path,omitempty"`
	KeyPath         string   `json:"key_path,omitempty"`
	Reality         *Reality `json:"reality,omitempty"`
}

// Outbound defines a Sing-box outbound.
type Outbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag,omitempty"`
}

// Route defines Sing-box traffic routing rules and default outbound.
type Route struct {
	Rules []Rule `json:"rules,omitempty"`
	Final string `json:"final,omitempty"`
}

// Rule defines a single Sing-box routing rule.
type Rule struct {
	Inbound  []string `json:"inbound,omitempty"`
	Invert   bool     `json:"invert,omitempty"`
	IPCIDR   []string `json:"ip_cidr,omitempty"`
	Action   string   `json:"action,omitempty"`
	Strategy string   `json:"strategy,omitempty"`
	Outbound string   `json:"outbound,omitempty"`
}

// Endpoint defines a Sing-box endpoint (e.g., WireGuard WARP).
type Endpoint struct {
	Type       string          `json:"type"`
	Tag        string          `json:"tag,omitempty"`
	Address    []string        `json:"address,omitempty"`
	PrivateKey string          `json:"private_key,omitempty"`
	Peers      []WireGuardPeer `json:"peers,omitempty"`
}

// WireGuardPeer defines a WireGuard peer inside an Endpoint.
type WireGuardPeer struct {
	Address    string   `json:"address"`
	Port       int      `json:"port"`
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips,omitempty"`
	Reserved   []int    `json:"reserved,omitempty"`
}
