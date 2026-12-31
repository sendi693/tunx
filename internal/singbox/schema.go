package singbox

type Config struct {
	Log       *Log       `json:"log,omitempty"`
	DNS       *DNS       `json:"dns,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Route     *Route     `json:"route,omitempty"`
}

type Log struct {
	Disabled  bool   `json:"disabled"`
	Level     string `json:"level,omitempty"`
	Timestamp bool   `json:"timestamp"`
}

type DNS struct {
	Servers []DNSServer `json:"servers,omitempty"`
}

type DNSServer struct {
	Type string `json:"type"`
	Tag  string `json:"tag,omitempty"`
}

type Inbound struct {
	Type              string     `json:"type"`
	Tag               string     `json:"tag,omitempty"`
	Listen            string     `json:"listen,omitempty"`
	ListenPort        int        `json:"listen_port,omitempty"`
	Version           int        `json:"version,omitempty"`
	Users             []User     `json:"users,omitempty"`
	Method            string     `json:"method,omitempty"`
	Password          string     `json:"password,omitempty"`
	CongestionControl string     `json:"congestion_control,omitempty"`
	PaddingScheme     []string   `json:"padding_scheme,omitempty"`
	Transport         *Transport `json:"transport,omitempty"`
	Handshake         *Handshake `json:"handshake,omitempty"`
	StrictMode        bool       `json:"strict_mode,omitempty"`
	Detour            string     `json:"detour,omitempty"`
	TLS               *TLS       `json:"tls,omitempty"`
}

type User struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	UUID     string `json:"uuid,omitempty"`
	AlterID  *int   `json:"alterId,omitempty"`
}

type Transport struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

type Handshake struct {
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
}

type Reality struct {
	Enabled    bool       `json:"enabled"`
	Handshake  *Handshake `json:"handshake,omitempty"`
	PrivateKey string     `json:"private_key"`
	ShortID    []string   `json:"short_id,omitempty"`
}

type TLS struct {
	Enabled         bool     `json:"enabled"`
	ServerName      string   `json:"server_name,omitempty"`
	ALPN            []string `json:"alpn,omitempty"`
	CertificatePath string   `json:"certificate_path,omitempty"`
	KeyPath         string   `json:"key_path,omitempty"`
	Reality         *Reality `json:"reality,omitempty"`
}

type Outbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag,omitempty"`
}

type Route struct {
	Rules []Rule `json:"rules,omitempty"`
	Final string `json:"final,omitempty"`
}

type Rule struct {
	Inbound  []string `json:"inbound,omitempty"`
	Invert   bool     `json:"invert,omitempty"`
	IPCIDR   []string `json:"ip_cidr,omitempty"`
	Action   string   `json:"action,omitempty"`
	Strategy string   `json:"strategy,omitempty"`
	Outbound string   `json:"outbound,omitempty"`
}

type Endpoint struct {
	Type       string          `json:"type"`
	Tag        string          `json:"tag,omitempty"`
	Address    []string        `json:"address,omitempty"`
	PrivateKey string          `json:"private_key,omitempty"`
	Peers      []WireGuardPeer `json:"peers,omitempty"`
}

type WireGuardPeer struct {
	Address    string   `json:"address"`
	Port       int      `json:"port"`
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips,omitempty"`
	Reserved   []int    `json:"reserved,omitempty"`
}
