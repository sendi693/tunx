package sub

type sbClientConfig struct {
	Log          sbLog          `json:"log"`
	Experimental sbExperimental `json:"experimental"`
	HTTPClients  []sbHTTPClient `json:"http_clients,omitempty"`
	DNS          sbDNS          `json:"dns"`
	Inbounds     []sbInbound    `json:"inbounds"`
	Outbounds    []sbOutbound   `json:"outbounds"`
	Route        sbRoute        `json:"route"`
}

// sbExperimental carries runtime state tuning. cache_file persists the
// downloaded rule-sets (geosite-cn, geoip-cn, geosite-apple) so every client
// start does not re-download them from GitHub.
type sbExperimental struct {
	CacheFile sbCacheFile `json:"cache_file"`
}

type sbCacheFile struct {
	Enabled bool `json:"enabled"`
}

type sbLog struct {
	Level     string `json:"level,omitempty"`
	Timestamp bool   `json:"timestamp,omitempty"`
}

type sbHTTPClient struct {
	Tag    string `json:"tag"`
	Detour string `json:"detour,omitempty"`
}

type sbDNS struct {
	Servers  []sbDNSServer `json:"servers"`
	Rules    []sbDNSRule   `json:"rules,omitempty"`
	Strategy string        `json:"strategy,omitempty"`
	Final    string        `json:"final,omitempty"`
}

type sbDNSServer struct {
	Tag    string `json:"tag"`
	Type   string `json:"type"`
	Server string `json:"server,omitempty"`
	Detour string `json:"detour,omitempty"`
}

type sbDNSRule struct {
	Domain       []string `json:"domain,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	RuleSet      []string `json:"rule_set,omitempty"`
	Server       string   `json:"server,omitempty"`
}

type sbInbound struct {
	Type        string   `json:"type"`
	Tag         string   `json:"tag"`
	Listen      string   `json:"listen,omitempty"`
	ListenPort  int      `json:"listen_port,omitempty"`
	Address     []string `json:"address,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	AutoRoute   bool     `json:"auto_route,omitempty"`
	StrictRoute bool     `json:"strict_route,omitempty"`
}

type sbOutbound struct {
	UDPOverTCP        bool         `json:"udp_over_tcp,omitempty"`
	Type              string       `json:"type"`
	Tag               string       `json:"tag"`
	Server            string       `json:"server,omitempty"`
	ServerPort        int          `json:"server_port,omitempty"`
	ServerPorts       []string     `json:"server_ports,omitempty"`
	HopInterval       string       `json:"hop_interval,omitempty"`
	UUID              string       `json:"uuid,omitempty"`
	Flow              string       `json:"flow,omitempty"`
	Security          string       `json:"security,omitempty"`
	Method            string       `json:"method,omitempty"`
	Username          string       `json:"username,omitempty"`
	Password          string       `json:"password,omitempty"`
	Version           int          `json:"version,omitempty"`
	Detour            string       `json:"detour,omitempty"`
	CongestionControl string       `json:"congestion_control,omitempty"`
	Obfs              *sbObfs      `json:"obfs,omitempty"`
	TLS               *sbTLSConfig `json:"tls,omitempty"`
	Transport         *sbTransport `json:"transport,omitempty"`
	Outbounds         []string     `json:"outbounds,omitempty"`
	Default           string       `json:"default,omitempty"`
	URL               string       `json:"url,omitempty"`
	Interval          string       `json:"interval,omitempty"`
	Tolerance         int          `json:"tolerance,omitempty"`
	IdleTimeout       string       `json:"idle_timeout,omitempty"`
}

type sbTLSConfig struct {
	Certificate                string           `json:"certificate,omitempty"`
	Enabled                    bool             `json:"enabled"`
	ServerName                 string           `json:"server_name,omitempty"`
	Insecure                   bool             `json:"insecure,omitempty"`
	ALPN                       []string         `json:"alpn,omitempty"`
	CertificatePublicKeySHA256 []string         `json:"certificate_public_key_sha256,omitempty"`
	UTLS                       *sbUTLSConfig    `json:"utls,omitempty"`
	Reality                    *sbRealityConfig `json:"reality,omitempty"`
}

type sbUTLSConfig struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type sbRealityConfig struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
}

type sbTransport struct {
	Type    string            `json:"type"`
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type sbObfs struct {
	Type     string `json:"type"`
	Password string `json:"password,omitempty"`
}

type sbRoute struct {
	DefaultHTTPClient     string        `json:"default_http_client,omitempty"`
	RuleSet               []sbRuleSet   `json:"rule_set,omitempty"`
	Rules                 []sbRouteRule `json:"rules,omitempty"`
	DefaultDomainResolver string        `json:"default_domain_resolver,omitempty"`
	Final                 string        `json:"final,omitempty"`
	AutoDetectInterface   bool          `json:"auto_detect_interface,omitempty"`
}

type sbRuleSet struct {
	Tag        string `json:"tag"`
	Type       string `json:"type"`
	Format     string `json:"format,omitempty"`
	URL        string `json:"url,omitempty"`
	HTTPClient string `json:"http_client,omitempty"`
}

type sbRouteRule struct {
	Action       string        `json:"action,omitempty"`
	Type         string        `json:"type,omitempty"`
	Mode         string        `json:"mode,omitempty"`
	Protocol     string        `json:"protocol,omitempty"`
	IPIsPrivate  bool          `json:"ip_is_private,omitempty"`
	IPCIDR       []string      `json:"ip_cidr,omitempty"`
	Domain       []string      `json:"domain,omitempty"`
	DomainSuffix []string      `json:"domain_suffix,omitempty"`
	RuleSet      []string      `json:"rule_set,omitempty"`
	ProcessName  []string      `json:"process_name,omitempty"`
	PackageName  []string      `json:"package_name,omitempty"`
	Rules        []sbRouteRule `json:"rules,omitempty"`
	Outbound     string        `json:"outbound,omitempty"`
}
