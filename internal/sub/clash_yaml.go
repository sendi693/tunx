package sub

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

type clashConfig struct {
	MixedPort     int                          `yaml:"mixed-port"`
	AllowLAN      bool                         `yaml:"allow-lan"`
	Mode          string                       `yaml:"mode"`
	LogLevel      string                       `yaml:"log-level"`
	IPv6          bool                         `yaml:"ipv6"`
	UnifiedDelay  bool                         `yaml:"unified-delay"`
	TCPConcurrent bool                         `yaml:"tcp-concurrent"`
	DNS           clashDNS                     `yaml:"dns"`
	Proxies       []clashProxy                 `yaml:"proxies"`
	ProxyGroups   []clashProxyGroup            `yaml:"proxy-groups"`
	RuleProviders map[string]clashRuleProvider `yaml:"rule-providers"`
	Rules         []string                     `yaml:"rules"`
}

type clashRuleProvider struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	URL      string `yaml:"url"`
	Path     string `yaml:"path"`
	Interval int    `yaml:"interval"`
}

type clashDNS struct {
	Enable                bool                  `yaml:"enable"`
	Listen                string                `yaml:"listen"`
	IPv6                  bool                  `yaml:"ipv6"`
	PreferH3              bool                  `yaml:"prefer-h3"`
	RespectRules          bool                  `yaml:"respect-rules"`
	UseSystemHosts        bool                  `yaml:"use-system-hosts"`
	CacheAlgorithm        string                `yaml:"cache-algorithm"`
	EnhancedMode          string                `yaml:"enhanced-mode"`
	FakeIPRange           string                `yaml:"fake-ip-range"`
	FakeIPFilter          []string              `yaml:"fake-ip-filter"`
	DefaultNameserver     []string              `yaml:"default-nameserver"`
	ProxyServerNameserver []string              `yaml:"proxy-server-nameserver"`
	DirectNameserver      []string              `yaml:"direct-nameserver"`
	Nameserver            []string              `yaml:"nameserver"`
	NameserverPolicy      clashNameserverPolicy `yaml:"nameserver-policy"`
}

type clashNameserverPolicyEntry struct {
	Key    string
	Values []string
}

// clashNameserverPolicy marshals as a YAML mapping with deterministic key order.
type clashNameserverPolicy []clashNameserverPolicyEntry

func (p clashNameserverPolicy) MarshalYAML() (any, error) {
	node := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
	}
	for _, entry := range p {
		keyNode := &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: entry.Key,
		}
		valNode := &yaml.Node{
			Kind: yaml.SequenceNode,
			Tag:  "!!seq",
		}
		for _, v := range entry.Values {
			valNode.Content = append(valNode.Content, &yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: v,
			})
		}
		node.Content = append(node.Content, keyNode, valNode)
	}
	return node, nil
}

func (p *clashNameserverPolicy) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf(
			"nameserver-policy: expected mapping node, got %v",
			value.Kind,
		)
	}
	entries := make(clashNameserverPolicy, 0, len(value.Content)/2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		var vals []string
		if err := value.Content[i+1].Decode(&vals); err != nil {
			return err
		}
		entries = append(entries, clashNameserverPolicyEntry{
			Key:    value.Content[i].Value,
			Values: vals,
		})
	}
	*p = entries
	return nil
}

type clashProxy struct {
	Name                 string              `yaml:"name"`
	Type                 string              `yaml:"type"`
	Server               string              `yaml:"server"`
	Port                 int                 `yaml:"port"`
	Ports                string              `yaml:"ports,omitempty"`
	HopInterval          int                 `yaml:"hop-interval,omitempty"`
	UUID                 string              `yaml:"uuid,omitempty"`
	AlterID              *int                `yaml:"alterId,omitempty"`
	Cipher               string              `yaml:"cipher,omitempty"`
	Username             string              `yaml:"username,omitempty"`
	Password             string              `yaml:"password,omitempty"`
	PSK                  string              `yaml:"psk,omitempty"`
	Version              int                 `yaml:"version,omitempty"`
	Mode                 string              `yaml:"mode,omitempty"`
	Reuse                *bool               `yaml:"reuse,omitempty"`
	Encryption           string              `yaml:"encryption,omitempty"`
	Network              string              `yaml:"network,omitempty"`
	TLS                  *bool               `yaml:"tls,omitempty"`
	UDP                  bool                `yaml:"udp,omitempty"`
	Flow                 string              `yaml:"flow,omitempty"`
	PacketEncoding       string              `yaml:"packet-encoding,omitempty"`
	Servername           string              `yaml:"servername,omitempty"`
	SNI                  string              `yaml:"sni,omitempty"`
	ALPN                 []string            `yaml:"alpn,omitempty"`
	ClientFingerprint    string              `yaml:"client-fingerprint,omitempty"`
	Fingerprint          string              `yaml:"fingerprint,omitempty"`
	SkipCertVerify       bool                `yaml:"skip-cert-verify,omitempty"`
	CongestionController string              `yaml:"congestion-controller,omitempty"`
	Obfs                 string              `yaml:"obfs,omitempty"`
	ObfsPassword         string              `yaml:"obfs-password,omitempty"`
	Plugin               string              `yaml:"plugin,omitempty"`
	PluginOpts           *clashShadowTLSOpts `yaml:"plugin-opts,omitempty"`
	WSOpts               *clashWSOpts        `yaml:"ws-opts,omitempty"`
	GRPCOpts             *clashGRPCOpts      `yaml:"grpc-opts,omitempty"`
	RealityOpts          *clashRealityOpts   `yaml:"reality-opts,omitempty"`
}

type clashRealityOpts struct {
	PublicKey             string `yaml:"public-key"`
	ShortID               string `yaml:"short-id"`
	SupportX25519MLKEM768 bool   `yaml:"support-x25519mlkem768,omitempty"`
}

type clashWSOpts struct {
	Path    string            `yaml:"path,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

type clashGRPCOpts struct {
	GRPCServiceName string `yaml:"grpc-service-name,omitempty"`
}

type clashShadowTLSOpts struct {
	Host     string `yaml:"host,omitempty"`
	Password string `yaml:"password,omitempty"`
	Version  int    `yaml:"version,omitempty"`
}

type clashProxyGroup struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	URL       string   `yaml:"url,omitempty"`
	Interval  int      `yaml:"interval,omitempty"`
	Tolerance int      `yaml:"tolerance,omitempty"`
	Lazy      bool     `yaml:"lazy,omitempty"`
	Proxies   []string `yaml:"proxies"`
}

func buildClashYAML(proxies []clashProxy, names []string) ([]byte, error) {
	if proxies == nil {
		proxies = []clashProxy{}
	}
	if names == nil {
		names = []string{}
	}

	directDoH := []string{
		"https://223.5.5.5/dns-query",
		"https://1.12.12.12/dns-query",
	}

	// Apple routing and DNS follow the remote rule sets instead of broad suffixes.
	directSuffixes := append([]string{}, douyinDirectDomainSuffixes...)
	directSuffixes = append(directSuffixes, deepseekDirectDomainSuffixes...)

	policyKeys := []string{
		"+.cn",
		"+.qq.com",
		"+.taobao.com",
		"+.jd.com",
		"+.bilibili.com",
		"+.baidu.com",
		"+.163.com",
		"+.waveshare.net",
		"docs.waveshare.net",
		"rule-set:loyalsoldier-direct",
		"rule-set:loyalsoldier-direct-cdn",
		"rule-set:loyalsoldier-apple",
		"rule-set:loyalsoldier-apple-cdn",
		"rule-set:loyalsoldier-icloud",
		"rule-set:loyalsoldier-icloud-cdn",
	}
	for _, d := range directSuffixes {
		policyKeys = append(policyKeys, "+."+d)
	}
	policies := make(clashNameserverPolicy, 0, len(policyKeys))
	for _, k := range policyKeys {
		policies = append(
			policies,
			clashNameserverPolicyEntry{Key: k, Values: directDoH},
		)
	}

	rules := []string{
		"IP-CIDR,127.0.0.0/8,🎯 DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,🎯 DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,🎯 DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,🎯 DIRECT,no-resolve",
		"IP-CIDR,223.5.5.5/32,🎯 DIRECT,no-resolve",
		"IP-CIDR,119.29.29.29/32,🎯 DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,🎯 DIRECT,no-resolve",
		"DOMAIN,dns.alidns.com,🎯 DIRECT",
		"DOMAIN,doh.pub,🎯 DIRECT",
		"DOMAIN,dns.google,🚀 PROXY",
		"IP-CIDR,1.1.1.1/32,🚀 PROXY,no-resolve",
		"IP-CIDR,8.8.8.8/32,🚀 PROXY,no-resolve",
		"IP-CIDR,8.8.4.4/32,🚀 PROXY,no-resolve",
	}
	for _, d := range aiProxyDomainSuffixes {
		rules = append(rules, "DOMAIN-SUFFIX,"+d+",🚀 PROXY")
	}
	for _, d := range aiProxyExactDomains {
		rules = append(rules, "DOMAIN,"+d+",🚀 PROXY")
	}
	for _, d := range directSuffixes {
		rules = append(rules, "DOMAIN-SUFFIX,"+d+",🎯 DIRECT")
	}
	rules = append(rules,
		"DOMAIN-SUFFIX,cn,🎯 DIRECT",
		"DOMAIN-SUFFIX,waveshare.net,🎯 DIRECT",
		"DOMAIN,docs.waveshare.net,🎯 DIRECT",
		"RULE-SET,loyalsoldier-direct,🎯 DIRECT",
		"RULE-SET,loyalsoldier-apple,🎯 DIRECT",
		"RULE-SET,loyalsoldier-apple-cdn,🎯 DIRECT",
		"RULE-SET,loyalsoldier-icloud,🎯 DIRECT",
		"RULE-SET,loyalsoldier-icloud-cdn,🎯 DIRECT",
		"RULE-SET,loyalsoldier-direct-cdn,🎯 DIRECT",
		"GEOIP,CN,🎯 DIRECT",
		"MATCH,🚀 PROXY",
	)

	cfg := clashConfig{
		MixedPort:     7890,
		AllowLAN:      true,
		Mode:          "rule",
		LogLevel:      "info",
		IPv6:          false,
		UnifiedDelay:  true,
		TCPConcurrent: true,
		DNS: clashDNS{
			Enable:         true,
			Listen:         "0.0.0.0:1053",
			IPv6:           false,
			PreferH3:       false,
			RespectRules:   true,
			UseSystemHosts: false,
			CacheAlgorithm: "arc",
			EnhancedMode:   "fake-ip",
			FakeIPRange:    "198.18.0.1/16",
			FakeIPFilter: []string{
				"+.lan",
				"+.local",
				"+.msftconnecttest.com",
				"+.msftncsi.com",
				"localhost.ptlogin2.qq.com",
				"localhost.sec.qq.com",
				"+.in-addr.arpa",
				"+.ip6.arpa",
				"time.*.com",
				"time.*.gov",
				"pool.ntp.org",
				"+.ntp.*",
				"+.stun.*.*",
				"+.stun.*.*.*",
				"localhost.work.weixin.qq.com",
			},
			DefaultNameserver:     []string{"223.5.5.5", "119.29.29.29"},
			ProxyServerNameserver: directDoH,
			DirectNameserver:      directDoH,
			Nameserver: []string{
				"https://8.8.8.8/dns-query",
				"https://1.1.1.1/dns-query",
			},
			NameserverPolicy: policies,
		},
		Proxies: proxies,
		ProxyGroups: []clashProxyGroup{
			{
				Name:    "🚀 PROXY",
				Type:    "select",
				Proxies: append([]string{"⚡ AUTO"}, names...),
			},
			{
				Name:      "⚡ AUTO",
				Type:      "url-test",
				URL:       "http://www.gstatic.com/generate_204",
				Interval:  600,
				Tolerance: 80,
				Lazy:      true,
				Proxies:   names,
			},
			{
				Name:    "🎯 DIRECT",
				Type:    "select",
				Proxies: []string{"DIRECT"},
			},
		},
		RuleProviders: map[string]clashRuleProvider{
			"loyalsoldier-icloud": {
				Type: "http", Behavior: "domain",
				URL:  "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/icloud.txt",
				Path: "./ruleset/loyalsoldier-icloud.yaml", Interval: 86400,
			},
			"loyalsoldier-icloud-cdn": {
				Type: "http", Behavior: "domain",
				URL:  "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/icloud.txt",
				Path: "./ruleset/loyalsoldier-icloud-cdn.yaml", Interval: 86400,
			},
			"loyalsoldier-apple": {
				Type: "http", Behavior: "domain",
				URL:  "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/apple.txt",
				Path: "./ruleset/loyalsoldier-apple.yaml", Interval: 86400,
			},
			"loyalsoldier-apple-cdn": {
				Type: "http", Behavior: "domain",
				URL:  "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt",
				Path: "./ruleset/loyalsoldier-apple-cdn.yaml", Interval: 86400,
			},
			"loyalsoldier-direct": {
				Type: "http", Behavior: "domain",
				URL:  "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt",
				Path: "./ruleset/loyalsoldier-direct.yaml", Interval: 86400,
			},
			"loyalsoldier-direct-cdn": {
				Type: "http", Behavior: "domain",
				URL:  "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
				Path: "./ruleset/loyalsoldier-direct-cdn.yaml", Interval: 86400,
			},
		},
		Rules: rules,
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
