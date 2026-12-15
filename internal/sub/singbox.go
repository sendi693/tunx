package sub

import "encoding/json"

var aiProxyDomainSuffixes = []string{
	// OpenAI / ChatGPT
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"sora.com",
	"chat.com",
	"ai.com",
	// Anthropic / Claude
	"anthropic.com",
	"anthropic.team",
	"ant.dev",
	"antspace.dev",
	"claude.ai",
	"claude.app",
	"claude.com",
	"claude.dev",
	"claude.new",
	"claude.site",
	"clau.de",
	"chatbotclaude.com",
	"claudeacademy.com",
	"claudemcpclient.com",
	"claudemcpcontent.com",
	"claudepages.dev",
	"claudestudio.com",
	"claudeusercontent.com",
	"servd-anthropic-website.b-cdn.net",
}

var aiProxyExactDomains = []string{
	"openaiapi-site.azureedge.net",
}

var appleDirectDomainSuffixes = []string{
	"apple.com",
	"apple.com.cn",
	"apple.co",
	"apple.news",
	"apple.dev",
	"icloud.com",
	"icloud.com.cn",
	"icloud-content.com",
	"apple-cloudkit.com",
	"apple-dns.net",
	"apple-livephotoskit.com",
	"apple-mapkit.com",
	"apzones.com",
	"cdn-apple.com",
	"aaplimg.com",
	"mzstatic.com",
	"itunes.com",
	"me.com",
	"mac.com",
	"applemusic.com",
	"beatsbydre.com",
	"shazam.com",
	"webkit.org",
	"swift.org",
	"apple.com.akadns.net",
	"icloud.com.akadns.net",
	"itunes-apple.com.akadns.net",
	"push-apple.com.akadns.net",
	"apple.com.edgekey.net",
	"apple.com.edgesuite.net",
}

// douyinDirectDomainSuffixes covers Douyin and the ByteDance mainland
// CDN/API domains it depends on. They are pinned to the domestic split
// because their CDN hostnames can resolve to overseas nodes when queried
// through a remote resolver, which makes the GEOIP,CN fallback proxy them.
// Overseas siblings (tiktok.com, tiktokcdn.com, byteoversea.com, ...) must
// stay out of this list so they keep using the proxy.
var douyinDirectDomainSuffixes = []string{
	// Douyin app, web, live and payment
	"douyin.com",
	"iesdouyin.com",
	"douyinvod.com",
	"douyinpic.com",
	"douyincdn.com",
	"douyinstatic.com",
	"douyinpay.com",
	// Shared ByteDance mainland infrastructure
	"amemv.com",
	"snssdk.com",
	"byteimg.com",
	"pstatp.com",
	"bytedance.com",
	"volccdn.com",
	// Douyin e-commerce and sibling apps
	"jinritemai.com",
	"ixigua.com",
	"toutiao.com",
}

// deepseekDirectDomainSuffixes covers DeepSeek's own service hosts
// (chat./api./platform./cdn.deepseek.com). The suffix also keeps its DNS
// domestic so a remote resolver cannot hand back a foreign edge node that
// GEOIP,CN would then proxy. deepseek.ai is deliberately absent: DeepSeek
// states www.deepseek.com is its only official site and deepseek.ai belongs
// to a third party.
var deepseekDirectDomainSuffixes = []string{
	"deepseek.com",
}

// directDomainSuffixes is the single list of suffixes that must always
// resolve and connect directly, never through GEOIP,CN or the proxy.
func directDomainSuffixes() []string {
	out := make(
		[]string,
		0,
		len(
			appleDirectDomainSuffixes,
		)+len(
			douyinDirectDomainSuffixes,
		)+len(
			deepseekDirectDomainSuffixes,
		),
	)
	out = append(out, appleDirectDomainSuffixes...)
	out = append(out, douyinDirectDomainSuffixes...)
	return append(out, deepseekDirectDomainSuffixes...)
}

// singboxInboundMode selects how the profile captures traffic. The official
// sing-box GUI clients only route system traffic through a tun inbound, while
// system-proxy setups and clients that manage their own TUN need a local
// mixed listener and no tun inbound.
type singboxInboundMode int

const (
	singboxInboundTUN singboxInboundMode = iota
	singboxInboundMixed
)

func buildSingboxClientJSON(
	outbounds []sbOutbound,
	tags []string,
	mode singboxInboundMode,
) ([]byte, error) {
	directSuffixes := directDomainSuffixes()

	allOuts := make([]sbOutbound, 0, len(outbounds)+3)
	if len(tags) > 0 {
		allOuts = append(allOuts, sbOutbound{
			Type:      "selector",
			Tag:       "proxy",
			Outbounds: append([]string{"auto"}, tags...),
			Default:   "auto",
		}, sbOutbound{
			Type:        "urltest",
			Tag:         "auto",
			Outbounds:   tags,
			URL:         "https://www.gstatic.com/generate_204",
			Interval:    "10m",
			Tolerance:   80,
			IdleTimeout: "30m",
		})
	}
	allOuts = append(allOuts, outbounds...)
	allOuts = append(allOuts, sbOutbound{Type: "direct", Tag: "direct"})

	finalTag := "direct"
	if len(tags) > 0 {
		finalTag = "proxy"
	}

	remoteDNS := sbDNSServer{
		Tag:    "dns-remote",
		Type:   "https",
		Server: "1.1.1.1",
	}
	if finalTag != "direct" {
		remoteDNS.Detour = finalTag
	}

	httpClient := sbHTTPClient{
		Tag: "http-client",
	}
	if finalTag != "direct" {
		httpClient.Detour = finalTag
	}

	doc := sbClientConfig{
		Log: sbLog{Level: "info", Timestamp: true},
		// Reuse the rule-set downloads across restarts; without this every
		// start refetches the three remote .srs files from GitHub.
		Experimental: sbExperimental{CacheFile: sbCacheFile{Enabled: true}},
		HTTPClients:  []sbHTTPClient{httpClient},
		DNS: sbDNS{
			Servers: []sbDNSServer{
				{
					Tag:    "dns-local",
					Type:   "udp",
					Server: "223.5.5.5",
				},
				{
					Tag:    "dns-direct",
					Type:   "https",
					Server: "223.5.5.5",
				},
				remoteDNS,
			},
			Rules: []sbDNSRule{
				{DomainSuffix: aiProxyDomainSuffixes, Server: "dns-remote"},
				{Domain: aiProxyExactDomains, Server: "dns-remote"},
				{DomainSuffix: directSuffixes, Server: "dns-direct"},
				{
					RuleSet: []string{"geosite-cn", "geosite-apple"},
					Server:  "dns-direct",
				},
			},
			Strategy: "ipv4_only",
			Final:    "dns-remote",
		},
		Inbounds:  singboxInbounds(mode),
		Outbounds: allOuts,
		Route: sbRoute{
			DefaultHTTPClient: "http-client",
			RuleSet: []sbRuleSet{
				{
					Tag:        "geosite-cn",
					Type:       "remote",
					Format:     "binary",
					URL:        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
					HTTPClient: "http-client",
				},
				{
					Tag:        "geoip-cn",
					Type:       "remote",
					Format:     "binary",
					URL:        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
					HTTPClient: "http-client",
				},
				{
					Tag:        "geosite-apple",
					Type:       "remote",
					Format:     "binary",
					URL:        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs",
					HTTPClient: "http-client",
				},
			},
			Rules: []sbRouteRule{
				{Action: "sniff"},
				{Protocol: "dns", Action: "hijack-dns"},
				{IPIsPrivate: true, Outbound: "direct"},
				{DomainSuffix: aiProxyDomainSuffixes, Outbound: finalTag},
				{Domain: aiProxyExactDomains, Outbound: finalTag},
				{DomainSuffix: directSuffixes, Outbound: "direct"},
				{
					RuleSet: []string{
						"geosite-cn",
						"geoip-cn",
						"geosite-apple",
					},
					Outbound: "direct",
				},
			},
			DefaultDomainResolver: "dns-local",
			Final:                 finalTag,
			AutoDetectInterface:   true,
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func singboxInbounds(mode singboxInboundMode) []sbInbound {
	if mode == singboxInboundTUN {
		return []sbInbound{{
			Type:        "tun",
			Tag:         "tun-in",
			Address:     []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			MTU:         9000,
			AutoRoute:   true,
			StrictRoute: true,
		}}
	}
	return []sbInbound{{
		Type:       "mixed",
		Tag:        "mixed-in",
		Listen:     "127.0.0.1",
		ListenPort: 2080,
	}}
}
