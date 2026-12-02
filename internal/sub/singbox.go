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

func buildSingboxClientJSON(outbounds []sbOutbound, tags []string) ([]byte, error) {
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
			Tolerance:   30,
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
		Log:         sbLog{Level: "info", Timestamp: true},
		HTTPClients: []sbHTTPClient{httpClient},
		DNS: sbDNS{
			Servers: []sbDNSServer{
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
				{Domain: []string{"docs.waveshare.net"}, Server: "dns-direct"},
				{DomainSuffix: []string{"waveshare.net"}, Server: "dns-direct"},
				{DomainSuffix: appleDirectDomainSuffixes, Server: "dns-direct"},
				{RuleSet: []string{"geosite-cn", "geosite-apple"}, Server: "dns-direct"},
			},
			Strategy: "ipv4_only",
			Final:    "dns-remote",
		},
		Inbounds: []sbInbound{
			{Type: "mixed", Tag: "mixed-in", Listen: "127.0.0.1", ListenPort: 2080},
		},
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
				{Domain: []string{"docs.waveshare.net"}, Outbound: "direct"},
				{DomainSuffix: []string{"waveshare.net"}, Outbound: "direct"},
				{DomainSuffix: appleDirectDomainSuffixes, Outbound: "direct"},
				{RuleSet: []string{"geosite-cn", "geoip-cn", "geosite-apple"}, Outbound: "direct"},
			},
			DefaultDomainResolver: "dns-direct",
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
