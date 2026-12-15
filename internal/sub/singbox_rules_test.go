package sub

import (
	"encoding/json"
	"strings"
	"testing"
)

func singboxTestDoc(t *testing.T, mode singboxInboundMode) map[string]any {
	t.Helper()
	raw, err := buildSingboxClientJSON(
		[]sbOutbound{{Type: "direct", Tag: "node"}},
		[]string{"node"},
		mode,
	)
	if err != nil {
		t.Fatalf("buildSingboxClientJSON(%v): %v", mode, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid sing-box config: %v", err)
	}
	return doc
}

func sbTestRuleSetTags(rule map[string]any) map[string]bool {
	tags := make(map[string]bool)
	items, _ := rule["rule_set"].([]any)
	for _, item := range items {
		if tag, ok := item.(string); ok {
			tags[tag] = true
		}
	}
	return tags
}

func sbTestDomainSuffix(rule map[string]any) map[string]bool {
	suffixes := make(map[string]bool)
	items, _ := rule["domain_suffix"].([]any)
	for _, item := range items {
		if suffix, ok := item.(string); ok {
			suffixes[suffix] = true
		}
	}
	return suffixes
}

func sbTestFindRule(
	rules []any,
	match func(map[string]any) bool,
) (int, map[string]any) {
	for i, raw := range rules {
		rule, ok := raw.(map[string]any)
		if ok && match(rule) {
			return i, rule
		}
	}
	return -1, nil
}

func TestSingboxRuleSetsUseMetaCubeX(t *testing.T) {
	doc := singboxTestDoc(t, singboxInboundTUN)
	route, _ := doc["route"].(map[string]any)
	sets, _ := route["rule_set"].([]any)

	want := map[string]string{
		"geoip-private":            "geoip/private.srs",
		"geosite-cn":               "geosite/cn.srs",
		"geosite-apple-cn":         "geosite/apple-cn.srs",
		"geosite-icloud":           "geosite/icloud.srs",
		"geoip-cn":                 "geoip/cn.srs",
		"geosite-category-ads-all": "geosite/category-ads-all.srs",
		"geosite-google":           "geosite/google.srs",
		"geosite-telegram":         "geosite/telegram.srs",
		"geosite-openai":           "geosite/openai.srs",
		"geosite-anthropic":        "geosite/anthropic.srs",
	}
	got := make(map[string]string, len(sets))
	for _, raw := range sets {
		set, _ := raw.(map[string]any)
		tag, _ := set["tag"].(string)
		if tag == "" {
			t.Fatalf("rule_set missing tag: %#v", set)
		}
		if set["type"] != "remote" || set["format"] != "binary" ||
			set["http_client"] != "http-client" {
			t.Fatalf("rule_set %q has unexpected transport: %#v", tag, set)
		}
		url, _ := set["url"].(string)
		got[tag] = url
	}
	if len(got) != len(want) {
		t.Fatalf("rule_set count = %d, want %d: %#v", len(got), len(want), got)
	}
	for tag, path := range want {
		url, ok := got[tag]
		if !ok {
			t.Errorf("missing rule_set %q", tag)
			continue
		}
		if url != singboxRuleSetBaseURL+path {
			t.Errorf("rule_set %q url = %q, want %q", tag, url, singboxRuleSetBaseURL+path)
		}
	}
}

func TestSingboxRoutingRulesAndDNS(t *testing.T) {
	doc := singboxTestDoc(t, singboxInboundTUN)
	route, _ := doc["route"].(map[string]any)
	rules, _ := route["rules"].([]any)

	sniffIndex, _ := sbTestFindRule(rules, func(rule map[string]any) bool {
		return rule["action"] == "sniff"
	})
	hijackIndex, _ := sbTestFindRule(rules, func(rule map[string]any) bool {
		return rule["action"] == "hijack-dns" && rule["protocol"] == "dns"
	})
	if sniffIndex < 0 || hijackIndex <= sniffIndex {
		t.Fatalf("sniff and hijack-dns must run first in that order")
	}

	adsIndex, adsRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		return rule["action"] == "reject" &&
			sbTestRuleSetTags(rule)["geosite-category-ads-all"]
	})
	if adsRule == nil {
		t.Fatalf("missing ads reject rule")
	}

	directCNIndex, directCNRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		return rule["outbound"] == "direct" &&
			sbTestRuleSetTags(rule)["geosite-cn"] &&
			sbTestRuleSetTags(rule)["geoip-cn"]
	})
	if directCNRule == nil {
		t.Fatalf("missing CN direct rule-set rule")
	}
	if adsIndex > directCNIndex {
		t.Fatalf("ads reject must run before CN direct rules")
	}

	_, aiRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		return rule["type"] == "logical" && rule["mode"] == "or" &&
			rule["outbound"] == "proxy"
	})
	if aiRule == nil {
		t.Fatalf("missing logical proxy rule")
	}
	nested, _ := aiRule["rules"].([]any)
	aiFound := false
	for _, raw := range nested {
		rule, _ := raw.(map[string]any)
		if rule == nil {
			continue
		}
		if sbTestRuleSetTags(rule)["geosite-openai"] &&
			sbTestRuleSetTags(rule)["geosite-anthropic"] {
			aiFound = true
		}
		if sbTestDomainSuffix(rule)["chatgpt.com"] &&
			sbTestDomainSuffix(rule)["claude.ai"] {
			aiFound = true
		}
	}
	if !aiFound {
		t.Fatalf("logical rule missing AI domains or rule sets: %#v", aiRule)
	}

	_, telegramRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		if rule["type"] != "logical" || rule["outbound"] != "proxy" {
			return false
		}
		nested, _ := rule["rules"].([]any)
		for _, raw := range nested {
			item, _ := raw.(map[string]any)
			if item == nil {
				continue
			}
			if _, ok := item["process_name"]; ok {
				return true
			}
		}
		return false
	})
	if telegramRule == nil {
		t.Fatalf("missing process/package routing rule")
	}

	_, cnSuffixRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		return rule["outbound"] == "direct" &&
			sbTestDomainSuffix(rule)["cn"]
	})
	if cnSuffixRule == nil {
		t.Fatalf("missing .cn direct rule")
	}

	_, directDNSRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		if rule["outbound"] != "direct" {
			return false
		}
		cidrs, _ := rule["ip_cidr"].([]any)
		for _, raw := range cidrs {
			if raw == "223.5.5.5/32" {
				return true
			}
		}
		return false
	})
	if directDNSRule == nil {
		t.Fatalf("missing direct DNS server rule")
	}
	_, proxyDNSRule := sbTestFindRule(rules, func(rule map[string]any) bool {
		if rule["outbound"] != "proxy" {
			return false
		}
		cidrs, _ := rule["ip_cidr"].([]any)
		for _, raw := range cidrs {
			if raw == "8.8.8.8/32" {
				return true
			}
		}
		return false
	})
	if proxyDNSRule == nil {
		t.Fatalf("missing proxied DNS server rule")
	}
	if route["final"] != "proxy" {
		t.Fatalf("route final = %#v, want proxy", route["final"])
	}

	dns, _ := doc["dns"].(map[string]any)
	dnsRules, _ := dns["rules"].([]any)
	_, cnDNSRule := sbTestFindRule(dnsRules, func(rule map[string]any) bool {
		return rule["server"] == "dns-direct" &&
			sbTestDomainSuffix(rule)["cn"]
	})
	if cnDNSRule == nil {
		t.Fatalf("missing .cn domestic DNS rule")
	}
	_, appleDNSRule := sbTestFindRule(dnsRules, func(rule map[string]any) bool {
		return rule["server"] == "dns-direct" &&
			sbTestRuleSetTags(rule)["geosite-apple-cn"] &&
			sbTestRuleSetTags(rule)["geosite-icloud"]
	})
	if appleDNSRule == nil {
		t.Fatalf("missing Apple/iCloud domestic DNS rule")
	}
	_, aiDNSRule := sbTestFindRule(dnsRules, func(rule map[string]any) bool {
		return rule["server"] == "dns-remote" &&
			sbTestRuleSetTags(rule)["geosite-openai"] &&
			sbTestRuleSetTags(rule)["geosite-anthropic"]
	})
	if aiDNSRule == nil {
		t.Fatalf("missing AI remote DNS rule")
	}
}

func TestSingboxProfilesShareRouting(t *testing.T) {
	tun := singboxTestDoc(t, singboxInboundTUN)
	proxy := singboxTestDoc(t, singboxInboundMixed)
	for _, key := range []string{"dns", "route", "outbounds"} {
		a, err := json.Marshal(tun[key])
		if err != nil {
			t.Fatalf("marshal %s: %v", key, err)
		}
		b, err := json.Marshal(proxy[key])
		if err != nil {
			t.Fatalf("marshal %s: %v", key, err)
		}
		if string(a) != string(b) {
			t.Fatalf("%s differs between TUN and proxy profiles", key)
		}
	}
}

func TestSingboxRuleSetsUseConfiguredHTTPClient(t *testing.T) {
	doc := singboxTestDoc(t, singboxInboundMixed)
	route, _ := doc["route"].(map[string]any)
	sets, _ := route["rule_set"].([]any)
	if len(sets) == 0 {
		t.Fatalf("no rule sets")
	}
	for _, raw := range sets {
		set, _ := raw.(map[string]any)
		url, _ := set["url"].(string)
		if !strings.HasPrefix(url, "https://") ||
			set["http_client"] != "http-client" {
			t.Fatalf("rule_set uses unexpected download settings: %#v", set)
		}
	}
}
