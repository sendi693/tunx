package sub

import (
	"encoding/json"
	"strings"
	"testing"
)

// domainLists names every hand-maintained routing list so failures point at
// the list that needs editing.
func domainLists() map[string][]string {
	return map[string][]string{
		"appleDirectDomainSuffixes":    appleDirectDomainSuffixes,
		"douyinDirectDomainSuffixes":   douyinDirectDomainSuffixes,
		"deepseekDirectDomainSuffixes": deepseekDirectDomainSuffixes,
		"aiProxyDomainSuffixes":        aiProxyDomainSuffixes,
	}
}

func TestDomainListsAreClean(t *testing.T) {
	seen := make(map[string]string)
	for name, domains := range domainLists() {
		if len(domains) == 0 {
			t.Errorf("%s is empty", name)
		}
		for _, d := range domains {
			if d == "" {
				t.Errorf("%s contains an empty suffix", name)
				continue
			}
			if strings.HasPrefix(d, ".") || strings.HasPrefix(d, "*.") {
				t.Errorf(
					"%s suffix %q must not carry a leading dot or wildcard",
					name,
					d,
				)
			}
			if d != strings.ToLower(d) {
				t.Errorf("%s suffix %q must be lowercase", name, d)
			}
			if strings.ContainsAny(d, " /:\t") {
				t.Errorf("%s suffix %q must be a bare domain", name, d)
			}
			if prev, ok := seen[d]; ok {
				t.Errorf("suffix %q is listed twice (%s and %s)", d, prev, name)
			}
			seen[d] = name
		}
	}
}

// TestDirectAndProxyListsDoNotOverlap guards the rule order in the generated
// profiles: proxy rules are emitted first, so any domain that also appears in
// a direct list would silently stay proxied.
func TestDirectAndProxyListsDoNotOverlap(t *testing.T) {
	for _, direct := range directDomainSuffixes() {
		for _, proxy := range aiProxyDomainSuffixes {
			if direct == proxy {
				t.Errorf(
					"%q is in both the direct and the AI proxy list",
					direct,
				)
				continue
			}
			// A suffix nested under a rule of the other list would be shadowed
			// by whichever rule is emitted first.
			if strings.HasSuffix(direct, "."+proxy) ||
				strings.HasSuffix(proxy, "."+direct) {
				t.Errorf(
					"%q (direct) and %q (proxy) overlap as parent/child domains",
					direct,
					proxy,
				)
			}
		}
	}
}

func TestOverseasDomainsStayOffTheDirectSplit(t *testing.T) {
	direct := directDomainSuffixes()
	for _, d := range []string{"tiktok.com", "tiktokcdn.com", "byteoversea.com", "ibytedtos.com", "deepseek.ai"} {
		for _, got := range direct {
			if got == d || strings.HasSuffix(d, "."+got) {
				t.Errorf(
					"%q is pinned direct but should keep using the proxy",
					d,
				)
			}
		}
	}
}

// TestSingboxCoversEveryDirectSuffix keeps the sing-box profile in lockstep
// with the direct lists: each suffix needs a domestic DNS rule and a direct
// route rule, or traffic resolves/proxies through the remote leg.
func TestSingboxCoversEveryDirectSuffix(t *testing.T) {
	raw, err := buildSingboxClientJSON(nil, nil, singboxInboundTUN)
	if err != nil {
		t.Fatalf("buildSingboxClientJSON failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid singbox.json: %v", err)
	}

	route := doc["route"].(map[string]any)
	dns := doc["dns"].(map[string]any)
	routeSuffixes := collectDomainSuffixes(
		t,
		route["rules"].([]any),
		"outbound",
		"direct",
	)
	dnsSuffixes := collectDomainSuffixes(
		t,
		dns["rules"].([]any),
		"server",
		"dns-direct",
	)

	for _, d := range directDomainSuffixes() {
		if !routeSuffixes[d] {
			t.Errorf("sing-box route rules miss direct suffix %q", d)
		}
		if !dnsSuffixes[d] {
			t.Errorf("sing-box DNS rules miss domestic suffix %q", d)
		}
	}
}

// collectDomainSuffixes returns the domain suffixes of the rules whose target
// field ("outbound"/"server") equals want.
func collectDomainSuffixes(
	t *testing.T,
	rules []any,
	field, want string,
) map[string]bool {
	t.Helper()
	out := make(map[string]bool)
	for _, raw := range rules {
		rule := raw.(map[string]any)
		if rule[field] != want {
			continue
		}
		suffixes, _ := rule["domain_suffix"].([]any)
		for _, s := range suffixes {
			if s, ok := s.(string); ok {
				out[s] = true
			}
		}
	}
	return out
}
