package sub

import (
	"fmt"
	"reflect"
	"strings"
)

type yamlKV struct {
	Key   string
	Value any
}

type yamlObject []yamlKV

type clashConfig struct {
	MixedPort    int               `yaml:"mixed-port"`
	AllowLAN     bool              `yaml:"allow-lan"`
	Mode         string            `yaml:"mode"`
	LogLevel     string            `yaml:"log-level"`
	IPv6         bool              `yaml:"ipv6"`
	UnifiedDelay bool              `yaml:"unified-delay"`
	DNS          clashDNS          `yaml:"dns"`
	Proxies      []yamlObject      `yaml:"proxies"`
	ProxyGroups  []clashProxyGroup `yaml:"proxy-groups"`
	Rules        []string          `yaml:"rules"`
}

type clashDNS struct {
	Enable                bool     `yaml:"enable"`
	Listen                string   `yaml:"listen"`
	IPv6                  bool     `yaml:"ipv6"`
	PreferH3              bool     `yaml:"prefer-h3"`
	RespectRules          bool     `yaml:"respect-rules"`
	UseSystemHosts        bool     `yaml:"use-system-hosts"`
	CacheAlgorithm        string   `yaml:"cache-algorithm"`
	EnhancedMode          string   `yaml:"enhanced-mode"`
	FakeIPRange           string   `yaml:"fake-ip-range"`
	FakeIPFilter          []string `yaml:"fake-ip-filter"`
	DefaultNameserver     []string `yaml:"default-nameserver"`
	ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
	DirectNameserver      []string `yaml:"direct-nameserver"`
	Nameserver            []string `yaml:"nameserver"`
	NameserverPolicy      []yamlKV `yaml:"nameserver-policy"`
}

type clashProxyGroup struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	URL      string   `yaml:"url,omitempty"`
	Interval int      `yaml:"interval,omitempty"`
	Proxies  []string `yaml:"proxies"`
}

func buildClashYAML(proxies []yamlObject, names []string) string {
	directDoH := []string{
		"https://223.5.5.5/dns-query",
		"https://doh.pub/dns-query",
	}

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
	}
	for _, d := range appleDirectDomainSuffixes {
		policyKeys = append(policyKeys, "+."+d)
	}
	policies := make([]yamlKV, 0, len(policyKeys))
	for _, k := range policyKeys {
		policies = append(policies, yamlKV{Key: k, Value: directDoH})
	}

	rules := []string{
		"IP-CIDR,127.0.0.0/8,🎯 DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,🎯 DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,🎯 DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,🎯 DIRECT,no-resolve",
		"IP-CIDR,223.5.5.5/32,🎯 DIRECT,no-resolve",
		"IP-CIDR,119.29.29.29/32,🎯 DIRECT,no-resolve",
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
	for _, d := range appleDirectDomainSuffixes {
		rules = append(rules, "DOMAIN-SUFFIX,"+d+",🎯 DIRECT")
	}
	rules = append(rules,
		"DOMAIN-SUFFIX,cn,🎯 DIRECT",
		"DOMAIN-SUFFIX,waveshare.net,🎯 DIRECT",
		"DOMAIN,docs.waveshare.net,🎯 DIRECT",
		"GEOIP,CN,🎯 DIRECT",
		"MATCH,🚀 PROXY",
	)

	cfg := clashConfig{
		MixedPort:    7890,
		AllowLAN:     true,
		Mode:         "rule",
		LogLevel:     "info",
		IPv6:         false,
		UnifiedDelay: true,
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
				"localhost.work.weixin.qq.com",
			},
			DefaultNameserver:     []string{"223.5.5.5", "119.29.29.29"},
			ProxyServerNameserver: directDoH,
			DirectNameserver:      directDoH,
			Nameserver: []string{
				"https://dns.google/dns-query",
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
				Name:     "⚡ AUTO",
				Type:     "url-test",
				URL:      "http://www.gstatic.com/generate_204",
				Interval: 300,
				Proxies:  names,
			},
			{
				Name:    "🎯 DIRECT",
				Type:    "select",
				Proxies: []string{"DIRECT"},
			},
		},
		Rules: rules,
	}

	return marshalClashYAML(cfg)
}

func marshalClashYAML(cfg clashConfig) string {
	var b strings.Builder
	writeYAMLStruct(&b, reflect.ValueOf(cfg), 0)

	b.WriteByte('\n')
	writeYAMLField(&b, "proxies", reflect.ValueOf(cfg.Proxies), 0)
	b.WriteByte('\n')
	writeYAMLField(&b, "proxy-groups", reflect.ValueOf(cfg.ProxyGroups), 0)
	b.WriteByte('\n')
	writeYAMLField(&b, "rules", reflect.ValueOf(cfg.Rules), 0)
	return b.String()
}

func writeYAMLStruct(b *strings.Builder, v reflect.Value, indent int) {
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("yaml")
		if tag == "" || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		fv := v.Field(i)
		if opts == "omitempty" && fv.IsZero() {
			continue
		}
		// proxies, proxy-groups, and rules are emitted at the end in explicit order.
		if indent == 0 && (name == "proxies" || name == "proxy-groups" || name == "rules") {
			continue
		}
		if indent == 0 && name == "dns" {
			b.WriteByte('\n')
		}
		writeYAMLField(b, name, fv, indent)
	}
}

func writeYAMLField(b *strings.Builder, key string, v reflect.Value, indent int) {
	pad := strings.Repeat("  ", indent)
	if v.Kind() == reflect.Interface {
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Struct:
		fmt.Fprintf(b, "%s%s:\n", pad, formatYAMLKey(key))
		writeYAMLStruct(b, v, indent+1)
	case reflect.Slice:
		if v.Type() == reflect.TypeOf(yamlObject(nil)) {
			fmt.Fprintf(b, "%s%s:\n", pad, formatYAMLKey(key))
			for _, kv := range v.Interface().(yamlObject) {
				writeYAMLObjectField(b, kv.Key, kv.Value, indent+1)
			}
			return
		}
		if v.Type().Elem() == reflect.TypeOf(yamlKV{}) {
			fmt.Fprintf(b, "%s%s:\n", pad, formatYAMLKey(key))
			for i := 0; i < v.Len(); i++ {
				kv := v.Index(i).Interface().(yamlKV)
				writeYAMLField(b, kv.Key, reflect.ValueOf(kv.Value), indent+1)
			}
			return
		}
		fmt.Fprintf(b, "%s%s:\n", pad, formatYAMLKey(key))
		if v.Len() == 0 {
			fmt.Fprintf(b, "%s  []\n", pad)
			return
		}
		for i := 0; i < v.Len(); i++ {
			elem := v.Index(i)
			switch {
			case elem.Kind() == reflect.Struct:
				writeYAMLStructItem(b, elem, indent+1)
			case elem.Type() == reflect.TypeOf(yamlObject(nil)):
				writeYAMLObjectItem(b, elem.Interface().(yamlObject), indent+1)
			default:
				fmt.Fprintf(b, "%s  - %s\n", pad, formatYAMLScalar(elem, false))
			}
		}
	default:
		fmt.Fprintf(b, "%s%s: %s\n", pad, formatYAMLKey(key), formatYAMLScalar(v, false))
	}
}

func writeYAMLObjectField(b *strings.Builder, key string, val any, indent int) {
	pad := strings.Repeat("  ", indent)
	rv := reflect.ValueOf(val)
	if obj, ok := val.(yamlObject); ok {
		fmt.Fprintf(b, "%s%s:\n", pad, formatYAMLKey(key))
		for _, kv := range obj {
			writeYAMLObjectField(b, kv.Key, kv.Value, indent+1)
		}
		return
	}
	if rv.Kind() == reflect.Slice {
		fmt.Fprintf(b, "%s%s:\n", pad, formatYAMLKey(key))
		for i := 0; i < rv.Len(); i++ {
			fmt.Fprintf(b, "%s  - %s\n", pad, formatYAMLScalar(rv.Index(i), true))
		}
		return
	}
	fmt.Fprintf(b, "%s%s: %s\n", pad, formatYAMLKey(key), formatYAMLScalar(rv, true))
}

func writeYAMLObjectItem(b *strings.Builder, obj yamlObject, indent int) {
	pad := strings.Repeat("  ", indent)
	for i, kv := range obj {
		if i == 0 {
			fmt.Fprintf(b, "%s- %s: %s\n", pad, formatYAMLKey(kv.Key), formatYAMLScalar(reflect.ValueOf(kv.Value), true))
			continue
		}
		writeYAMLObjectField(b, kv.Key, kv.Value, indent+1)
	}
}

func writeYAMLStructItem(b *strings.Builder, v reflect.Value, indent int) {
	t := v.Type()
	pad := strings.Repeat("  ", indent)
	first := true
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("yaml")
		if tag == "" || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		fv := v.Field(i)
		if opts == "omitempty" && fv.IsZero() {
			continue
		}
		if first {
			fmt.Fprintf(b, "%s- %s: %s\n", pad, name, formatYAMLScalar(fv, false))
			first = false
			continue
		}
		writeYAMLField(b, name, fv, indent+1)
	}
}

func formatYAMLKey(key string) string {
	if strings.ContainsAny(key, ".+*:/ ") {
		return fmt.Sprintf("%q", key)
	}
	return key
}

func formatYAMLScalar(v reflect.Value, quoteStrings bool) string {
	if v.Kind() == reflect.String {
		s := v.String()
		if quoteStrings || strings.ContainsAny(s, "+*\"'\\") || strings.HasPrefix(s, "🚀") || strings.HasPrefix(s, "⚡") || strings.HasPrefix(s, "🎯") {
			return fmt.Sprintf("%q", s)
		}
		return s
	}
	return fmt.Sprint(v.Interface())
}
