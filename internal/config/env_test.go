package config

import "testing"

func TestParseWarpPolicy(t *testing.T) {
	p := ParseWarpPolicy("")
	if p.SingboxEnabled || p.XrayEnabled {
		t.Fatalf("expected direct-only when warp is empty, got %+v", p)
	}
	if p.SingboxStrat != "ipv4_only" || p.XrayStrat != "ForceIPv4" {
		t.Fatalf("expected IPv4-only default strategies, got %+v", p)
	}

	p6 := ParseWarpPolicy("s6")
	if !p6.SingboxEnabled || p6.SingboxStrat != "prefer_ipv6" {
		t.Fatalf("expected prefer_ipv6 for s6, got %+v", p6)
	}

	p = ParseWarpPolicy("s4x6")
	if !p.SingboxEnabled || !p.XrayEnabled {
		t.Fatalf("expected both cores enabled for s4x6")
	}
	if len(p.SingboxIPs) != 1 || p.SingboxIPs[0] != "0.0.0.0/0" {
		t.Fatalf("unexpected singbox IPs: %v", p.SingboxIPs)
	}
	if len(p.XrayIPs) != 1 || p.XrayIPs[0] != "::/0" {
		t.Fatalf("unexpected xray IPs: %v", p.XrayIPs)
	}
	if p.XrayStrat != "ForceIPv6" {
		t.Fatalf("expected ForceIPv6, got %s", p.XrayStrat)
	}
}
