package core

import (
	"errors"
	"strings"
	"testing"
)

func TestParsePortHoppingSpecs(t *testing.T) {
	specs, err := ParsePortHoppingSpecs("20000-30000, 35000 40000:40010")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"20000:30000", "35000", "40000:40010"}
	if len(specs) != len(want) {
		t.Fatalf("got %v, want %v", specs, want)
	}
	for i := range want {
		if specs[i] != want[i] {
			t.Fatalf("specs[%d] = %q, want %q", i, specs[i], want[i])
		}
	}

	for _, bad := range []string{"30000:20000", "0:100", "70000", "abc"} {
		if _, err := ParsePortHoppingSpecs(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestApplyHY2PortHoppingRollsBackOnMidLoopFailure(t *testing.T) {
	prevRoot := firewallIsRoot
	prevLook := firewallLookPath
	prevCombined := firewallCombined
	prevOutput := firewallOutput
	t.Cleanup(func() {
		firewallIsRoot = prevRoot
		firewallLookPath = prevLook
		firewallCombined = prevCombined
		firewallOutput = prevOutput
	})

	firewallIsRoot = func() bool { return true }
	firewallLookPath = func(file string) (string, error) {
		if file == "iptables" {
			return "/sbin/iptables", nil
		}
		return "", errors.New("not found")
	}

	var activeRules []string
	appendCalls := 0
	firewallOutput = func(name string, args ...string) ([]byte, error) {
		return []byte(strings.Join(activeRules, "\n")), nil
	}
	firewallCombined = func(name string, args ...string) ([]byte, error) {
		if len(args) >= 3 && args[2] == "-A" {
			appendCalls++
			if appendCalls == 2 {
				return []byte("iptables: simulated failure"), errors.New("exit status 1")
			}
			activeRules = append(activeRules, strings.Join(args[2:], " "))
			return nil, nil
		}
		if len(args) >= 3 && args[2] == "-D" {
			target := "-A " + strings.Join(args[3:], " ")
			kept := activeRules[:0]
			for _, r := range activeRules {
				if r != target {
					kept = append(kept, r)
				}
			}
			activeRules = kept
			return nil, nil
		}
		return nil, nil
	}

	err := ApplyHY2PortHopping(8443, "20000:30000,35000")
	if err == nil {
		t.Fatal("expected error when second iptables rule append fails")
	}
	if len(activeRules) != 0 {
		t.Fatalf("expected partial iptables rules to be rolled back, remaining: %v", activeRules)
	}
}
