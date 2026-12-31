package core

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"tunx/internal/platform"
)

const hy2HopComment = "tunx-hy2-hop"

var (
	firewallIsRoot   = platform.IsRoot
	firewallLookPath = exec.LookPath
	firewallCombined = func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).CombinedOutput()
	}
	firewallOutput = func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).Output()
	}
)

func ManageTCPRateLimit(action string, port int) error {
	table := fmt.Sprintf("tunx_tcp_%d", port)
	var cmd *exec.Cmd
	switch action {
	case "add":
		cmd = exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(fmt.Sprintf(`add table inet %[1]s
flush table inet %[1]s
add set inet %[1]s sources4 { type ipv4_addr; flags dynamic,timeout; timeout 60s; size 65536; }
add set inet %[1]s sources6 { type ipv6_addr; flags dynamic,timeout; timeout 60s; size 65536; }
add chain inet %[1]s input { type filter hook input priority -5; policy accept; }
add rule inet %[1]s input tcp dport %[2]d tcp flags & (fin | syn | rst | ack) == syn update @sources4 { ip saddr limit rate over 10/second burst 20 packets } counter drop
add rule inet %[1]s input tcp dport %[2]d tcp flags & (fin | syn | rst | ack) == syn update @sources6 { ip6 saddr limit rate over 10/second burst 20 packets } counter drop
`, table, port))
	case "status":
		cmd = exec.Command("nft", "list", "table", "inet", table)
	case "remove":
		cmd = exec.Command("nft", "delete", "table", "inet", table)
	default:
		return fmt.Errorf(
			"unknown firewall action %q (use add, status, or remove)",
			action,
		)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf(
			"nftables %s %s: %w: %s",
			action,
			table,
			err,
			strings.TrimSpace(string(out)),
		)
	}
	if len(out) > 0 {
		fmt.Print(string(out))
	} else {
		fmt.Printf("[OK] nftables %s: %s\n", action, table)
	}
	return nil
}

func ParsePortHoppingSpecs(raw string) ([]string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), ",", " ")
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return nil, nil
	}

	specs := make([]string, 0, len(fields))
	for _, f := range fields {
		norm := strings.ReplaceAll(f, "-", ":")
		if strings.Contains(norm, ":") {
			parts := strings.Split(norm, ":")
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid port range %q", f)
			}
			start, err1 := strconv.Atoi(parts[0])
			end, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil || start < 1 || end > 65535 ||
				start > end {
				return nil, fmt.Errorf("invalid port range %q", f)
			}
			specs = append(specs, fmt.Sprintf("%d:%d", start, end))
			continue
		}
		p, err := strconv.Atoi(norm)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", f)
		}
		specs = append(specs, strconv.Itoa(p))
	}
	return specs, nil
}

func ApplyHY2PortHopping(hy2Port int, rawSpecs string) error {
	specs, err := ParsePortHoppingSpecs(rawSpecs)
	if err != nil || len(specs) == 0 || hy2Port <= 0 {
		return err
	}
	if !firewallIsRoot() {
		return fmt.Errorf(
			"root privileges required to configure iptables port hopping",
		)
	}
	if _, err := firewallLookPath("iptables"); err != nil {
		return fmt.Errorf("iptables not found in PATH")
	}

	ClearHY2PortHopping()

	toPort := strconv.Itoa(hy2Port)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := firewallLookPath(bin); err != nil {
			if bin == "ip6tables" {
				fmt.Fprintln(os.Stderr, "[WARN] ip6tables not found; IPv6 Hysteria2 port hopping is not configured")
			}
			continue
		}
		for _, spec := range specs {
			out, err := firewallCombined(bin, "-t", "nat", "-A", "PREROUTING",
				"-p", "udp", "--dport", spec,
				"-m", "addrtype", "--dst-type", "LOCAL",
				"-m", "comment", "--comment", hy2HopComment,
				"-j", "REDIRECT", "--to-ports", toPort)
			if err != nil {
				if bin == "iptables" {
					ClearHY2PortHopping()
					return fmt.Errorf(
						"%s failed for %s -> %s: %w (%s)",
						bin,
						spec,
						toPort,
						err,
						strings.TrimSpace(string(out)),
					)
				}
				fmt.Fprintf(os.Stderr, "[WARN] %s failed for %s -> %s: %v (%s)\n",
					bin, spec, toPort, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

func ClearHY2PortHopping() {
	if !firewallIsRoot() {
		return
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := firewallLookPath(bin); err != nil {
			continue
		}
		out, err := firewallOutput(bin, "-t", "nat", "-S", "PREROUTING")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, hy2HopComment) ||
				!strings.HasPrefix(line, "-A PREROUTING ") {
				continue
			}

			clean := strings.ReplaceAll(line, `"`, "")
			delArgs := append(
				[]string{"-t", "nat", "-D"},
				strings.Fields(strings.TrimPrefix(clean, "-A "))...)
			_, _ = firewallCombined(bin, delArgs...)
		}
	}
}
