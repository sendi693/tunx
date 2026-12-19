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

// ManageTCPRateLimit manages a dedicated runtime-only nftables table.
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

// ParsePortHoppingSpecs parses space/comma-separated port or port-range specs
// (e.g. "20000:30000 35000" or "20000-30000,35000") into iptables dport strings ("start:end" or "port").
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

// ApplyHY2PortHopping configures idempotent UDP PREROUTING REDIRECT rules for Hysteria2 port hopping.
func ApplyHY2PortHopping(hy2Port int, rawSpecs string) error {
	specs, err := ParsePortHoppingSpecs(rawSpecs)
	if err != nil || len(specs) == 0 || hy2Port <= 0 {
		return err
	}
	if !platform.IsRoot() {
		return fmt.Errorf(
			"root privileges required to configure iptables port hopping",
		)
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables not found in PATH")
	}

	ClearHY2PortHopping()

	toPort := strconv.Itoa(hy2Port)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			if bin == "ip6tables" {
				fmt.Fprintln(os.Stderr, "[WARN] ip6tables not found; IPv6 Hysteria2 port hopping is not configured")
			}
			continue
		}
		for _, spec := range specs {
			cmd := exec.Command(bin, "-t", "nat", "-A", "PREROUTING",
				"-p", "udp", "--dport", spec,
				"-m", "addrtype", "--dst-type", "LOCAL",
				"-m", "comment", "--comment", hy2HopComment,
				"-j", "REDIRECT", "--to-ports", toPort)
			if out, err := cmd.CombinedOutput(); err != nil {
				if bin == "iptables" {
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

// ClearHY2PortHopping removes any existing tunx-managed Hysteria2 port-hopping NAT rules.
func ClearHY2PortHopping() {
	if !platform.IsRoot() {
		return
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		out, err := exec.Command(bin, "-t", "nat", "-S", "PREROUTING").Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, hy2HopComment) ||
				!strings.HasPrefix(line, "-A PREROUTING ") {
				continue
			}
			// iptables -S may quote the comment token; our comment has no
			// whitespace, so stripping quotes keeps -D arguments exact.
			clean := strings.ReplaceAll(line, `"`, "")
			delArgs := append(
				[]string{"-t", "nat", "-D"},
				strings.Fields(strings.TrimPrefix(clean, "-A "))...)
			_ = exec.Command(bin, delArgs...).Run()
		}
	}
}
