package core

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const hy2HopComment = "tunx-hy2-hop"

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
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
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
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required to configure iptables port hopping")
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables not found in PATH")
	}

	ClearHY2PortHopping()

	toPort := strconv.Itoa(hy2Port)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		for _, spec := range specs {
			cmd := exec.Command(bin, "-t", "nat", "-A", "PREROUTING",
				"-p", "udp", "--dport", spec,
				"-m", "comment", "--comment", hy2HopComment,
				"-j", "REDIRECT", "--to-ports", toPort)
			if out, err := cmd.CombinedOutput(); err != nil && bin == "iptables" {
				return fmt.Errorf("%s failed for %s -> %s: %w (%s)", bin, spec, toPort, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

// ClearHY2PortHopping removes any existing tunx-managed Hysteria2 port-hopping NAT rules.
func ClearHY2PortHopping() {
	if os.Geteuid() != 0 {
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
			if !strings.Contains(line, hy2HopComment) || !strings.HasPrefix(line, "-A PREROUTING ") {
				continue
			}
			delArgs := append([]string{"-t", "nat", "-D"}, strings.Fields(strings.TrimPrefix(line, "-A "))...)
			_ = exec.Command(bin, delArgs...).Run()
		}
	}
}
