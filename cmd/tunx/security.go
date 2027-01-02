package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type secLevel int

const (
	secNormal secLevel = iota
	secWarn
	secAttack
)

type ipCount struct {
	ip    string
	count int
}

type securityStatus struct {
	checkedAt           time.Time
	level               secLevel
	reasonEn            string
	reasonZh            string
	established         int
	synRecv             int
	timeWait            int
	maxIP               string
	maxIPConns          int
	topConnIPs          []ipCount
	sshChecked          bool
	sshFailed1h         int
	sshTopIP            string
	sshTopCount         int
	sshTopIPs           []ipCount
	sshTopBanned        bool
	sshLastAcceptIP     string
	sshLastAcceptMethod string
	sshLastAcceptTime   string
	sshPort             int
	sshPasswordAuth     *bool
	fail2ban            bool
	fail2banJail        bool
	fail2banBanned      int
	bannedIPs           map[string]bool
	firewall            string
}

func probeSecurity(now time.Time) securityStatus {
	s := securityStatus{checkedAt: now}
	s.readTCP("/proc")
	s.readSSHLogs(now)
	s.sshPort, s.sshPasswordAuth = readSSHDConfig("/etc")
	s.readProtections()
	if s.sshTopIP != "" && s.bannedIPs[s.sshTopIP] {
		s.sshTopBanned = true
	}
	s.evaluate()
	return s
}

func (s *securityStatus) evaluate() {
	switch {
	case s.synRecv >= 150:
		s.level = secAttack
		s.reasonEn = fmt.Sprintf("SYN flood (%d)", s.synRecv)
		s.reasonZh = fmt.Sprintf("SYN 洪水 (%d)", s.synRecv)
	case s.sshFailed1h >= 100:
		s.level = secAttack
		s.reasonEn = fmt.Sprintf("SSH brute-force (%d/1h)", s.sshFailed1h)
		s.reasonZh = fmt.Sprintf("SSH 爆破 (%d次/1h)", s.sshFailed1h)
	case s.maxIPConns >= 200:
		s.level = secAttack
		s.reasonEn = fmt.Sprintf("Conn flood (%s: %d)", s.maxIP, s.maxIPConns)
		s.reasonZh = fmt.Sprintf("连接洪水 (%s: %d)", s.maxIP, s.maxIPConns)
	case s.synRecv >= 30:
		s.level = secWarn
		s.reasonEn = fmt.Sprintf("High SYN_RECV (%d)", s.synRecv)
		s.reasonZh = fmt.Sprintf("半连接偏高 (%d)", s.synRecv)
	case s.sshFailed1h >= 20:
		s.level = secWarn
		s.reasonEn = fmt.Sprintf("SSH probing (%d/1h)", s.sshFailed1h)
		s.reasonZh = fmt.Sprintf("SSH 频繁试探 (%d次/1h)", s.sshFailed1h)
	case s.maxIPConns >= 80:
		s.level = secWarn
		s.reasonEn = fmt.Sprintf("High IP conns (%d)", s.maxIPConns)
		s.reasonZh = fmt.Sprintf("单IP连接偏多 (%d)", s.maxIPConns)
	default:
		s.level = secNormal
		s.reasonEn = "No active attack detected"
		s.reasonZh = "未发现明显攻击"
	}
}

func (s *securityStatus) badge(l language) string {
	switch s.level {
	case secAttack:
		return ink("1;38;5;203", "▲ "+l.pick("Alert: ", "疑似攻击: ")+l.pick(s.reasonEn, s.reasonZh))
	case secWarn:
		return ink(amber, "▲ "+l.pick("Notice: ", "异常: ")+l.pick(s.reasonEn, s.reasonZh))
	default:
		return ink(green, "● "+l.pick("Secure", "安全"))
	}
}

func (s *securityStatus) readTCP(procDir string) {
	ipCounts := map[string]int{}
	for _, name := range []string{"/net/tcp", "/net/tcp6"} {
		data, err := os.ReadFile(procDir + name)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			switch fields[3] {
			case "01":
				s.established++
				if ip := parseProcIP(fields[2]); ip != "" {
					ipCounts[ip]++
				}
			case "03":
				s.synRecv++
			case "06":
				s.timeWait++
			}
		}
	}
	s.topConnIPs = sortIPCounts(ipCounts, 5)
	if len(s.topConnIPs) > 0 {
		s.maxIP = s.topConnIPs[0].ip
		s.maxIPConns = s.topConnIPs[0].count
	}
}

func parseProcIP(addrPort string) string {
	hexIP, _, ok := strings.Cut(addrPort, ":")
	if !ok {
		return ""
	}
	b, err := hex.DecodeString(hexIP)
	if err != nil {
		return ""
	}
	switch len(b) {
	case 4:
		ip := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		if ip.IsUnspecified() || ip.IsLoopback() {
			return ""
		}
		return ip.String()
	case 16:
		var raw [16]byte
		for i := 0; i < 16; i += 4 {
			w := binary.LittleEndian.Uint32(b[i : i+4])
			binary.BigEndian.PutUint32(raw[i:i+4], w)
		}
		ip := netip.AddrFrom16(raw).Unmap()
		if ip.IsUnspecified() || ip.IsLoopback() {
			return ""
		}
		return ip.String()
	default:
		return ""
	}
}

func (s *securityStatus) readSSHLogs(now time.Time) {
	for _, path := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if text, ok := readTail(path, 256*1024); ok {
			s.sshChecked = true
			s.parseSSHLog(text, now)
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", "-q", "--no-pager", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "-n", "500", "-o", "short-iso").Output()
	if err == nil && len(out) > 0 {
		s.sshChecked = true
		s.parseSSHLog(string(out), now)
	}
}

func readTail(path string, maxBytes int64) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	offset := max(0, info.Size()-maxBytes)
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return "", false
		}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return "", false
	}
	text := string(data)
	if offset > 0 {
		if _, rest, ok := strings.Cut(text, "\n"); ok {
			text = rest
		}
	}
	return text, true
}

func (s *securityStatus) parseSSHLog(text string, now time.Time) {
	cutoff := now.Add(-1 * time.Hour)
	ipCounts := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		ts, hasTS := parseLogTime(line, now)
		if method, ip, ok := parseSSHAccepted(line); ok {
			s.sshLastAcceptIP = ip
			s.sshLastAcceptMethod = method
			if hasTS {
				s.sshLastAcceptTime = ts.Local().Format("01-02 15:04")
			}
			continue
		}
		if !isSSHAuthFailure(line) {
			continue
		}
		if hasTS && ts.Before(cutoff) {
			continue
		}
		s.sshFailed1h++
		if ip := extractIP(line); ip != "" {
			ipCounts[ip]++
		}
	}
	s.sshTopIPs = sortIPCounts(ipCounts, 5)
	if len(s.sshTopIPs) > 0 {
		s.sshTopIP = s.sshTopIPs[0].ip
		s.sshTopCount = s.sshTopIPs[0].count
	}
}

func parseSSHAccepted(line string) (method, ip string, ok bool) {
	if !strings.Contains(line, "sshd") && !strings.Contains(line, "ssh") {
		return "", "", false
	}
	idx := strings.Index(line, "Accepted ")
	if idx < 0 {
		return "", "", false
	}
	fields := strings.Fields(line[idx:])
	if len(fields) < 2 {
		return "", "", false
	}
	return fields[1], extractIP(line[idx:]), true
}

func isSSHAuthFailure(line string) bool {
	if !strings.Contains(line, "sshd") && !strings.Contains(line, "ssh") {
		return false
	}
	return strings.Contains(line, "Failed password") ||
		strings.Contains(line, "Invalid user") ||
		strings.Contains(line, "Connection closed by authenticating user") ||
		strings.Contains(line, "Disconnected from authenticating user") ||
		strings.Contains(line, "Disconnected from invalid user") ||
		strings.Contains(line, "Too many authentication failures")
}

func parseLogTime(line string, now time.Time) (time.Time, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, fields[0]); err == nil {
		return ts, true
	}
	if ts, err := time.Parse("2006-01-02T15:04:05-0700", fields[0]); err == nil {
		return ts, true
	}
	if len(fields) >= 3 {
		stamp := strings.Join(fields[:3], " ")
		if ts, err := time.ParseInLocation("2006 Jan 2 15:04:05", strconv.Itoa(now.Year())+" "+stamp, now.Location()); err == nil {
			if ts.After(now.Add(24 * time.Hour)) {
				ts = ts.AddDate(-1, 0, 0)
			}
			return ts, true
		}
	}
	return time.Time{}, false
}

func extractIP(line string) string {
	fields := strings.Fields(line)
	for i := 0; i < len(fields); i++ {
		if i+1 < len(fields) && fields[i+1] == "port" {
			if addr, err := netip.ParseAddr(strings.Trim(fields[i], "[]")); err == nil && !addr.IsLoopback() {
				return addr.String()
			}
		}
	}
	for _, f := range fields {
		if addr, err := netip.ParseAddr(strings.Trim(f, "[]")); err == nil && !addr.IsLoopback() && !addr.IsUnspecified() {
			return addr.String()
		}
	}
	return ""
}

func sortIPCounts(m map[string]int, limit int) []ipCount {
	out := make([]ipCount, 0, len(m))
	for ip, c := range m {
		out = append(out, ipCount{ip: ip, count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].ip < out[j].ip
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *securityStatus) readProtections() {
	if _, err := os.Stat("/run/fail2ban/fail2ban.sock"); err == nil {
		s.fail2ban = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", "fail2ban", "ufw", "firewalld", "nftables").Output()
	if err == nil || len(out) > 0 {
		names := []string{"fail2ban", "ufw", "firewalld", "nftables"}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		var fw []string
		for i, st := range lines {
			if i >= len(names) || strings.TrimSpace(st) != "active" {
				continue
			}
			if names[i] == "fail2ban" {
				s.fail2ban = true
			} else {
				fw = append(fw, names[i])
			}
		}
		s.firewall = strings.Join(fw, ",")
	}
	if s.fail2ban {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel2()
		if f2bOut, err := exec.CommandContext(ctx2, "fail2ban-client", "status", "sshd").Output(); err == nil {
			s.fail2banJail = true
			s.fail2banBanned, s.bannedIPs = parseFail2banStatus(string(f2bOut))
		}
	}
}

func parseFail2banStatus(text string) (int, map[string]bool) {
	var banned int
	ips := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if _, val, ok := strings.Cut(line, "Currently banned:"); ok {
			banned, _ = strconv.Atoi(strings.TrimSpace(val))
		}
		if _, val, ok := strings.Cut(line, "Banned IP list:"); ok {
			for _, ip := range strings.Fields(val) {
				ips[ip] = true
			}
		}
	}
	if banned == 0 && len(ips) > 0 {
		banned = len(ips)
	}
	return banned, ips
}

func readSSHDConfig(etcDir string) (port int, passwordAuth *bool) {
	mainPath := filepath.Join(etcDir, "ssh", "sshd_config")
	if _, err := os.Stat(mainPath); err != nil {
		return 0, nil
	}
	port = 22
	defPass := true
	passwordAuth = &defPass
	seenPort := false
	seenPass := false
	visited := map[string]bool{}

	var parseFile func(path string)
	parseFile = func(path string) {
		if visited[path] {
			return
		}
		visited[path] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, raw := range strings.Split(string(data), "\n") {
			line, _, _ := strings.Cut(raw, "#")
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			if key == "match" {
				return
			}
			switch key {
			case "include":
				for _, pat := range fields[1:] {
					if strings.HasPrefix(pat, "/etc/") {
						pat = filepath.Join(etcDir, strings.TrimPrefix(pat, "/etc/"))
					} else if !filepath.IsAbs(pat) {
						pat = filepath.Join(etcDir, "ssh", pat)
					}
					matches, _ := filepath.Glob(pat)
					sort.Strings(matches)
					for _, m := range matches {
						parseFile(m)
					}
				}
			case "port":
				if !seenPort {
					if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
						port = p
						seenPort = true
					}
				}
			case "passwordauthentication":
				if !seenPass {
					v := strings.ToLower(fields[1]) == "yes"
					passwordAuth = &v
					seenPass = true
				}
			}
		}
	}
	parseFile(mainPath)
	return port, passwordAuth
}

func securityReport(_ string, l language) error {
	t := l.pick
	s := probeSecurity(time.Now())
	fmt.Println(t("Server security status:", "服务器安全状态："), s.badge(l))
	fmt.Printf(t("TCP connections: %d established, %d SYN_RECV, %d TIME_WAIT\n", "TCP 连接：%d 已建立，%d SYN_RECV 半连接，%d TIME_WAIT\n"),
		s.established, s.synRecv, s.timeWait)
	if len(s.topConnIPs) > 0 {
		fmt.Println(t("Top connected remote IPs:", "当前连接数最多的远端 IP："))
		for _, item := range s.topConnIPs {
			fmt.Printf("  %-24s %d\n", item.ip, item.count)
		}
	}
	if s.sshChecked {
		fmt.Printf(t("SSH failed logins (last 1h): %d\n", "SSH 登录失败（近 1 小时）：%d\n"), s.sshFailed1h)
		if len(s.sshTopIPs) > 0 {
			fmt.Println(t("Top SSH source IPs (last 1h):", "SSH 试探来源 IP（近 1 小时）："))
			for _, item := range s.sshTopIPs {
				tag := ""
				if s.bannedIPs[item.ip] {
					tag = "  " + ink(green, t("[banned]", "[已封禁]"))
				} else if s.fail2banJail {
					tag = "  " + ink(amber, t("[not banned]", "[未封禁]"))
				}
				fmt.Printf("  %-24s %d%s\n", item.ip, item.count, tag)
			}
		}
		if s.sshLastAcceptIP != "" {
			fmt.Printf(t("Latest successful SSH login: %s (%s, %s)\n", "最近一次成功 SSH 登录：%s（%s，%s）\n"),
				s.sshLastAcceptIP, s.sshLastAcceptMethod, s.sshLastAcceptTime)
		} else {
			fmt.Println(t("Latest successful SSH login: none in recent logs", "最近一次成功 SSH 登录：近期日志中无记录"))
		}
	} else {
		fmt.Println(t("SSH logs: unavailable (no readable auth log or journal access)", "SSH 日志：不可读（无 auth.log 或 journal 权限）"))
	}
	if s.sshPort > 0 && s.sshPasswordAuth != nil {
		authText := ink(green, t("key-only", "仅密钥"))
		if *s.sshPasswordAuth {
			authText = ink(amber, t("password enabled", "允许密码登录"))
		}
		fmt.Printf(t("SSH config: port %d, auth: %s\n", "SSH 配置：端口 %d，认证方式：%s\n"), s.sshPort, authText)
	}
	f2b := t("inactive", "未运行")
	if s.fail2ban {
		if s.fail2banJail {
			f2b = fmt.Sprintf(t("active (sshd jail, %d banned)", "运行中（sshd 防护已启用，当前封禁 %d 个 IP）"), s.fail2banBanned)
		} else {
			f2b = t("active", "运行中")
		}
	}
	fw := s.firewall
	if fw == "" {
		fw = t("none detected", "未检测到")
	}
	fmt.Printf("fail2ban: %s   %s: %s\n", f2b, t("firewall", "防火墙"), fw)

	var tips []string
	if s.sshTopIP != "" && !s.sshTopBanned && s.sshFailed1h >= 20 {
		if s.fail2banJail {
			tips = append(tips, fmt.Sprintf(t("Ban top attacker now: fail2ban-client set sshd banip %s", "立即封禁高频试探 IP：fail2ban-client set sshd banip %s"), s.sshTopIP))
		} else {
			tips = append(tips, fmt.Sprintf(t("Block top attacker IP: ufw deny from %s", "屏蔽高频试探 IP：ufw deny from %s"), s.sshTopIP))
		}
	}
	if s.sshPasswordAuth != nil && *s.sshPasswordAuth {
		tips = append(tips, t("Disable SSH password login (PasswordAuthentication no) after verifying key login", "确认公钥可登录后，建议在 /etc/ssh/sshd_config 关闭密码登录（PasswordAuthentication no）"))
	}
	if s.sshPort == 22 {
		tips = append(tips, t("Consider changing SSH port from 22 to a custom high port", "建议将 SSH 默认 22 端口改为高位端口以减少扫描噪音"))
	}
	if len(tips) > 0 {
		fmt.Println(t("\nRecommendations:", "\n加固建议："))
		for _, tip := range tips {
			fmt.Println("  -", tip)
		}
	}
	return nil
}

func securityTUI(dir string, l language) error {
	out, err := captureOutput(func() error { return securityReport(dir, l) })
	if err != nil {
		return err
	}
	if err := viewBox(l.pick("Security status", "安全状态"), "", colorizeReport(out), l); err != nil {
		return err
	}
	return errCancelled
}
