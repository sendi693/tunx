package main

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"tunx/internal/config"
	"tunx/internal/core"
)

const (
	aqua   = "1;38;5;51"
	purple = "1;38;5;141"
	muted  = "38;5;104"
	green  = "38;5;84"
	amber  = "38;5;215"
	focus  = "1;30;48;5;51"
)

func ink(code, s string) string {
	if os.Getenv("NO_COLOR") != "" {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}
func fit(s string, n int) string {
	if n <= 0 {
		return ""
	}
	s = ansi.Truncate(s, n, "…")
	return s + strings.Repeat(" ", max(0, n-ansi.StringWidth(s)))
}
func box(title string, lines []string, w int) []string {
	if w < 5 {
		return make([]string, len(lines)+2)
	}
	title = ansi.Truncate(title, w-5, "…")
	fill := max(0, w-5-ansi.StringWidth(title))
	top := ink(muted, "╭─ ") + ink(aqua, title) + ink(muted, " "+strings.Repeat("─", fill)+"╮")
	out := []string{top}
	for _, line := range lines {
		out = append(out, ink(muted, "│ ")+fit(line, w-4)+ink(muted, " │"))
	}
	return append(out, ink(muted, "╰"+strings.Repeat("─", w-2)+"╯"))
}
func gauge(label, color string, p, n int) string {
	n = max(1, n)
	pct := "  — "
	if p >= 0 {
		pct = fmt.Sprintf("%3d%%", p)
	}
	filled := min(n, max(0, (max(0, p)*n+50)/100))
	return label + " " + ink(color, pct+" "+strings.Repeat("▰", filled)) + ink(muted, strings.Repeat("▱", n-filled))
}
func traffic(series []float64, n int) string {
	if len(series) == 0 {
		return "—"
	}
	n = max(1, n)
	data := series[max(0, len(series)-n):]
	peak := max(1, slices.Max(data))
	var b strings.Builder
	b.WriteString(strings.Repeat(" ", n-len(data)))
	for _, x := range data {
		b.WriteRune('▁' + rune(x/peak*7))
	}
	rate := series[len(series)-1]
	unit := "B/s"
	for _, u := range []string{"KB/s", "MB/s", "GB/s"} {
		if rate < 1000 {
			break
		}
		rate /= 1000
		unit = u
	}
	return fmt.Sprintf("%s %6.1f %-4s", b.String(), rate, unit)
}

type dashboard struct {
	dir     string
	nodes   []string
	cores   []string
	running int
	notice  string
	active  map[string]bool
	checked time.Time
	sec     securityStatus
	monitor
}

func overview(dir string, l language, fc *config.FileConfig, err error) *dashboard {
	d := &dashboard{dir: dir}
	if os.IsNotExist(err) {
		d.notice = l.pick("No saved configuration", "暂无已保存的配置")
	} else if err != nil {
		d.notice = l.pick("Cannot read configuration", "无法读取配置")
	} else {
		for _, s := range config.AllProtocolSpecs {
			if port := fc.Protocols[s.FriendlyName]; port > 0 {
				d.nodes = append(d.nodes, fmt.Sprintf("%s\t%d", nodeLabel(s), port))
				if !slices.Contains(d.cores, s.Core) {
					d.cores = append(d.cores, s.Core)
				}
			}
		}
	}
	return d
}
func (d *dashboard) refresh() {
	if time.Since(d.checked) > 5*time.Second {
		now := time.Now()
		d.active = core.ServiceStatuses(d.dir)
		d.checked = now
		d.running = 0
		for _, name := range d.cores {
			if d.active[strings.ReplaceAll(name, "-", "")] {
				d.running++
			}
		}
		d.sec = probeSecurity(now)
	}
	if time.Since(d.prev.at) >= time.Second {
		d.sample(readCounters("/proc"))
	}
}
func (d *dashboard) brand(w int, l language, large bool) []string {
	status := ink(amber, "● "+l.pick("Idle", "空闲"))
	if d.running > 0 {
		if d.running == len(d.cores) {
			status = ink(green, "● "+l.pick("Online", "在线"))
		} else {
			status = ink(amber, "● "+l.pick("Partial", "部分运行"))
		}
	} else if len(d.cores) > 0 {
		status = ink(amber, "● "+l.pick("Stopped", "已停止"))
	}
	info := runtime.GOOS + " / " + runtime.GOARCH + "   " + version
	if !large {
		return []string{" " + ink(aqua, "TU") + ink(purple, "NX") + "  " + status + "  " + version}
	}
	logo := []string{"▀▀█▀▀ █   █ █▄  █ ▀▄ ▄▀", "  █   █   █ █ ▀▄█   █  ", "  ▀   ▀▄▄▄▀ ▀   ▀ ▄▀ ▀▄"}
	for i, line := range logo {
		var b strings.Builder
		for j, ch := range []rune(line) {
			b.WriteString(ink([]string{aqua, "38;5;45", "38;5;75", "38;5;111", "38;5;105", purple}[j/4], string(ch)))
		}
		logo[i] = "  " + b.String()
	}
	if w >= 66 {
		logo[1] += "     " + status + "   " + info
	} else {
		logo = append(logo, " "+status+"  "+info)
	}
	return logo
}
func (d *dashboard) resources(w int, l language) []string {
	inner := max(1, w-4)
	n := min(22, max(1, inner-10))
	var a, b string
	if w >= 62 {
		avail := max(18, inner-26)
		n = min(32, max(10, avail*30/100))
		size := max(8, avail-n)
		a = gauge("CPU", aqua, d.cpu, n) + "   " + ink(aqua, "↑ "+traffic(d.up, size))
		b = gauge("RAM", purple, d.prev.ram, n) + "   " + ink(purple, "↓ "+traffic(d.down, size))
	} else {
		a = gauge("CPU", aqua, d.cpu, n)
		b = gauge("RAM", purple, d.prev.ram, n)
	}
	return box(l.pick("Host resources", "主机资源"), []string{a, b}, w)
}
func (d *dashboard) securityLines(w int, l language) []string {
	sshLine := l.pick("SSH log: n/a", "SSH 日志: 不可读")
	if d.sec.sshChecked {
		sshLine = fmt.Sprintf(l.pick("SSH 1h: %d fail", "SSH 1h失败: %d 次"), d.sec.sshFailed1h)
		if d.sec.sshTopIP != "" && w >= 42 {
			sshLine += "  " + ink(muted, d.sec.sshTopIP)
			if d.sec.sshTopBanned && w >= 56 {
				sshLine += " " + ink(green, l.pick("[banned]", "[已封禁]"))
			} else if d.sec.fail2banJail && w >= 56 {
				sshLine += " " + ink(amber, l.pick("[unbanned]", "[未封禁]"))
			}
		}
	}
	tcpLine := fmt.Sprintf(l.pick("TCP: %d est · %d SYN", "TCP: %d 活跃 · %d SYN"), d.sec.established, d.sec.synRecv)
	var prot string
	if d.sec.fail2ban {
		prot = "fail2ban"
		if d.sec.fail2banBanned > 0 {
			prot = fmt.Sprintf("fail2ban(%d)", d.sec.fail2banBanned)
		}
	} else if d.sec.firewall != "" {
		prot = d.sec.firewall
	}
	if prot != "" && w >= 48 {
		tcpLine += "  " + ink(green, prot)
	}
	lines := []string{d.sec.badge(l), sshLine, tcpLine}
	if d.sec.sshPort > 0 && d.sec.sshPasswordAuth != nil {
		auth := ink(green, l.pick("key-only", "仅密钥"))
		if *d.sec.sshPasswordAuth {
			auth = ink(amber, l.pick("password", "允许密码"))
		}
		cfgLine := fmt.Sprintf("SSH: %d · %s", d.sec.sshPort, auth)
		if d.sec.sshLastAcceptIP != "" && w >= 54 {
			cfgLine += "  " + ink(muted, l.pick("last: ", "最近: ")+d.sec.sshLastAcceptIP)
		}
		lines = append(lines, cfgLine)
	}
	return lines
}
func (d *dashboard) side(w, h int, l language) []string {
	cores := []string{}
	for _, name := range d.cores {
		state := ink(amber, "○ "+l.pick("Stopped", "已停止"))
		if d.active[strings.ReplaceAll(name, "-", "")] {
			state = ink(green, "● "+l.pick("Running", "运行中"))
		}
		cores = append(cores, fit(name, max(1, w-16))+state)
	}
	nodes := make([]string, len(d.nodes))
	for i, line := range d.nodes {
		if name, port, ok := strings.Cut(line, "\t"); ok {
			nodes[i] = fit(name, max(1, w-10)) + fmt.Sprintf("%6s", port)
		} else {
			nodes[i] = line
		}
	}
	if d.notice != "" {
		nodes = []string{d.notice}
	}
	rows := func(lines []string, n int) []string {
		out := make([]string, n)
		copy(out, lines)
		if len(lines) == 0 {
			out[0] = "—"
		}
		if len(lines) > n {
			out[n-1] = fmt.Sprintf(l.pick("+ %d more", "+ %d 项"), len(lines)-n+1)
		}
		return out
	}
	if h >= 16 {
		secLines := d.securityLines(w, l)
		k := min(max(2, len(cores)), max(2, h-len(secLines)-8))
		out := append(box(l.pick("Nodes", "节点概览"), rows(nodes, max(1, h-k-len(secLines)-6)), w), box(l.pick("Core status", "内核状态"), rows(cores, k), w)...)
		return append(out, box(l.pick("Security", "安全状态"), secLines, w)...)
	}
	k := min(max(2, len(cores)), max(2, h-6))
	return append(box(l.pick("Nodes", "节点概览"), rows(nodes, max(1, h-k-4)), w), box(l.pick("Core status", "内核状态"), rows(cores, k), w)...)
}

func renderMenu(d *dashboard, header string, items []menuItem, l language, pos, w, h int) string {
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	w = max(16, w-1)
	t := l.pick
	var lines []string
	title := t("Menu", "功能菜单")
	help := t("↑↓ Move   Enter Select   L Language   Q Quit", "↑↓ 移动   回车 选择   L 语言   Q 退出")
	if w < 48 {
		help = t("↑↓  Enter  L Lang  Q Quit", "↑↓ 回车 L 语言 Q 退出")
	}
	if d != nil {
		lines = d.brand(w, l, h >= 21 && w >= 28)
		if h >= 18 && w >= 24 {
			lines = append(lines, d.resources(w, l)...)
		}
		summary := fmt.Sprintf(t("%d nodes  ·  %d/%d cores running", "%d 个节点  ·  %d/%d 个内核运行中"), len(d.nodes), d.running, len(d.cores))
		if d.notice != "" {
			summary = d.notice
		}
		lines = append(lines, " "+ink(purple, summary)+"  ·  "+d.sec.badge(l))
	} else {
		fields := strings.Split(strings.TrimSpace(header), "\n")
		lines = []string{ink(aqua, fields[0])}
		if len(fields) > 1 {
			lines = append(lines, ink(amber, ansi.Strip(strings.TrimSpace(fields[1]))))
		}
		title = fmt.Sprintf(t("Protocols  %d/%d", "协议  %d/%d"), pos+1, len(items))
		help = t("↑↓ Move  Space Toggle  E Port  Enter Review  Q Cancel", "↑↓ 移动  空格 勾选  E 端口  回车 预览  Q 取消")
		if w < 54 {
			help = t("↑↓ Space E Port Enter Q", "↑↓ 空格 E 端口 回车 Q")
		}
	}
	availH := max(3, h-len(lines)-1)
	limit := max(1, availH-2)
	start := max(0, min(pos-limit/2, len(items)-limit))
	dual := d != nil && w >= 78 && limit >= 7
	mw := w
	if dual {
		mw = min(56, w-37)
	} else if d == nil {
		mw = min(w, 88)
	}
	var entries []string
	for i := start; i < min(start+limit, len(items)); i++ {
		label := items[i].title
		if d != nil {
			label = fmt.Sprintf("%c  %s", menuKey(i, len(items)), label)
		} else if strings.HasPrefix(label, "[x]") {
			name, port, _ := strings.Cut(label[4:], ":")
			label = "◆ " + fit(strings.TrimSpace(name), mw-15) + " :" + port
		} else {
			label = "◇ " + strings.TrimPrefix(label, "[ ] ")
		}
		if i == pos {
			label = ink(focus, fit("❯ "+label, mw-4))
		} else if strings.HasPrefix(label, "◆") {
			label = ink(green, "  "+label)
		} else {
			label = "  " + label
		}
		entries = append(entries, label)
	}
	for len(entries) < limit {
		entries = append(entries, "")
	}
	menu := box(title, entries, mw)
	if dual {
		side := d.side(w-mw-1, len(menu), l)
		for i := range menu {
			menu[i] += " " + side[i]
		}
	}
	lines = append(lines, menu...)
	lines = append(lines, ink(aqua, help))
	for i, s := range lines {
		lines[i] = ansi.Truncate(s, w, "…")
	}
	return strings.Join(lines, "\r\n")
}

func subMenuKey(i int) byte {
	if i < 9 {
		return '1' + byte(i)
	}
	return 'A' + byte(i-9)
}

func renderSubMenu(title, subtitle string, items []menuItem, l language, pos, w, h int) string {
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	w = max(16, w-1)
	t := l.pick
	lines := []string{" " + ink(aqua, "TU") + ink(purple, "NX") + "  " + ink(muted, "/") + "  " + ink(aqua, title)}
	if subtitle != "" {
		lines = append(lines, " "+ink(muted, subtitle))
	}
	availH := max(3, h-len(lines)-1)
	limit := max(1, availH-2)
	start := max(0, min(pos-limit/2, len(items)-limit))
	mw := min(w, 96)
	var entries []string
	for i := start; i < min(start+limit, len(items)); i++ {
		label := fmt.Sprintf("%c  %s", subMenuKey(i), items[i].title)
		if i == pos {
			label = ink(focus, fit("❯ "+label, mw-4))
		} else {
			label = "  " + label
		}
		entries = append(entries, label)
	}
	for len(entries) < limit {
		entries = append(entries, "")
	}
	lines = append(lines, box(title, entries, mw)...)
	help := t("↑↓ Move   Enter Select   Q/Esc Back", "↑↓ 移动   回车 选择   Q/Esc 返回")
	if w < 44 {
		help = t("↑↓  Enter  Q Back", "↑↓ 回车 Q 返回")
	}
	lines = append(lines, ink(aqua, help))
	for i, s := range lines {
		lines[i] = ansi.Truncate(s, w, "…")
	}
	return strings.Join(lines, "\r\n")
}

func colorizeReport(body string) string {
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "[OK]"):
			lines[i] = ink(green, "[OK]") + line[4:]
		case strings.HasPrefix(line, "[FAIL]"):
			lines[i] = ink("1;38;5;203", "[FAIL]") + line[6:]
		case strings.HasPrefix(line, "[WARN]"):
			lines[i] = ink(amber, "[WARN]") + line[6:]
		case strings.HasPrefix(line, "===") && strings.HasSuffix(line, "==="):
			lines[i] = ink(aqua, line)
		}
	}
	return strings.Join(lines, "\n")
}

func renderViewBox(title, subtitle, body string, l language, offset, w, h int) (string, int) {
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	w = max(16, w-1)
	t := l.pick
	lines := []string{" " + ink(aqua, "TU") + ink(purple, "NX") + "  " + ink(muted, "/") + "  " + ink(aqua, title)}
	if subtitle != "" {
		lines = append(lines, " "+ink(muted, subtitle))
	}
	availH := max(3, h-len(lines)-1)
	limit := max(1, availH-2)
	innerW := max(1, w-4)
	var wrapped []string
	for _, raw := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		if raw == "" {
			wrapped = append(wrapped, "")
			continue
		}
		wrapped = append(wrapped, strings.Split(ansi.Hardwrap(raw, innerW, true), "\n")...)
	}
	if len(wrapped) == 0 {
		wrapped = []string{"—"}
	}
	maxOffset := max(0, len(wrapped)-limit)
	offset = max(0, min(offset, maxOffset))
	visible := make([]string, 0, limit)
	visible = append(visible, wrapped[offset:min(len(wrapped), offset+limit)]...)
	for len(visible) < limit {
		visible = append(visible, "")
	}
	boxTitle := title
	if maxOffset > 0 {
		boxTitle = fmt.Sprintf("%s  %d-%d/%d", title, offset+1, min(len(wrapped), offset+limit), len(wrapped))
	}
	lines = append(lines, box(boxTitle, visible, w)...)
	help := t("↑↓ / PgUp PgDn Scroll   Enter / Q Back", "↑↓ / 翻页 滚动   回车 / Q 返回")
	if w < 44 {
		help = t("↑↓ Scroll  Q Back", "↑↓ 滚动 Q 返回")
	}
	lines = append(lines, ink(aqua, help))
	for i, s := range lines {
		lines[i] = ansi.Truncate(s, w, "…")
	}
	return strings.Join(lines, "\r\n"), maxOffset
}

func styledPreview(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		color := aqua
		if i > 0 {
			switch {
			case strings.HasPrefix(line, "+"):
				color = green
			case strings.HasPrefix(line, "-"):
				color = "38;5;203"
			case strings.HasPrefix(line, "~"):
				color = purple
			default:
				continue
			}
		}
		lines[i] = ink(color, line)
	}
	return strings.Join(lines, "\n")
}
