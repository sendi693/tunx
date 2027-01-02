package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/engine"
)

func operation(l language, action func(string, language) error) func() error {
	return func() error {
		dir, err := config.BaseDir()
		if err != nil {
			return err
		}
		return action(dir, l)
	}
}

func backupMenu(dir string, l language) error {
	t := l.pick
	items := []menuItem{
		{title: t("Create a backup", "创建备份")},
		{title: t("Restore settings and credentials", "恢复配置和凭据")},
	}
	pick, err := chooseSubMenu(t("Backup and restore", "备份与恢复"), t("Choose an action", "请选择操作"), items, l, 0)
	if err != nil {
		return err
	}
	if pick < 0 {
		return errCancelled
	}
	if pick == 0 {
		return runBackup("")
	}
	type snapshot struct {
		path string
		when time.Time
		size int64
	}
	var paths []snapshot
	entries, err := os.ReadDir(filepath.Dir(dir))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "tunx-backup-") {
			continue
		}
		p := filepath.Join(filepath.Dir(dir), e.Name(), "deployment.tar.gz")
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
			paths = append(paths, snapshot{p, info.ModTime(), info.Size()})
		}
	}
	sort.SliceStable(paths, func(i, j int) bool { return paths[i].when.After(paths[j].when) })
	var snapItems []menuItem
	for _, p := range paths {
		snapItems = append(snapItems, menuItem{
			title: fmt.Sprintf("%s   %5.1f MiB   %s", p.when.Format("2006-01-02 15:04"), float64(p.size)/(1<<20), safeLine(filepath.Base(filepath.Dir(p.path)))),
		})
	}
	snapItems = append(snapItems, menuItem{title: t("Enter custom archive path...", "手动输入归档路径...")})
	snapPick, err := chooseSubMenu(t("Restore backup", "选择恢复归档"), t("Only restore trusted backups", "请仅恢复可信备份"), snapItems, l, 0)
	if err != nil {
		return err
	}
	if snapPick < 0 {
		return errCancelled
	}
	r := bufio.NewReader(os.Stdin)
	var file string
	if snapPick < len(paths) {
		file = paths[snapPick].path
	} else {
		file = prompt(r, t("Trusted archive path (Enter cancels): ", "可信归档路径（回车取消）："))
		if file == "" {
			return errCancelled
		}
	}
	return restorePrompt(dir, file, l, r)
}

func restorePrompt(dir, file string, l language, r *bufio.Reader) error {
	t := l.pick
	fmt.Println(file)
	fmt.Println(t("Only use trusted backups. Current files will be backed up first. Restore settings and credentials only. Services stay unchanged.", "请仅使用可信备份。将先备份当前文件，再恢复配置和凭据。运行中的服务保持不变。"))
	if prompt(r, t("Type RESTORE to continue: ", "输入 RESTORE 确认恢复：")) != "RESTORE" {
		return nil
	}
	backup, err := engine.RestoreDeployment(dir, file)
	if backup != "" {
		fmt.Println(t("Safety backup:", "恢复前备份："), backup)
	}
	if err == nil {
		fmt.Println(t("Restored. Select 1 on the dashboard to apply.", "已恢复。返回面板按 1 应用配置。"))
	}
	return err
}

var coreNames = []string{"xray", "sing-box", "hysteria2", "snell-server", "caddy", "cloudflared"}
var versionPattern = regexp.MustCompile(`(?i)\bv?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][a-z0-9.-]+)?`)

func diskVersion(dir, name string) string {
	p := filepath.Join(dir, name)
	if info, e := os.Lstat(p); e != nil || !info.Mode().IsRegular() {
		return "—"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	arg := "version"
	switch strings.TrimSuffix(name, ".previous") {
	case "snell-server":
		arg = "-v"
	case "cloudflared":
		arg = "--version"
	}
	out, _ := exec.CommandContext(ctx, p, arg).CombinedOutput()
	if v := versionPattern.Find(out); v != nil {
		return string(v)
	}
	return "?"
}
func versions(dir string, l language) error {
	fmt.Println(l.pick("    Core             On disk            Previous", "    内核             当前文件           可回滚版本"))
	for i, name := range coreNames {
		fmt.Printf("%d   %-16s %-18s %s\n", i+1, name, diskVersion(dir, name), diskVersion(dir, name+".previous"))
	}
	fmt.Println(l.pick("— missing   ? unknown   Restart after changes to activate.", "— 未安装   ? 版本未知   变更后需重启服务生效。"))
	return nil
}
func coreMenu(dir string, l language) error {
	t := l.pick
	var items []menuItem
	for _, name := range coreNames {
		items = append(items, menuItem{
			title: fmt.Sprintf("%-15s %-15s %s", name, diskVersion(dir, name), diskVersion(dir, name+".previous")),
		})
	}
	items = append(items, menuItem{title: t("Upgrade all installed cores", "升级全部已安装内核")})
	subtitle := t("Core            On disk         Previous  (restart after change)", "内核            当前版本        可回滚    (变更后需重启服务)")
	pick, err := chooseSubMenu(t("Core versions", "内核版本管理"), subtitle, items, l, 0)
	if err != nil {
		return err
	}
	if pick < 0 {
		return errCancelled
	}
	if pick == len(coreNames) {
		ok, err := confirmBox(t("Core versions", "内核版本管理"), t("Upgrade all installed cores?", "升级所有已安装内核？"), l)
		if err != nil {
			return err
		}
		if !ok {
			return errCancelled
		}
		return runUpgrade(nil)
	}
	name := coreNames[pick]
	actions := []menuItem{
		{title: t("Install or update", "安装或升级")},
		{title: t("Roll back to previous version", "回滚到上一版本")},
	}
	act, err := chooseSubMenu(name, t("Choose an action", "请选择操作"), actions, l, 0)
	if err != nil {
		return err
	}
	if act < 0 {
		return errCancelled
	}
	ok, err := confirmBox(name, t("Change binary on disk?", "确认更换磁盘上的内核？"), l)
	if err != nil {
		return err
	}
	if !ok {
		return errCancelled
	}
	if act == 0 {
		return upgradeCore(name)
	}
	if err := core.RestorePreviousCore(dir, name); err != nil {
		return err
	}
	fmt.Println(t("Restored. Restart services to activate.", "已回滚，重启服务后生效。"))
	return nil
}

// Inspect local socket tables without opening connections to the configured ports.
func listeningPorts(dir string) (map[int]bool, bool) {
	ports := map[int]bool{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if os.IsNotExist(err) && strings.HasSuffix(name, "6") {
			continue
		}
		if err != nil {
			return nil, false
		}
		for _, row := range strings.Split(string(data), "\n") {
			f := strings.Fields(row)
			if len(f) < 4 || !(strings.HasPrefix(name, "tcp") && f[3] == "0A" || strings.HasPrefix(name, "udp") && f[3] == "07") {
				continue
			}
			_, hex, ok := strings.Cut(f[1], ":")
			if !ok {
				continue
			}
			if port, err := strconv.ParseUint(hex, 16, 16); err == nil {
				ports[int(port)] = true
			}
		}
	}
	return ports, true
}

func doctor(dir string, l language) error {
	t := l.pick
	data, err := os.ReadFile(config.ConfigFilePath(dir))
	if err != nil {
		return err
	}
	files := map[string][]byte{"tunx.json": data}
	for _, k := range []string{"uuid", "warp_priv", "warp_v6", "warp_res", "ym_vl_re"} {
		if b, e := os.ReadFile(filepath.Join(dir, k)); e == nil {
			files[k] = b
		}
	}
	cfg, err := engine.CheckSnapshot(files)
	if err != nil {
		return fmt.Errorf("%s: %s", t("Check tunx.json", "检查 tunx.json"), safeLine(err.Error()))
	}
	cfg.BaseDir = dir
	bad := 0
	check := func(ok bool, label, hint string) {
		if ok {
			fmt.Println(ink(green, "✓"), label)
		} else {
			bad++
			fmt.Println(ink(amber, "!"), label, " · ", hint)
		}
	}
	check(true, "tunx.json", "")
	check(len(files["uuid"]) > 0, "UUID", t("Missing identity. Check backups.", "身份文件缺失，请检查备份。"))
	needed := map[string]bool{"sub": cfg.SubEnabled, "cloudflared": cfg.ArgoProto != ""}
	for _, s := range config.AllProtocolSpecs {
		if cfg.Ports[s.Key] > 0 {
			needed[strings.ReplaceAll(s.Core, "-", "")] = true
		}
	}
	active := core.ServiceStatuses(dir)
	for _, svc := range core.ManagedServiceDescriptors(dir) {
		if !needed[svc.Key] {
			continue
		}
		if filepath.IsAbs(svc.Pattern) {
			info, e := os.Stat(svc.Pattern)
			check(e == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0, svc.Label+t(" binary", " 内核文件"), t("Install from menu 7", "从菜单 7 安装"))
		}
		check(active[svc.Key], svc.Label, t("Stopped. Check logs, then apply the configuration.", "未运行。查看日志后重新应用配置。"))
	}
	if ports, ok := listeningPorts("/proc/net"); ok {
		report := func(name string, p int) {
			check(ports[p], fmt.Sprintf("%s :%d", name, p), t("No local listener. Check deployment and logs.", "本机未监听，请检查部署和日志。"))
		}
		for _, s := range config.AllProtocolSpecs {
			if p := cfg.Ports[s.Key]; p > 0 {
				report(nodeLabel(s), p)
			}
		}
		if cfg.SubEnabled {
			report(t("Subscription", "订阅"), cfg.SubPort)
		}
	} else {
		fmt.Println(t("Socket tables unavailable. Skipped port checks.", "无法读取端口表，已跳过监听检查。"))
	}
	if cfg.NeedsSNI() {
		cert, e := core.LoadCertificate(cfg.CertPath())
		if e == nil {
			check(time.Now().After(cert.NotBefore) && time.Until(cert.NotAfter) > 7*24*time.Hour, "TLS "+cert.NotAfter.Format("2006-01-02"), t("Check certificate validity or renew", "检查有效期或续期"))
		} else if cfg.TLSCert != "" || cfg.ACME != nil {
			check(false, "TLS", t("Certificate unreadable", "证书不可读"))
		}
	}
	if bad > 0 {
		return fmt.Errorf(t("%d checks need attention", "有 %d 项需要处理"), bad)
	}
	fmt.Println(t("Checks passed.", "检查通过。"))
	return nil
}

var sensitive = regexp.MustCompile(`(?i)(://|\b(?:token|password|passwd|uuid|psk|secret|authorization|private[_ -]?key|subid|cookie|bearer|subscription|access[_ -]?key)\b|[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}|[a-z0-9_+/=-]{32,})`)

func safeLine(line string) string {
	line = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, ansi.Strip(line))
	if sensitive.MatchString(line) {
		return "[redacted]"
	}
	return line
}
func logs(dir string, l language, source string, follow bool) error {
	var args []string
	program := "journalctl"
	args = []string{"--no-pager", "-n", "80", "-o", "short-iso"}
	if follow {
		args = append(args, "-f")
	}
	if source == "argo.log" || source == "renewal.log" {
		p := filepath.Join(dir, source)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("invalid log file")
		}
		program = "tail"
		args = []string{"-n", "80"}
		if follow {
			args = append(args, "-F")
		}
		args = append(args, "--", p)
	} else {
		found := false
		for _, s := range core.ManagedServiceDescriptors(dir) {
			if source == "" || source == s.Label {
				found = true
				args = append(args, "-u", s.Unit+".service")
			}
		}
		if !found {
			return errors.New("unknown log source")
		}
	}
	ctx, cancel := signalContext()
	defer cancel()
	if follow {
		fmt.Println(l.pick("Ctrl+C to stop following", "按 Ctrl+C 停止跟踪"))
	}
	cmd := exec.CommandContext(ctx, program, args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(nil, 1<<20)
	seen := false
	for scanner.Scan() {
		seen = true
		fmt.Println(safeLine(scanner.Text()))
	}
	if scanner.Err() != nil {
		cancel()
	}
	err = cmd.Wait()
	if scanner.Err() != nil {
		return scanner.Err()
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil || !seen {
		return errors.New(l.pick("No logs available. Check journal access or choose a local log.", "无可用日志。请检查系统日志权限或选择本地日志。"))
	}
	return nil
}
func logMenu(dir string, l language) error {
	t := l.pick
	sources := []string{""}
	items := []menuItem{{title: t("All tunx systemd units", "全部 tunx 系统服务")}}
	for _, s := range core.ManagedServiceDescriptors(dir) {
		sources = append(sources, s.Label)
		items = append(items, menuItem{title: s.Label})
	}
	for _, local := range []string{"argo.log", "renewal.log"} {
		sources = append(sources, local)
		items = append(items, menuItem{title: local})
	}
	pick, err := chooseSubMenu(t("Service logs", "运行日志"), t("Select a log source", "选择要查看的日志来源"), items, l, 0)
	if err != nil {
		return err
	}
	if pick < 0 {
		return errCancelled
	}
	modes := []menuItem{
		{title: t("Show recent 80 lines", "查看最近 80 行")},
		{title: t("Follow live (Ctrl+C to stop)", "实时跟踪（按 Ctrl+C 停止）")},
	}
	mode, err := chooseSubMenu(items[pick].title, t("Select view mode", "选择查看方式"), modes, l, 0)
	if err != nil {
		return err
	}
	if mode < 0 {
		return errCancelled
	}
	if mode == 0 {
		out, err := captureOutput(func() error { return logs(dir, l, sources[pick], false) })
		if err != nil {
			if out == "" {
				out = err.Error()
			} else {
				out += "\n" + err.Error()
			}
		}
		if vErr := viewBox(items[pick].title, l.pick("Recent 80 lines", "最近 80 行日志"), out, l); vErr != nil {
			return vErr
		}
		return errCancelled
	}
	return logs(dir, l, sources[pick], true)
}

func doctorTUI(dir string, l language) error {
	out, err := captureOutput(func() error { return doctor(dir, l) })
	if err != nil {
		out += "\n" + ink("1;38;5;203", err.Error())
	}
	if vErr := viewBox(l.pick("Diagnostics", "故障诊断"), "", colorizeReport(out), l); vErr != nil {
		return vErr
	}
	return errCancelled
}

func opsCommands() []*cobra.Command {
	var follow bool
	logCmd := &cobra.Command{Use: "logs [service|argo.log|renewal.log]", Short: "Show recent tunx logs", Args: cobra.MaximumNArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		source := ""
		if len(args) > 0 {
			source = args[0]
		}
		dir, err := config.BaseDir()
		if err != nil {
			return err
		}
		return logs(dir, "en", source, follow)
	}}
	logCmd.Flags().BoolVarP(&follow, "follow", "f", false, "Follow until Ctrl+C")
	return []*cobra.Command{logCmd,
		{Use: "doctor", Short: "Check configuration, services and certificates", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return operation("en", doctor)() }},
		{Use: "security", Short: "Check server security status and attack signals", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return operation("en", securityReport)() }},
		{Use: "versions", Short: "Show installed and previous core versions", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return operation("en", versions)() }},
		{Use: "restore <deployment.tar.gz>", Short: "Restore configuration and credentials from a trusted backup", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
			dir, err := config.BaseDir()
			if err != nil {
				return err
			}
			return restorePrompt(dir, args[0], "en", bufio.NewReader(os.Stdin))
		}},
	}
}
