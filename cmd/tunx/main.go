package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/engine"
	"tunx/internal/mcp"
	"tunx/internal/platform"
	"tunx/internal/qr"
	"tunx/internal/reality"
	"tunx/internal/sub"
)

var version = "dev"

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func runInit(root *cobra.Command) error {
	if interactiveMenu() && !hasProtocolEnv() {
		dir, err := config.BaseDir()
		if err != nil {
			return err
		}
		return editNodes(root, menuLanguage(dir))
	}
	return setup(root, "en")
}
func setup(root *cobra.Command, l language) error {
	t := l.pick
	cfg, err := config.InitializeFromEnv()
	if err != nil {
		return err
	}

	reader := bufio.NewReader(os.Stdin)
	fmt.Println(t("=== tunx Interactive Setup Wizard ===", "=== tunx 配置向导 ==="))
	fmt.Println(
		t("Tip: Press Enter to use the default value or skip; config will be saved to", "按回车使用默认值或跳过，配置将保存到"),
		config.ConfigFilePath(cfg.BaseDir),
	)
	fmt.Println()

	promptPort := func(label string, key config.ProtoKey, defPort int) {
		ans := prompt(
			reader,
			fmt.Sprintf(t("%s port (0 to skip) [%d]: ", "%s 端口（0 跳过）[%d]："), label, defPort),
		)
		applyPromptPort(cfg, label, key, defPort, ans, os.Stderr)
	}

	promptPort("VLESS-TCP-Reality", config.ProtoVLPT, 443)
	promptPort("Hysteria2", config.ProtoHYPT, 8443)
	promptPort("TUIC v5", config.ProtoTUPT, 0)
	promptPort("AnyTLS", config.ProtoANPT, 0)
	promptPort("NaiveProxy (Caddy forwardproxy)", config.ProtoNVPT, 0)
	promptPort("VMess-WS", config.ProtoVMPT, 0)
	promptPort("Shadowsocks-2022", config.ProtoSSPT, 0)
	promptPort("Snell v6", config.ProtoSNPT, 0)

	if cfg.Ports[config.ProtoHYPT] > 0 {
		defJump := config.EffectiveHY2JumpPorts(cfg)
		if defJump == "" {
			defJump = "off"
		}
		jumpAns := prompt(
			reader,
			fmt.Sprintf(
				t("Hysteria2 port-hopping range ('off' to disable) [%s]: ", "Hysteria2 跳跃端口范围（off 关闭）[%s]："),
				defJump,
			),
		)
		if jumpAns != "" {
			cfg.HYJumpPort = jumpAns
		} else if cfg.HYJumpPort == "" {
			cfg.HYJumpPort = config.DefaultHY2JumpPorts
		}
	}

	if needsAutoSNI(cfg) {
		sni := prompt(
			reader,
			fmt.Sprintf(
				t("Reality/TLS SNI (enter 'auto' to scan local /24 neighbors) [%s]: ", "Reality/TLS SNI（输入 auto 扫描本地 /24 网段）[%s]："),
				cfg.RealitySNI,
			),
		)
		if strings.EqualFold(sni, "auto") {
			if best, err := autoSelectSNI(); err == nil {
				cfg.RealitySNI = best
			} else {
				fmt.Fprintf(os.Stderr, "[WARN] Auto-scan failed (%v), keeping %s\n", err, cfg.RealitySNI)
			}
		} else if sni != "" {
			cfg.RealitySNI = sni
		}
	}

	subAns := prompt(
		reader,
		t("Enable built-in HTTP subscription server (Clash/Mihomo, Sing-box, Shadowrocket)? [Y/n]: ", "启用内置 HTTP 订阅服务（Clash/Mihomo、Sing-box、Shadowrocket）？[Y/n] "),
	)
	if subAns == "" || strings.EqualFold(subAns, "y") ||
		strings.EqualFold(subAns, "yes") {
		cfg.SubEnabled = true
		sp := prompt(reader, t("Subscription server port [18080]: ", "订阅端口 [18080]："))
		if sp == "" {
			cfg.SubPort = 18080
		} else if p, err := strconv.Atoi(sp); err == nil && p > 0 && p <= 65535 {
			cfg.SubPort = p
		} else {
			cfg.SubPort = 18080
		}
	}

	if err := config.EnsureCredentials(cfg); err != nil {
		return err
	}
	if err := config.ValidateConfig(cfg); err != nil {
		return err
	}
	if err := config.SaveToFile(cfg); err != nil {
		return err
	}
	fmt.Println(t("\nSaved config to:", "\n配置已保存到："), config.ConfigFilePath(cfg.BaseDir))
	autoInstallCompletion(root)

	if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
		fmt.Println(
			t("No protocols enabled, exiting. Run 'tunx init' anytime to reconfigure.", "未启用任何协议，请重新配置。"),
		)
		return nil
	}

	goAns := prompt(reader, t("Deploy and start services now? [Y/n]: ", "立即部署并启动服务？[Y/n] "))
	if goAns == "" || strings.EqualFold(goAns, "y") ||
		strings.EqualFold(goAns, "yes") {
		ctx, stop := signalContext()
		defer stop()
		return engine.Deploy(ctx, cfg)
	}
	return nil
}

func runStatus(showQR bool) { showStatus(showQR, "en") }
func showStatus(showQR bool, l language) {
	t := l.pick
	baseDir, err := config.BaseDir()
	fatalIf(err)

	fmt.Println(ink(aqua, t("=== Service Status ===", "=== 服务状态 ===")))
	statuses := core.ServiceStatuses(baseDir)
	for _, svc := range core.ManagedServiceDescriptors(baseDir) {
		state := ink(amber, t("Stopped", "已停止"))
		if statuses[svc.Key] {
			state = ink(green, t("Running", "运行中"))
		}
		fmt.Printf("  %-14s %s\n", svc.Label+":", state)
	}
	fmt.Println()

	st, stErr := config.LoadRuntimeState(baseDir)
	if stErr == nil {
		if !platform.InteractiveOutput(os.Stdout) {
			fmt.Println("Node links hidden. Run tunx status in a terminal to view them.")
			return
		}
		printRuntimeState(st, showQR, l)
		return
	}

	jh := filepath.Join(baseDir, "jh.txt")
	b, err := os.ReadFile(jh)
	if err != nil {
		fmt.Println(
			t("No node summary found yet. Run 'tunx init' or 'tunx up' first.", "暂无节点信息，请先配置并部署。"),
		)
		return
	}
	if !platform.InteractiveOutput(os.Stdout) {
		fmt.Println("Node links hidden. Run tunx status in a terminal to view them.")
		return
	}
	content := string(b)
	fmt.Print(content)
	if showQR {
		printSummaryQRContent(content)
	}
}

func printRuntimeState(st *config.RuntimeState, showQR bool, l language) {
	t := l.pick
	if len(st.Links) > 0 {
		fmt.Println(t("=== Single Node Links ===", "=== 节点链接 ==="))
		for _, item := range st.Links {
			fmt.Println(item.URI)
		}
	}
	if len(st.Subs) > 0 {
		fmt.Println(t("\n=== Subscription URLs ===", "\n=== 订阅地址 ==="))
		for _, subItem := range st.Subs {
			fmt.Printf("%-30s %s\n", subItem.Label+":", subItem.URL)
		}
	}
	if showQR {
		for _, item := range st.Links {
			code, err := qr.RenderTerminal(item.URI)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[WARN] QR render skipped: %v\n", err)
				continue
			}
			label := item.Name
			if label == "" {
				label = item.URI
			}
			fmt.Printf("\n=== QR: %s ===\n%s", label, code)
		}
	}
}

func printSummaryQRContent(content string) {
	prefixes := []string{
		"vless://", "vmess://", "trojan://", "hysteria2://",
		"tuic://", "anytls://", "naive+https://", "ss://",
		"socks://", "http://", "https://", "snell://",
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		matched := false
		for _, p := range prefixes {
			if strings.HasPrefix(line, p) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		code, err := qr.RenderTerminal(line)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] QR render skipped: %v\n", err)
			continue
		}
		label := line
		if idx := strings.LastIndex(line, "#"); idx >= 0 && idx+1 < len(line) {
			label = line[idx+1:]
		}
		fmt.Printf("\n=== QR: %s ===\n%s", label, code)
	}
}

func runDown() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	if err := engine.Down(baseDir); err != nil {
		return err
	}
	fmt.Println("[OK] All tunx services stopped.")
	return nil
}

func runRestart() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	if err := engine.Restart(ctx, baseDir); err != nil {
		return err
	}
	fmt.Println("[OK] Services restarted.")
	return nil
}

func runUpgrade(targets []string) error {
	return upgradeTargets(targets)
}

func upgradeTargets(targets []string) error {
	if len(targets) == 0 {
		baseDir, err := config.BaseDir()
		if err != nil {
			return err
		}
		for _, name := range []string{"xray", "sing-box", "hysteria2", "snell-server", "caddy", "cloudflared"} {
			if _, err := os.Stat(filepath.Join(baseDir, name)); err == nil {
				targets = append(targets, name)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if len(targets) == 0 {
			fmt.Println("No installed cores to upgrade.")
			return nil
		}
	}
	if len(targets) == 1 {
		return upgradeCore(targets[0])
	}
	var (
		wg    sync.WaitGroup
		errMu sync.Mutex
		errs  []error
	)
	for _, t := range targets {
		wg.Add(1)
		go func(kind string) {
			defer wg.Done()
			if err := upgradeCore(kind); err != nil {
				errMu.Lock()
				errs = append(errs, err)
				errMu.Unlock()
			}
		}(t)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func resolveSelfBin(baseDir string) string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return filepath.Join(baseDir, "tunx")
}

func runSelfUpdate() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	targetBin := resolveSelfBin(baseDir)
	updated, err := core.SelfUpdate(baseDir, targetBin)
	if err != nil {
		return err
	}
	if updated {
		fmt.Println("[OK] Updated tunx binary:", targetBin)
	} else {
		fmt.Println("tunx is already up to date.")
	}
	return nil
}

func runSelfRollback() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	targetBin := resolveSelfBin(baseDir)
	if err := core.SelfRollback(baseDir, targetBin); err != nil {
		return err
	}
	fmt.Println("[OK] Restored previous tunx binary")
	return nil
}

func runBackup(outDir string) error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	archivePath, err := core.BackupDeployment(baseDir, outDir)
	if err != nil {
		return err
	}
	fmt.Printf("Deployment backup: %s\n", archivePath)
	return nil
}

func runFirewall(action, portArg string) error {
	port, err := strconv.Atoi(portArg)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid TCP port %q", portArg)
	}
	return core.ManageTCPRateLimit(action, port)
}

func runHY2HopSync(portArg, ranges string) error {
	port, err := strconv.Atoi(portArg)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid Hysteria2 port %q", portArg)
	}
	return core.ApplyHY2PortHopping(port, ranges)
}

func runUninstall(force bool) error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}

	if !force {
		reader := bufio.NewReader(os.Stdin)
		ans := prompt(
			reader,
			fmt.Sprintf("Stop all services and delete %s? [y/N]: ", baseDir),
		)
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			fmt.Println("Cancelled.")
			return nil
		}
	}
	var lock *os.File
	if _, statErr := os.Stat(baseDir); statErr == nil {
		lock, err = engine.LockDeployment(baseDir)
		if err != nil {
			return err
		}
		defer func() {
			if lock != nil {
				_ = lock.Close()
			}
		}()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	core.ClearHY2PortHopping()
	core.StopAll(baseDir)
	if lock != nil {
		if err := lock.Close(); err != nil {
			return err
		}
		lock = nil
	}
	if err := os.RemoveAll(baseDir); err != nil {
		return err
	}
	homeDir, homeErr := os.UserHomeDir()
	if homeErr != nil || homeDir == "" {
		homeDir = filepath.Dir(baseDir)
	}
	removeCompletions(homeDir, systemBashCompletionPath)
	fmt.Println("[OK] Uninstalled tunx and removed", baseDir)
	return nil
}

func applyPromptPort(cfg *config.Config, label string, key config.ProtoKey, defPort int, ans string, errOut io.Writer) {
	if ans == "" {
		if defPort > 0 {
			cfg.Ports[key] = defPort
		} else {
			delete(cfg.Ports, key)
		}
		return
	}
	p, err := strconv.Atoi(ans)
	if err != nil || p < 0 || p > 65535 {
		fmt.Fprintf(errOut, "[WARN] Invalid port %q for %s (expected 0 or 1-65535); ignoring input\n", ans, label)
		return
	}
	if p == 0 {
		delete(cfg.Ports, key)
		return
	}
	cfg.Ports[key] = p
}

func upgradeCore(kind string) error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	switch kind {
	case "xray":
		p, err := core.EnsureXray(baseDir, true)
		if err != nil {
			return err
		}
		fmt.Println("[OK] Xray binary ready on disk. Restart to activate:", p)
	case "sing-box":
		p, err := core.EnsureSingbox(baseDir, true)
		if err != nil {
			return err
		}
		fmt.Println("[OK] Sing-box binary ready on disk. Restart to activate:", p)
	case "cloudflared":
		p, err := core.EnsureCloudflared(baseDir, true)
		if err != nil {
			return err
		}
		fmt.Println("[OK] Upgraded cloudflared:", p)
	case "hysteria2", "hy2":
		p, err := core.EnsureHysteria2(baseDir, true)
		if err != nil {
			return err
		}
		fmt.Println("[OK] Hysteria2 binary ready on disk. Restart to activate:", p)
	case "snell", "snell-server":
		p, err := core.EnsureSnell(baseDir, true)
		if err != nil {
			return err
		}
		fmt.Println("[OK] Snell binary ready on disk. Restart to activate:", p)
	case "caddy", "naive":
		p, err := core.EnsureCaddy(baseDir, true)
		if err != nil {
			return err
		}
		fmt.Println("[OK] Naive server (Caddy forwardproxy) binary ready on disk. Restart to activate:", p)
	default:
		return fmt.Errorf("unknown core %q (supported: xray, sing-box, hysteria2, snell, caddy, cloudflared)", kind)
	}
	return nil
}

func runServeSub() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	port, err := config.ReadSubscriptionPort(baseDir)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	return sub.ServeContext(ctx, port, filepath.Join(baseDir, "sub"))
}

func runMCP() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	return mcp.ServeStdio(ctx, baseDir)
}

func autoSelectSNI() (string, error) {
	fmt.Println(
		"Scanning local /24 subnet for Reality SNI candidates (TLS 1.3 + h2, non-CDN)...",
	)
	sigCtx, stop := signalContext()
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, 45*time.Second)
	defer cancel()
	best, err := reality.SelectBestSNI(ctx, reality.ScanOptions{})
	if err != nil {
		return "", err
	}
	fmt.Printf(
		"[OK] Selected Reality SNI: %s (%s, %s, HTTP %d)\n",
		best.Domain,
		best.IP,
		best.Latency.Round(time.Millisecond),
		best.HTTPStatus,
	)
	return best.Domain, nil
}

func runScanSNI(publicIP string, concurrency, top int) error {
	fmt.Println("Scanning local /24 subnet for Reality SNI candidates...")
	sigCtx, stop := signalContext()
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, 60*time.Second)
	defer cancel()

	candidates, err := reality.ScanSubnet(ctx, reality.ScanOptions{
		PublicIP:    publicIP,
		Concurrency: concurrency,
	})
	if err != nil {
		return err
	}

	if len(candidates) == 0 {
		fmt.Println(
			"No suitable TLS 1.3 + h2 non-CDN candidates found in local /24.",
		)
		return nil
	}

	limit := len(candidates)
	if top > 0 && top < limit {
		limit = top
	}
	fmt.Printf(
		"%-16s %-30s %-10s %-6s %s\n",
		"IP",
		"DOMAIN",
		"LATENCY",
		"HTTP",
		"ISSUER",
	)
	for _, c := range candidates[:limit] {
		fmt.Printf(
			"%-16s %-30s %-10s %-6d %s\n",
			c.IP,
			c.Domain,
			c.Latency.Round(time.Millisecond),
			c.HTTPStatus,
			c.Issuer,
		)
	}
	return nil
}

func hasProtocolEnv() bool {
	for _, k := range config.FriendlyToProtoKey {
		if _, ok := os.LookupEnv(string(k)); ok {
			return true
		}
	}
	return false
}

func prompt(r *bufio.Reader, label string) string {
	fmt.Print(label)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func fatalIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
