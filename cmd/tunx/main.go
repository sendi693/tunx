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
	"tunx/internal/naive"
	"tunx/internal/platform"
	"tunx/internal/qr"
	"tunx/internal/reality"
	"tunx/internal/sub"
	"tunx/internal/ui"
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
	cfg, err := config.InitializeFromEnv()
	if err != nil {
		return err
	}

	reader := bufio.NewReader(os.Stdin)
	fmt.Println("=== tunx Interactive Setup Wizard ===")
	fmt.Println(
		"Tip: Press Enter to use the default value or skip; config will be saved to",
		config.ConfigFilePath(cfg.BaseDir),
	)
	fmt.Println()

	promptPort := func(label string, key config.ProtoKey, defPort int) {
		ans := prompt(
			reader,
			fmt.Sprintf("%s port (0 to skip) [%d]: ", label, defPort),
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
				"Hysteria2 port-hopping range ('off' to disable) [%s]: ",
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
				"Reality/TLS SNI (enter 'auto' to scan local /24 neighbors) [%s]: ",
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
		"Enable built-in HTTP subscription server (Clash/Mihomo, Sing-box, Shadowrocket)? [Y/n]: ",
	)
	if subAns == "" || strings.EqualFold(subAns, "y") ||
		strings.EqualFold(subAns, "yes") {
		cfg.SubEnabled = true
		sp := prompt(reader, "Subscription server port [18080]: ")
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
	fmt.Println("\nSaved config to:", config.ConfigFilePath(cfg.BaseDir))
	autoInstallCompletion(root)

	if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
		fmt.Println(
			"No protocols enabled, exiting. Run 'tunx init' anytime to reconfigure.",
		)
		return nil
	}

	goAns := prompt(reader, "Deploy and start services now? [Y/n]: ")
	if goAns == "" || strings.EqualFold(goAns, "y") ||
		strings.EqualFold(goAns, "yes") {
		ctx, stop := signalContext()
		defer stop()
		return deployConfig(ctx, cfg)
	}
	return nil
}

func runStatus(showQR bool) {
	baseDir, err := config.BaseDir()
	fatalIf(err)

	fmt.Println("=== Service Status ===")
	statuses := core.ServiceStatuses(baseDir)
	for _, svc := range core.ManagedServiceDescriptors(baseDir) {
		state := "Stopped"
		if statuses[svc.Key] {
			state = "Running"
		}
		fmt.Printf("  %-14s %s\n", svc.Label+":", state)
	}
	fmt.Println()

	jh := filepath.Join(baseDir, "jh.txt")
	b, err := os.ReadFile(jh)
	if err != nil {
		fmt.Println(
			"No node summary found yet. Run 'tunx init' or 'tunx up' first.",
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
	lock, err := lockDeployment(baseDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	core.ClearHY2PortHopping()
	core.StopAll(baseDir)
	fmt.Println("[OK] All tunx services stopped.")
	return nil
}

func runRestart() error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}
	if err := restartServices(baseDir); err != nil {
		return err
	}
	fmt.Println("[OK] Services restarted.")
	return nil
}

func restartServices(baseDir string) error {
	lock, err := lockDeployment(baseDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	core.StopAll(baseDir)

	xrBin := filepath.Join(baseDir, "xray")
	xrCfg := filepath.Join(baseDir, "xr.json")
	if _, err := os.Stat(xrCfg); err == nil {
		if err := core.StartService("xr", xrBin, []string{"run", "-c", xrCfg}); err != nil {
			return err
		}
	}
	sbBin := filepath.Join(baseDir, "sing-box")
	sbCfg := filepath.Join(baseDir, "sb.json")
	if _, err := os.Stat(sbCfg); err == nil {
		if err := core.StartService("sb", sbBin, []string{"run", "-c", sbCfg}); err != nil {
			return err
		}
	}
	fc, fcErr := config.LoadFileConfig(baseDir)
	if _, err := os.Stat(filepath.Join(baseDir, "hy2.yaml")); err == nil {
		hy2Port := 0
		hy2Jump := ""
		if fcErr == nil {
			hy2Port = fc.Protocols["hysteria2"]
			if hy2Port > 0 {
				hy2Jump = config.EffectiveHY2JumpPorts(&config.Config{
					Ports:      map[config.ProtoKey]int{config.ProtoHYPT: hy2Port},
					HYJumpPort: fc.HY2JumpPorts,
				})
			}
		}
		if err := startHysteria2(baseDir, fcErr == nil && fc.HY2Realtime, hy2Port, hy2Jump); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	snellBin := filepath.Join(baseDir, "snell-server")
	snellCfg := filepath.Join(baseDir, "snell.conf")
	if _, err := os.Stat(snellCfg); err == nil {
		if err := core.StartService("snell", snellBin, []string{"-c", snellCfg}); err != nil {
			return err
		}
	}
	caddyBin := filepath.Join(baseDir, "caddy")
	caddyCfg := filepath.Join(baseDir, naive.ConfigFileName)
	if _, err := os.Stat(caddyCfg); err == nil {
		if err := core.StartService("tunx-naive", caddyBin, naive.Args(caddyCfg)); err != nil {
			return err
		}
	}
	if fcErr == nil {
		cfg := &config.Config{
			BaseDir: baseDir,
			Ports:   make(map[config.ProtoKey]int),
		}
		if err := config.ApplyFileConfig(cfg, fc); err == nil {
			applyOrClearHY2Hopping(cfg)
			if cfg.ArgoProto != "" {
				cfBin := filepath.Join(baseDir, "cloudflared")
				if _, err := os.Stat(cfBin); err == nil {
					if err := startArgoService(context.Background(), cfg, cfBin); err != nil {
						return err
					}
				}
			}
		}
		if fc.Subscription.Enabled {
			if exe, err := os.Executable(); err == nil && exe != "" {
				if err := core.StartService("tunx-sub", exe, []string{"serve-sub"}); err != nil {
					return err
				}
			}
		}
	}
	if fcErr == nil && !fc.DisableRenewal {
		if _, err := os.Stat(filepath.Join(baseDir, renewalFile)); err == nil {
			return startRenewal(baseDir)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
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
		lock, err = lockDeployment(baseDir)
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

func runUI(listen string) error {
	baseDir, err := config.BaseDir()
	if err != nil {
		return err
	}

	ctx, stop := signalContext()
	defer stop()
	return ui.ServeContext(ctx, listen, baseDir, ui.Hooks{
		Deploy: func(ctx context.Context, c *config.Config) error {
			return deployConfig(ctx, c)
		},
		Restart: func(baseDir string) error {
			return restartServices(baseDir)
		},
		Stop: func(baseDir string) error {
			lock, err := lockDeployment(baseDir)
			if err != nil {
				return err
			}
			defer lock.Close()
			core.ClearHY2PortHopping()
			core.StopAll(baseDir)
			return nil
		},
	})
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
