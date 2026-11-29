package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tunx/internal/config"
	"tunx/internal/container"
	"tunx/internal/core"
	"tunx/internal/reality"
	"tunx/internal/sap"
	"tunx/internal/singbox"
	"tunx/internal/sub"
	"tunx/internal/xray"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		// If already configured or env vars are set, show help or run init
		if hasProtocolEnv() {
			runUp(nil)
			return
		}
		runInit()
		return
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "-h", "--help", "help":
		printHelp()
	case "version", "-v", "--version":
		fmt.Println("tunx", version)
	case "init":
		runInit()
	case "up", "apply", "install", "rep":
		runUp(args)
	case "status", "list":
		runStatus()
	case "down":
		runDown()
	case "restart", "res":
		runRestart()
	case "upgrade":
		runUpgrade(args)
	case "upx":
		mustUpgrade("xray")
	case "ups":
		mustUpgrade("sing-box")
	case "upa":
		mustUpgrade("cloudflared")
	case "uninstall", "del":
		runUninstall(args, cmd == "del")
	case "serve-sub":
		runServeSub()
	case "container":
		runContainer()
	case "scan-sni":
		runScanSNI(args)
	case "sap":
		action := "deploy"
		if len(args) > 0 {
			action = args[0]
		}
		fatalIf(sap.Run(action))
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printHelp()
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Print(`tunx - Minimalist multi-core proxy manager (Xray-core + Sing-box + Cloudflared)

Usage:
  tunx                          Interactive setup wizard (if no env vars set)
  tunx init                     Interactive configuration wizard (~/.tunx/tunx.json)
  tunx up [flags]               Apply ~/.tunx/tunx.json (or flags) and start services
  tunx status                   Show running services, node links, and subscription URLs
  tunx restart                  Restart all deployed services
  tunx down                     Stop all running services (keep configs)
  tunx upgrade [core]           Upgrade xray, sing-box, cloudflared (or all if omitted)
  tunx uninstall [--yes]        Stop services and remove ~/.tunx
  tunx scan-sni                 Scan local /24 subnet for Reality SNI candidates
  tunx container                Run single-port container HTTP + VLESS-WS server
  tunx sap <deploy|keepalive|delete>
  tunx version                  Print version

Examples:
  tunx init
  tunx up --vless-reality 443 --hy2 8443 --sub 18080
  tunx up --tuic 9443 --anytls 10443 --sni www.apple.com
  tunx status
  tunx upgrade
`)
}

func runInit() {
	cfg, err := config.LoadFromEnv()
	fatalIf(err)

	reader := bufio.NewReader(os.Stdin)
	fmt.Println("=== tunx 交互式配置向导 ===")
	fmt.Println("提示：直接回车表示使用默认值或跳过；配置文件将保存至", config.ConfigFilePath(cfg.BaseDir))
	fmt.Println()

	promptPort := func(label string, key config.ProtoKey, defPort int) {
		ans := prompt(reader, fmt.Sprintf("%s 端口 (输入 0 跳过) [%d]: ", label, defPort))
		if ans == "" {
			cfg.Ports[key] = defPort
			return
		}
		p, err := strconv.Atoi(ans)
		if err == nil && p > 0 && p <= 65535 {
			cfg.Ports[key] = p
		}
	}

	promptPort("VLESS-TCP-Reality", config.ProtoVLPT, 443)
	promptPort("Hysteria2", config.ProtoHYPT, 8443)
	promptPort("TUIC v5", config.ProtoTUPT, 0)
	promptPort("AnyTLS", config.ProtoANPT, 0)
	promptPort("VMess-WS", config.ProtoVMPT, 0)
	promptPort("Shadowsocks-2022", config.ProtoSSPT, 0)

	if cfg.Ports[config.ProtoVLPT] > 0 {
		sni := prompt(reader, fmt.Sprintf("Reality 伪装域名 (输入 auto 自动扫描同 /24 邻居) [%s]: ", cfg.RealitySNI))
		if strings.EqualFold(sni, "auto") {
			if best, err := autoSelectSNI(); err == nil {
				cfg.RealitySNI = best
			} else {
				fmt.Fprintf(os.Stderr, "[WARN] 自动扫描失败 (%v)，继续使用 %s\n", err, cfg.RealitySNI)
			}
		} else if sni != "" {
			cfg.RealitySNI = sni
		}
	}

	subAns := prompt(reader, "是否开启内置订阅服务 (Clash/Mihomo, Sing-box, Shadowrocket)? [Y/n]: ")
	if subAns == "" || strings.EqualFold(subAns, "y") || strings.EqualFold(subAns, "yes") {
		cfg.SubEnabled = true
		sp := prompt(reader, "订阅服务端口 [18080]: ")
		if sp == "" {
			cfg.SubPort = 18080
		} else if p, err := strconv.Atoi(sp); err == nil && p > 0 && p <= 65535 {
			cfg.SubPort = p
		} else {
			cfg.SubPort = 18080
		}
	}

	fatalIf(config.EnsureCredentials(cfg))
	fatalIf(config.SaveToFile(cfg))
	fmt.Println("\n已保存配置到:", config.ConfigFilePath(cfg.BaseDir))

	if !cfg.HasXray() && !cfg.HasSingbox() {
		fmt.Println("未启用任何协议，已退出。可随时运行 tunx init 重新配置。")
		return
	}

	goAns := prompt(reader, "是否立即部署并启动服务? [Y/n]: ")
	if goAns == "" || strings.EqualFold(goAns, "y") || strings.EqualFold(goAns, "yes") {
		deployConfig(cfg)
	}
}

func runUp(args []string) {
	cfg, err := config.LoadFromEnv()
	fatalIf(err)

	// Load existing ~/.tunx/tunx.json as base if present
	if fc, err := config.LoadFileConfig(cfg.BaseDir); err == nil {
		fatalIf(config.ApplyFileConfig(cfg, fc))
	}

	fs := flag.NewFlagSet("up", flag.ExitOnError)
	vlpt := fs.Int("vless-reality", 0, "VLESS-TCP-Reality port")
	xhpt := fs.Int("vless-xhttp-reality", 0, "VLESS-XHTTP-Reality port")
	vxpt := fs.Int("vless-xhttp", 0, "VLESS-XHTTP port")
	vwpt := fs.Int("vless-ws", 0, "VLESS-WS port")
	vmpt := fs.Int("vmess-ws", 0, "VMess-WS port")
	hypt := fs.Int("hy2", 0, "Hysteria2 port")
	tupt := fs.Int("tuic", 0, "TUIC v5 port")
	anpt := fs.Int("anytls", 0, "AnyTLS port")
	arpt := fs.Int("any-reality", 0, "Any-Reality port")
	sspt := fs.Int("ss2022", 0, "Shadowsocks-2022 port")
	sopt := fs.Int("socks5", 0, "SOCKS5 port")
	subPort := fs.Int("sub", 0, "Enable HTTP subscription server on port")
	subOff := fs.Bool("sub-off", false, "Disable HTTP subscription server")
	sni := fs.String("sni", "", "Reality SNI domain")
	warp := fs.String("warp", "", "WARP routing mode (e.g. s, x, sx, s4x6)")
	name := fs.String("name", "", "Node name prefix")
	hyPorts := fs.String("hy2-ports", "", "Hysteria2 port hopping (e.g. '123:456 789')")
	ipExp := fs.String("ip", "", "Export IP stack (4 or 6)")

	if len(args) > 0 {
		_ = fs.Parse(args)
	}

	setPortIfFlag := func(val int, key config.ProtoKey) {
		if val > 0 && val <= 65535 {
			cfg.Ports[key] = val
		}
	}
	setPortIfFlag(*vlpt, config.ProtoVLPT)
	setPortIfFlag(*xhpt, config.ProtoXHPT)
	setPortIfFlag(*vxpt, config.ProtoVXPT)
	setPortIfFlag(*vwpt, config.ProtoVWPT)
	setPortIfFlag(*vmpt, config.ProtoVMPT)
	setPortIfFlag(*hypt, config.ProtoHYPT)
	setPortIfFlag(*tupt, config.ProtoTUPT)
	setPortIfFlag(*anpt, config.ProtoANPT)
	setPortIfFlag(*arpt, config.ProtoARPT)
	setPortIfFlag(*sspt, config.ProtoSSPT)
	setPortIfFlag(*sopt, config.ProtoSOPT)

	if *subPort > 0 && *subPort <= 65535 {
		cfg.SubEnabled = true
		cfg.SubPort = *subPort
	}
	if *subOff {
		cfg.SubEnabled = false
	}
	if *sni != "" {
		if strings.EqualFold(*sni, "auto") {
			best, err := autoSelectSNI()
			fatalIf(err)
			cfg.RealitySNI = best
		} else {
			cfg.RealitySNI = *sni
		}
	}
	if *warp != "" {
		cfg.WarpRaw = *warp
		cfg.WarpPolicy = config.ParseWarpPolicy(*warp)
	}
	if *name != "" {
		cfg.NamePrefix = *name
	}
	if *hyPorts != "" {
		cfg.HYJumpPort = *hyPorts
	}
	if *ipExp != "" {
		cfg.IPExport = *ipExp
	}

	if !cfg.HasXray() && !cfg.HasSingbox() {
		fmt.Fprintln(os.Stderr, "Error: no protocols enabled. Run 'tunx init' or pass flags like 'tunx up --vless-reality 443 --hy2 8443 --sub 18080'.")
		os.Exit(1)
	}

	fatalIf(config.EnsureCredentials(cfg))
	fatalIf(config.SaveToFile(cfg))
	deployConfig(cfg)
}

func deployConfig(cfg *config.Config) {
	certPath, keyPath, err := core.EnsureSelfSignedCert(cfg.BaseDir)
	fatalIf(err)

	var xrKeys *xray.Keys
	if cfg.HasXray() {
		xrBin, err := core.EnsureXray(cfg.BaseDir, false)
		fatalIf(err)
		xrKeys, err = xray.EnsureKeys(cfg, xrBin)
		fatalIf(err)
		xrCfg, err := xray.WriteConfig(cfg, xrKeys, certPath, keyPath)
		fatalIf(err)
		fatalIf(core.ValidateConfig(xrBin, xrCfg, "xray"))
		fatalIf(core.StartService("xr", xrBin, "run -c "+xrCfg))
		fmt.Println("[OK] Xray-core started:", xrCfg)
	}

	var sbKeys *singbox.Keys
	if cfg.HasSingbox() {
		sbBin, err := core.EnsureSingbox(cfg.BaseDir, false)
		fatalIf(err)
		sbKeys, err = singbox.EnsureKeys(cfg, sbBin)
		fatalIf(err)
		sbCfg, err := singbox.WriteConfig(cfg, sbKeys, certPath, keyPath)
		fatalIf(err)
		fatalIf(core.ValidateConfig(sbBin, sbCfg, "sing-box"))
		fatalIf(core.StartService("sb", sbBin, "run -c "+sbCfg))
		fmt.Println("[OK] Sing-box started:", sbCfg)
	}

	if cfg.ArgoProto != "" {
		cfBin, err := core.EnsureCloudflared(cfg.BaseDir, false)
		fatalIf(err)
		fmt.Println("[OK] Cloudflared ready:", cfBin)
	}

	serverIP := sub.DetectPublicIP(cfg.IPExport)
	summary, err := sub.Generate(cfg, xrKeys, sbKeys, serverIP)
	fatalIf(err)

	if cfg.SubEnabled {
		_ = os.MkdirAll(cfg.SubDir, 0o755)
		exe, _ := os.Executable()
		if exe != "" {
			_ = core.StartService("tunx-sub", exe, "serve-sub")
			fmt.Printf("[OK] Subscription server started on :%d (%s)\n", cfg.SubPort, cfg.SubDir)
		}
	}
	fmt.Println()
	fmt.Print(summary)
}

func runStatus() {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")

	fmt.Println("=== Service Status ===")
	printSvc := func(label, svc, pat string) {
		state := "Stopped"
		if core.IsServiceRunning(svc, pat) {
			state = "Running"
		}
		fmt.Printf("  %-14s %s\n", label+":", state)
	}
	printSvc("xray", "xr", filepath.Join(baseDir, "xray"))
	printSvc("sing-box", "sb", filepath.Join(baseDir, "sing-box"))
	printSvc("cloudflared", "argo", filepath.Join(baseDir, "cloudflared"))
	printSvc("sub-server", "tunx-sub", "serve-sub")
	fmt.Println()

	jh := filepath.Join(baseDir, "jh.txt")
	b, err := os.ReadFile(jh)
	if err != nil {
		fmt.Println("No node summary found yet. Run 'tunx init' or 'tunx up' first.")
		return
	}
	fmt.Print(string(b))
}

func runDown() {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	core.StopAll(baseDir)
	fmt.Println("[OK] All tunx services stopped.")
}

func runRestart() {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	core.StopAll(baseDir)

	xrBin := filepath.Join(baseDir, "xray")
	xrCfg := filepath.Join(baseDir, "xr.json")
	if _, err := os.Stat(xrCfg); err == nil {
		fatalIf(core.StartService("xr", xrBin, "run -c "+xrCfg))
	}
	sbBin := filepath.Join(baseDir, "sing-box")
	sbCfg := filepath.Join(baseDir, "sb.json")
	if _, err := os.Stat(sbCfg); err == nil {
		fatalIf(core.StartService("sb", sbBin, "run -c "+sbCfg))
	}
	if fc, err := config.LoadFileConfig(baseDir); err == nil && fc.Subscription.Enabled {
		if exe, err := os.Executable(); err == nil && exe != "" {
			_ = core.StartService("tunx-sub", exe, "serve-sub")
		}
	}
	fmt.Println("[OK] Services restarted.")
}

func runUpgrade(args []string) {
	targets := []string{"xray", "sing-box", "cloudflared"}
	if len(args) > 0 {
		targets = args
	}
	for _, t := range targets {
		mustUpgrade(t)
	}
}

func runUninstall(args []string, force bool) {
	for _, a := range args {
		if a == "--yes" || a == "-y" {
			force = true
		}
	}
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")

	if !force {
		reader := bufio.NewReader(os.Stdin)
		ans := prompt(reader, fmt.Sprintf("确认停止所有服务并删除 %s ? [y/N]: ", baseDir))
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			fmt.Println("已取消。")
			return
		}
	}
	core.StopAll(baseDir)
	_ = os.RemoveAll(baseDir)
	fmt.Println("[OK] Uninstalled tunx and removed", baseDir)
}

func mustUpgrade(kind string) {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	switch kind {
	case "xray":
		p, err := core.EnsureXray(baseDir, true)
		fatalIf(err)
		fmt.Println("[OK] Upgraded xray:", p)
	case "sing-box":
		p, err := core.EnsureSingbox(baseDir, true)
		fatalIf(err)
		fmt.Println("[OK] Upgraded sing-box:", p)
	case "cloudflared":
		p, err := core.EnsureCloudflared(baseDir, true)
		fatalIf(err)
		fmt.Println("[OK] Upgraded cloudflared:", p)
	default:
		fmt.Fprintf(os.Stderr, "Unknown core %q (supported: xray, sing-box, cloudflared)\n", kind)
		os.Exit(1)
	}
}

func runContainer() {
	fatalIf(container.Serve(func() {
		cfg, err := config.LoadFromEnv()
		if err != nil {
			return
		}
		if cfg.HasXray() || cfg.HasSingbox() {
			deployConfig(cfg)
		}
	}))
}

func runServeSub() {
	cfg, err := config.LoadFromEnv()
	fatalIf(err)
	if fc, err := config.LoadFileConfig(cfg.BaseDir); err == nil {
		_ = config.ApplyFileConfig(cfg, fc)
	}
	port := cfg.SubPort
	if port == 0 {
		port = 18080
	}
	fatalIf(sub.Serve(port, cfg.SubDir))
}

func autoSelectSNI() (string, error) {
	fmt.Println("Scanning local /24 subnet for Reality SNI candidates (TLS 1.3 + h2, non-CDN)...")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	best, err := reality.SelectBestSNI(ctx, reality.ScanOptions{})
	if err != nil {
		return "", err
	}
	fmt.Printf("[OK] Selected Reality SNI: %s (%s, %s, HTTP %d)\n",
		best.Domain, best.IP, best.Latency.Round(time.Millisecond), best.HTTPStatus)
	return best.Domain, nil
}

func runScanSNI(args []string) {
	fs := flag.NewFlagSet("scan-sni", flag.ExitOnError)
	ipFlag := fs.String("ip", "", "Public IPv4 address (auto-detected if omitted)")
	conc := fs.Int("concurrency", 15, "Max concurrent TLS probes (capped at 20)")
	top := fs.Int("top", 10, "Max candidates to display")
	if len(args) > 0 {
		_ = fs.Parse(args)
	}

	fmt.Println("Scanning local /24 subnet for Reality SNI candidates...")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	candidates, err := reality.ScanSubnet(ctx, reality.ScanOptions{
		PublicIP:    *ipFlag,
		Concurrency: *conc,
	})
	fatalIf(err)

	if len(candidates) == 0 {
		fmt.Println("No suitable TLS 1.3 + h2 non-CDN candidates found in local /24.")
		return
	}

	limit := len(candidates)
	if *top > 0 && *top < limit {
		limit = *top
	}
	fmt.Printf("%-16s %-30s %-10s %-6s %s\n", "IP", "DOMAIN", "LATENCY", "HTTP", "ISSUER")
	for _, c := range candidates[:limit] {
		fmt.Printf("%-16s %-30s %-10s %-6d %s\n",
			c.IP, c.Domain, c.Latency.Round(time.Millisecond), c.HTTPStatus, c.Issuer)
	}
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
