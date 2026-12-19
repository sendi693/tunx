package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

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
		runStatus(args)
	case "renew", "renew-daemon":
		ctx, stop := signalContext()
		defer stop()
		fatalIf(runRenewal(ctx, cmd == "renew-daemon"))
	case "down":
		runDown()
	case "restart", "res":
		runRestart()
	case "upgrade":
		runUpgrade(args)
	case "firewall":
		fatalIf(runFirewall(args))
	case "hy2-hop-sync":
		runHY2HopSync(args)
	case "rollback":
		if len(args) != 1 {
			fatalIf(fmt.Errorf("usage: tunx rollback <xray|sing-box|hysteria2|snell|caddy>"))
		}
		baseDir, err := config.BaseDir()
		fatalIf(err)
		fatalIf(core.RestorePreviousCore(baseDir, args[0]))
		fmt.Printf(
			"[OK] Restored %s on disk. Restart to activate it.\n",
			args[0],
		)
	case "self-update":
		runSelfUpdate()
	case "self-rollback":
		runSelfRollback()
	case "backup":
		runBackup(args)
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
	case "scan-sni":
		runScanSNI(args)
	case "ui":
		runUI(args)
	case "completion":
		runCompletion(args)
	case "__complete":
		runDynamicComplete(args, os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printHelp()
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Print(
		`tunx - Minimalist multi-core proxy manager (Xray-core + Sing-box + Hysteria2 + Snell + Caddy NaiveProxy + Cloudflared)

Usage:
  tunx                          Interactive setup wizard (if no env vars set)
  tunx init                     Interactive configuration wizard (~/.tunx/tunx.json)
  tunx up [flags]               Apply ~/.tunx/tunx.json (or flags) and start services
  tunx status [--qr]            Show running services, node links, and optional QR codes
  tunx restart                  Restart all deployed services
  tunx renew                    Renew managed certificates or sync external changes
  tunx down                     Stop all running services (keep configs)
  tunx upgrade [core]           Upgrade xray, sing-box, hysteria2, snell, caddy, cloudflared (or installed cores if omitted)
  tunx firewall <action> <port> Manage a per-IP TCP connection rate limit (add, status, remove)
  tunx rollback <core>          Restore previous xray, sing-box, hysteria2, snell, or caddy binary
  tunx self-update              Download and atomically update the tunx binary
  tunx self-rollback            Restore previous tunx binary
  tunx backup [out-dir]         Archive ~/.tunx deployment to a .tar.gz snapshot
  tunx uninstall [--yes]        Stop services and remove ~/.tunx
  tunx scan-sni                 Scan local /24 subnet for Reality SNI candidates
  tunx ui [--listen addr]       Start embedded Web Console (default 127.0.0.1:18081)
  tunx completion <shell|install> Generate or install shell completion (bash, zsh, fish)
  tunx version                  Print version

Examples:
  tunx init
  tunx up --vless-reality 443 --hy2 8443 --sub 18080
  tunx up --tuic 9443 --anytls 10443 --sni www.apple.com
  tunx status
  tunx upgrade
`,
	)
}

func runInit() {
	cfg, err := config.InitializeFromEnv()
	fatalIf(err)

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

	fatalIf(config.EnsureCredentials(cfg))
	fatalIf(config.ValidateConfig(cfg))
	fatalIf(config.SaveToFile(cfg))
	fmt.Println("\nSaved config to:", config.ConfigFilePath(cfg.BaseDir))

	if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
		fmt.Println(
			"No protocols enabled, exiting. Run 'tunx init' anytime to reconfigure.",
		)
		return
	}

	goAns := prompt(reader, "Deploy and start services now? [Y/n]: ")
	if goAns == "" || strings.EqualFold(goAns, "y") ||
		strings.EqualFold(goAns, "yes") {
		ctx, stop := signalContext()
		defer stop()
		fatalIf(deployConfig(ctx, cfg))
	}
}

type upFlags struct {
	protoFlags                         map[config.ProtoKey]*int
	snellMode                          *string
	snellDNSPref                       *string
	subPort                            *int
	subOff                             *bool
	sni                                *string
	tlsCert                            *string
	tlsKey                             *string
	acmeDomain, acmeEmail, acmeWebroot *string
	agreeTOS, autoRenew                *bool
	warp                               *string
	name                               *string
	hyPorts                            *string
	hyObfs                             *string
	ipExp                              *string
	vlessEnc                           *bool
	noVlessEnc                         *bool
	blockPrivate                       *bool
	hy2BlockPrivate                    *bool
	hy2Realtime                        *bool
	argo                               *string
	argoDomain                         *string
	argoToken                          *string
	argoUDP                            *bool
	cfip                               *string
	showQR                             *bool
}

func newUpFlagSet(cfg *config.Config) (*flag.FlagSet, *upFlags) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	f := &upFlags{
		protoFlags: make(map[config.ProtoKey]*int, len(config.AllProtocolSpecs)),
	}
	for _, spec := range config.AllProtocolSpecs {
		f.protoFlags[spec.Key] = fs.Int(spec.CLIFlag, 0, spec.Description)
	}
	f.snellMode = fs.String(
		"snell-mode",
		"",
		"Snell v6 transport mode (default, unshaped, unsafe-raw)",
	)
	f.snellDNSPref = fs.String(
		"snell-dns-ip-pref",
		"",
		"Snell v6 DNS IP preference (default, prefer-ipv4, prefer-ipv6, ipv4-only, ipv6-only)",
	)
	f.subPort = fs.Int("sub", 0, "Enable HTTP subscription server on port")
	f.subOff = fs.Bool("sub-off", false, "Disable HTTP subscription server")
	f.sni = fs.String("sni", "", "Reality SNI domain")
	f.tlsCert = fs.String("tls-cert", "", "Custom PEM TLS certificate chain path (or 'off' to revert to self-signed)")
	f.acmeDomain = fs.String("acme-domain", "", "Let's Encrypt DNS name or off")
	f.acmeEmail = fs.String("acme-email", "", "ACME contact email")
	f.acmeWebroot = fs.String("acme-webroot", "", "Existing HTTP webroot (default standalone HTTP-01)")
	f.agreeTOS = fs.Bool("acme-agree-tos", false, "Accept Let's Encrypt terms for this ACME account")
	f.autoRenew = fs.Bool("auto-renew", !cfg.DisableRenewal, "Check managed certificates daily and external files every 5 minutes")
	f.tlsKey = fs.String("tls-key", "", "Custom PEM TLS private key path (or 'off' to revert to self-signed)")
	f.warp = fs.String("warp", "", "WARP routing mode (e.g. s, x, sx, s4x6)")
	f.name = fs.String("name", "", "Node name prefix")
	f.hyPorts = fs.String(
		"hy2-ports",
		"",
		"Hysteria2 port hopping range (default '20000:30000', 'off' to disable)",
	)
	f.hyObfs = fs.String(
		"hy2-obfs",
		"",
		"Hysteria2 salamander obfs password (or 'auto')",
	)
	f.ipExp = fs.String("ip", "", "Export IP stack (4 or 6)")
	f.vlessEnc = fs.Bool(
		"vless-enc",
		false,
		"Enable Xray VLESS Encryption (disabled by default for client compatibility)",
	)
	f.noVlessEnc = fs.Bool(
		"no-vless-enc",
		false,
		"Disable Xray VLESS Encryption",
	)
	f.hy2Realtime = fs.Bool("hy2-realtime", cfg.HY2Realtime, "Use real-time RR priority 99 for Hysteria2 (may delay other services)")
	f.hy2BlockPrivate = fs.Bool(
		"hy2-block-private",
		cfg.HY2BlockPrivate,
		"Reject private Hysteria2 destinations",
	)
	f.blockPrivate = fs.Bool(
		"block-private",
		cfg.BlockPrivate,
		"Reject private Xray destinations",
	)
	f.argo = fs.String(
		"argo",
		"",
		"Cloudflare Argo target (vless-ws, vmess-ws, vless-xhttp, or off)",
	)
	f.argoDomain = fs.String(
		"argo-domain",
		"",
		"Cloudflare Argo fixed tunnel domain",
	)
	f.argoToken = fs.String(
		"argo-token",
		"",
		"Cloudflare Argo fixed tunnel token",
	)
	f.argoUDP = fs.Bool(
		"argo-udp",
		cfg.ArgoUDP,
		"Use QUIC transport for cloudflared tunnel",
	)
	f.cfip = fs.String(
		"cfip",
		"",
		"Cloudflare preferred IPs/hosts for Argo export (comma/space separated, or 'off')",
	)
	f.showQR = fs.Bool(
		"qr",
		false,
		"Print terminal QR codes for generated node links",
	)
	return fs, f
}

func runUp(args []string) {
	cfg, err := config.InitializeFromEnv()
	fatalIf(err)

	// Load existing ~/.tunx/tunx.json as base if present
	prevBytes, prevErr := os.ReadFile(config.ConfigFilePath(cfg.BaseDir))
	if fc, err := config.LoadFileConfig(cfg.BaseDir); err == nil {
		fatalIf(config.ApplyFileConfig(cfg, fc))
	} else if !errors.Is(err, os.ErrNotExist) {
		fatalIf(fmt.Errorf("parse %s: %w", config.ConfigFilePath(cfg.BaseDir), err))
	}

	fs, fl := newUpFlagSet(cfg)
	protoFlags := fl.protoFlags
	snellMode := fl.snellMode
	snellDNSPref := fl.snellDNSPref
	subPort := fl.subPort
	subOff := fl.subOff
	sni := fl.sni
	warp := fl.warp
	name := fl.name
	hyPorts := fl.hyPorts
	hyObfs := fl.hyObfs
	ipExp := fl.ipExp
	vlessEnc := fl.vlessEnc
	noVlessEnc := fl.noVlessEnc
	blockPrivate := fl.blockPrivate
	hy2BlockPrivate := fl.hy2BlockPrivate
	argo := fl.argo
	argoDomain := fl.argoDomain
	argoToken := fl.argoToken
	argoUDP := fl.argoUDP
	cfip := fl.cfip
	showQR := fl.showQR

	if len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() > 0 {
			fatalIf(fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " ")))
		}
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	cfg.DisableRenewal = !*fl.autoRenew
	if visited["acme-domain"] && isClearOption(*fl.acmeDomain) {
		cfg.ACME = nil
	} else if visited["acme-domain"] || visited["acme-email"] || visited["acme-webroot"] || visited["acme-agree-tos"] {
		if cfg.ACME == nil {
			cfg.ACME = &config.ACMEConfig{}
		}
		if visited["acme-domain"] {
			cfg.ACME.Domain = strings.ToLower(strings.TrimSpace(*fl.acmeDomain))
		}
		if visited["acme-email"] {
			cfg.ACME.Email = strings.TrimSpace(*fl.acmeEmail)
		}
		if visited["acme-webroot"] {
			cfg.ACME.Webroot = *fl.acmeWebroot
		}
		if visited["acme-agree-tos"] {
			cfg.ACME.AgreeTOS = *fl.agreeTOS
		}
	}

	for _, spec := range config.AllProtocolSpecs {
		if !visited[spec.CLIFlag] {
			continue
		}
		val := *protoFlags[spec.Key]
		if val == 0 {
			delete(cfg.Ports, spec.Key)
		} else if val > 0 && val <= 65535 {
			cfg.Ports[spec.Key] = val
		} else {
			fatalIf(fmt.Errorf("invalid port %d for --%s", val, spec.CLIFlag))
		}
	}
	if *snellMode != "" {
		mode, err := config.NormalizeSnellMode(*snellMode)
		fatalIf(err)
		cfg.SnellMode = mode
	}
	if *snellDNSPref != "" {
		pref, err := config.NormalizeSnellDNSIPPref(*snellDNSPref)
		fatalIf(err)
		cfg.SnellDNSIPPref = pref
	}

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
	if *fl.tlsCert != "" {
		raw := strings.TrimSpace(*fl.tlsCert)
		if isClearOption(raw) {
			cfg.TLSCert = ""
			if !visited["tls-key"] {
				cfg.TLSKey = ""
			}
		} else {
			abs, err := filepath.Abs(raw)
			fatalIf(err)
			cfg.TLSCert = abs
		}
	}
	if *fl.tlsKey != "" {
		raw := strings.TrimSpace(*fl.tlsKey)
		if isClearOption(raw) {
			cfg.TLSKey = ""
			if !visited["tls-cert"] {
				cfg.TLSCert = ""
			}
		} else {
			abs, err := filepath.Abs(raw)
			fatalIf(err)
			cfg.TLSKey = abs
		}
	}
	if *warp != "" {
		cfg.WarpRaw = strings.TrimSpace(*warp)
		cfg.WarpPolicy = config.ParseWarpPolicy(cfg.WarpRaw)
		if !cfg.WarpPolicy.SingboxEnabled && !cfg.WarpPolicy.XrayEnabled {
			fatalIf(fmt.Errorf("unsupported warp mode %q", *warp))
		}
	}
	if *name != "" {
		cfg.NamePrefix = *name
	}
	if *hyPorts != "" {
		cfg.HYJumpPort = *hyPorts
	} else if cfg.Ports[config.ProtoHYPT] > 0 && cfg.HYJumpPort == "" {
		cfg.HYJumpPort = config.DefaultHY2JumpPorts
	}
	if *hyObfs != "" {
		cfg.HY2Obfs = strings.TrimSpace(*hyObfs)
	}
	if *sni == "" && needsAutoSNI(cfg) &&
		(cfg.RealitySNI == "apple.com" || strings.EqualFold(cfg.RealitySNI, "auto")) {
		if best, err := autoSelectSNI(); err == nil {
			cfg.RealitySNI = best
		} else {
			fmt.Fprintf(os.Stderr, "[WARN] Auto-scan skipped (%v), keeping %s\n", err, cfg.RealitySNI)
		}
	}
	if *ipExp != "" {
		cfg.IPExport = *ipExp
	}
	if *vlessEnc {
		cfg.VLESSEnc = true
	}
	if *noVlessEnc {
		cfg.VLESSEnc = false
	}
	cfg.BlockPrivate = *blockPrivate
	cfg.HY2BlockPrivate = *hy2BlockPrivate
	cfg.HY2Realtime = *fl.hy2Realtime
	if *argo != "" {
		norm, err := config.NormalizeArgoProto(*argo)
		fatalIf(err)
		cfg.ArgoProto = norm
		if norm == "" {
			cfg.ArgoDomain = ""
			cfg.ArgoToken = ""
			cfg.ArgoUDP = false
		}
	} else if cfg.ArgoProto != "" {
		norm, err := config.NormalizeArgoProto(cfg.ArgoProto)
		fatalIf(err)
		cfg.ArgoProto = norm
	}
	if cfg.ArgoProto != "" {
		k := config.ProtoKey(cfg.ArgoProto)
		if cfg.Ports[k] == 0 {
			switch k {
			case config.ProtoVWPT:
				cfg.Ports[k] = 2086
			case config.ProtoVMPT:
				cfg.Ports[k] = 2095
			case config.ProtoVXPT:
				cfg.Ports[k] = 2082
			}
		}
	}
	if *argoDomain != "" {
		cfg.ArgoDomain = strings.TrimSpace(*argoDomain)
	}
	if *argoToken != "" {
		cfg.ArgoToken = strings.TrimSpace(*argoToken)
	}
	if visited["argo-udp"] {
		cfg.ArgoUDP = *argoUDP
	}
	if *cfip != "" {
		if isClearOption(*cfip) {
			cfg.CFIPs = nil
		} else {
			cfg.CFIPs = strings.Fields(strings.ReplaceAll(*cfip, ",", " "))
		}
	}

	if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
		fmt.Fprintln(
			os.Stderr,
			"Error: no protocols enabled. Run 'tunx init' or pass flags like 'tunx up --vless-reality 443 --hy2 8443 --sub 18080'.",
		)
		os.Exit(1)
	}

	fatalIf(cfg.ResolveHY2Obfs())
	fatalIf(config.ValidateConfig(cfg))
	fatalIf(config.EnsureCredentials(cfg))
	fatalIf(config.SaveToFile(cfg))
	ctx, stop := signalContext()
	defer stop()
	if err := deployConfig(ctx, cfg); err != nil {
		if prevErr == nil {
			_ = config.WriteFileAtomic(config.ConfigFilePath(cfg.BaseDir), prevBytes, 0o600)
		}
		fatalIf(err)
	}
	if *showQR && platform.InteractiveOutput(os.Stdout) {
		if b, err := os.ReadFile(filepath.Join(cfg.BaseDir, "jh.txt")); err == nil {
			printSummaryQRContent(string(b))
		}
	}
}

func needsAutoSNI(cfg *config.Config) bool {
	return cfg.NeedsSNI()
}

func isClearOption(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.EqualFold(s, "off") || strings.EqualFold(s, "none") || s == "-"
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	showQR := fs.Bool("qr", false, "Print terminal QR codes for node links")
	if len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() > 0 {
			fatalIf(fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " ")))
		}
	}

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
	if *showQR {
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

func runDown() {
	baseDir, err := config.BaseDir()
	fatalIf(err)
	lock, err := lockDeployment(baseDir)
	fatalIf(err)
	defer lock.Close()
	core.ClearHY2PortHopping()
	core.StopAll(baseDir)
	fmt.Println("[OK] All tunx services stopped.")
}

func runRestart() {
	baseDir, err := config.BaseDir()
	fatalIf(err)
	fatalIf(restartServices(baseDir))
	fmt.Println("[OK] Services restarted.")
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

func runUpgrade(args []string) {
	targets := args
	if len(targets) == 0 {
		baseDir, err := config.BaseDir()
		fatalIf(err)
		for _, name := range []string{"xray", "sing-box", "hysteria2", "snell-server", "caddy", "cloudflared"} {
			if _, err := os.Stat(filepath.Join(baseDir, name)); err == nil {
				targets = append(targets, name)
			} else if !os.IsNotExist(err) {
				fatalIf(err)
			}
		}
		if len(targets) == 0 {
			fmt.Println("No installed cores to upgrade.")
			return
		}
	}
	if len(targets) == 1 {
		mustUpgrade(targets[0])
		return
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
	if len(errs) > 0 {
		fatalIf(errors.Join(errs...))
	}
}

func resolveSelfBin(baseDir string) string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return filepath.Join(baseDir, "tunx")
}

func runSelfUpdate() {
	baseDir, err := config.BaseDir()
	fatalIf(err)
	targetBin := resolveSelfBin(baseDir)
	updated, err := core.SelfUpdate(baseDir, targetBin)
	fatalIf(err)
	if updated {
		fmt.Println("[OK] Updated tunx binary:", targetBin)
	} else {
		fmt.Println("tunx is already up to date.")
	}
}

func runSelfRollback() {
	baseDir, err := config.BaseDir()
	fatalIf(err)
	targetBin := resolveSelfBin(baseDir)
	fatalIf(core.SelfRollback(baseDir, targetBin))
	fmt.Println("[OK] Restored previous tunx binary")
}

func runBackup(args []string) {
	if len(args) > 1 {
		fatalIf(fmt.Errorf("usage: tunx backup [out-dir]"))
	}
	baseDir, err := config.BaseDir()
	fatalIf(err)
	outDir := ""
	if len(args) == 1 {
		outDir = args[0]
	}
	archivePath, err := core.BackupDeployment(baseDir, outDir)
	fatalIf(err)
	fmt.Printf("Deployment backup: %s\n", archivePath)
}

func runFirewall(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: tunx firewall <add|status|remove> <tcp-port>")
	}
	port, err := strconv.Atoi(args[1])
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid TCP port %q", args[1])
	}
	return core.ManageTCPRateLimit(args[0], port)
}

// runHY2HopSync restores tunx-managed Hysteria2 port-hopping rules. It is
// invoked as a privilege-bearing ExecStartPre/pre_start hook on every service
// start so the rules survive reboots.
func runHY2HopSync(args []string) {
	if len(args) != 2 {
		fatalIf(fmt.Errorf("usage: tunx hy2-hop-sync <port> <ranges>"))
	}
	port, err := strconv.Atoi(args[0])
	if err != nil || port < 1 || port > 65535 {
		fatalIf(fmt.Errorf("invalid Hysteria2 port %q", args[0]))
	}
	if err := core.ApplyHY2PortHopping(port, args[1]); err != nil {
		fatalIf(err)
	}
}

func runUninstall(args []string, force bool) {
	for _, a := range args {
		if a == "--yes" || a == "-y" {
			force = true
		}
	}
	baseDir, err := config.BaseDir()
	fatalIf(err)

	if !force {
		reader := bufio.NewReader(os.Stdin)
		ans := prompt(
			reader,
			fmt.Sprintf("Stop all services and delete %s? [y/N]: ", baseDir),
		)
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			fmt.Println("Cancelled.")
			return
		}
	}
	lock, err := lockDeployment(baseDir)
	fatalIf(err)
	defer lock.Close()
	core.ClearHY2PortHopping()
	core.StopAll(baseDir)
	fatalIf(os.RemoveAll(baseDir))
	fmt.Println("[OK] Uninstalled tunx and removed", baseDir)
}

func mustUpgrade(kind string) {
	fatalIf(upgradeCore(kind))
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

func runServeSub() {
	baseDir, err := config.BaseDir()
	fatalIf(err)
	port, err := config.ReadSubscriptionPort(baseDir)
	fatalIf(err)
	ctx, stop := signalContext()
	defer stop()
	fatalIf(sub.ServeContext(ctx, port, filepath.Join(baseDir, "sub")))
}

func runUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18081", "Web UI listen address")
	if len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() > 0 {
			fatalIf(fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " ")))
		}
	}

	baseDir, err := config.BaseDir()
	fatalIf(err)

	ctx, stop := signalContext()
	defer stop()
	fatalIf(ui.ServeContext(ctx, *listen, baseDir, ui.Hooks{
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
	}))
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

func runScanSNI(args []string) {
	fs := flag.NewFlagSet("scan-sni", flag.ExitOnError)
	ipFlag := fs.String(
		"ip",
		"",
		"Public IPv4 address (auto-detected if omitted)",
	)
	conc := fs.Int(
		"concurrency",
		64,
		"Max concurrent TLS probes (capped at 128)",
	)
	top := fs.Int("top", 10, "Max candidates to display")
	if len(args) > 0 {
		_ = fs.Parse(args)
		if fs.NArg() > 0 {
			fatalIf(fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " ")))
		}
	}

	fmt.Println("Scanning local /24 subnet for Reality SNI candidates...")
	sigCtx, stop := signalContext()
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, 60*time.Second)
	defer cancel()

	candidates, err := reality.ScanSubnet(ctx, reality.ScanOptions{
		PublicIP:    *ipFlag,
		Concurrency: *conc,
	})
	fatalIf(err)

	if len(candidates) == 0 {
		fmt.Println(
			"No suitable TLS 1.3 + h2 non-CDN candidates found in local /24.",
		)
		return
	}

	limit := len(candidates)
	if *top > 0 && *top < limit {
		limit = *top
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
