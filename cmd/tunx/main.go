package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/qr"
	"tunx/internal/reality"
	"tunx/internal/singbox"
	"tunx/internal/sub"
	"tunx/internal/ui"
	"tunx/internal/warp"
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
		runStatus(args)
	case "down":
		runDown()
	case "restart", "res":
		runRestart()
	case "upgrade":
		runUpgrade(args)
	case "firewall":
		fatalIf(run_firewall(args))
	case "rollback":
		if len(args) != 1 {
			fatalIf(fmt.Errorf("usage: tunx rollback <xray|sing-box>"))
		}
		home, err := os.UserHomeDir()
		fatalIf(err)
		fatalIf(core.RestorePreviousCore(filepath.Join(home, ".tunx"), args[0]))
		fmt.Printf("[OK] Restored %s on disk. Restart to activate it.\n", args[0])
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
  tunx status [--qr]            Show running services, node links, and optional QR codes
  tunx restart                  Restart all deployed services
  tunx down                     Stop all running services (keep configs)
  tunx upgrade [core]           Upgrade xray, sing-box, cloudflared (or all if omitted)
  tunx firewall <action> <port> Manage a per-IP TCP connection rate limit (add, status, remove)
  tunx rollback <core>          Restore previous xray or sing-box binary
  tunx self-update              Download and atomically update the tunx binary
  tunx self-rollback            Restore previous tunx binary
  tunx backup [out-dir]         Archive ~/.tunx deployment to a .tar.gz snapshot
  tunx uninstall [--yes]        Stop services and remove ~/.tunx
  tunx scan-sni                 Scan local /24 subnet for Reality SNI candidates
  tunx ui [--listen addr]       Start embedded Web Console (default 127.0.0.1:18081)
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
	fmt.Println("=== tunx Interactive Setup Wizard ===")
	fmt.Println("Tip: Press Enter to use the default value or skip; config will be saved to", config.ConfigFilePath(cfg.BaseDir))
	fmt.Println()

	promptPort := func(label string, key config.ProtoKey, defPort int) {
		ans := prompt(reader, fmt.Sprintf("%s port (0 to skip) [%d]: ", label, defPort))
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

	if cfg.Ports[config.ProtoHYPT] > 0 {
		defJump := config.EffectiveHY2JumpPorts(cfg)
		if defJump == "" {
			defJump = "off"
		}
		jumpAns := prompt(reader, fmt.Sprintf("Hysteria2 port-hopping range ('off' to disable) [%s]: ", defJump))
		if jumpAns != "" {
			cfg.HYJumpPort = jumpAns
		} else if cfg.HYJumpPort == "" {
			cfg.HYJumpPort = config.DefaultHY2JumpPorts
		}
	}

	if needsAutoSNI(cfg) {
		sni := prompt(reader, fmt.Sprintf("Reality/TLS SNI (enter 'auto' to scan local /24 neighbors) [%s]: ", cfg.RealitySNI))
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

	subAns := prompt(reader, "Enable built-in HTTP subscription server (Clash/Mihomo, Sing-box, Shadowrocket)? [Y/n]: ")
	if subAns == "" || strings.EqualFold(subAns, "y") || strings.EqualFold(subAns, "yes") {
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
	fatalIf(config.SaveToFile(cfg))
	fmt.Println("\nSaved config to:", config.ConfigFilePath(cfg.BaseDir))

	if !cfg.HasXray() && !cfg.HasSingbox() {
		fmt.Println("No protocols enabled, exiting. Run 'tunx init' anytime to reconfigure.")
		return
	}

	goAns := prompt(reader, "Deploy and start services now? [Y/n]: ")
	if goAns == "" || strings.EqualFold(goAns, "y") || strings.EqualFold(goAns, "yes") {
		fatalIf(deployConfig(cfg))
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
	vwst := fs.Int("vless-ws-tls", 0, "VLESS-WS-TLS port")
	vgrt := fs.Int("vless-grpc-reality", 0, "VLESS-gRPC-Reality port")
	vhpt := fs.Int("vless-httpupgrade", 0, "VLESS-HTTPUpgrade port")
	trrp := fs.Int("trojan-reality", 0, "Trojan-TCP-Reality port")
	vmpt := fs.Int("vmess-ws", 0, "VMess-WS port")
	vmst := fs.Int("vmess-ws-tls", 0, "VMess-WS-TLS port")
	trpt := fs.Int("trojan", 0, "Trojan-TCP-TLS port")
	hypt := fs.Int("hy2", 0, "Hysteria2 port")
	tupt := fs.Int("tuic", 0, "TUIC v5 port")
	anpt := fs.Int("anytls", 0, "AnyTLS port")
	arpt := fs.Int("any-reality", 0, "Any-Reality port")
	nvpt := fs.Int("naive", 0, "NaiveProxy port")
	stpt := fs.Int("shadowtls", 0, "ShadowTLS v3 + Shadowsocks-2022 port")
	sspt := fs.Int("ss2022", 0, "Shadowsocks-2022 port")
	sopt := fs.Int("socks5", 0, "SOCKS5 port")
	mxpt := fs.Int("mixed", 0, "Mixed (SOCKS5 + HTTP) port")
	htpt := fs.Int("http", 0, "HTTP(S) proxy port")
	subPort := fs.Int("sub", 0, "Enable HTTP subscription server on port")
	subOff := fs.Bool("sub-off", false, "Disable HTTP subscription server")
	sni := fs.String("sni", "", "Reality SNI domain")
	warp := fs.String("warp", "", "WARP routing mode (e.g. s, x, sx, s4x6)")
	name := fs.String("name", "", "Node name prefix")
	hyPorts := fs.String("hy2-ports", "", "Hysteria2 port hopping range (default '20000:30000', 'off' to disable)")
	hyObfs := fs.String("hy2-obfs", "", "Hysteria2 salamander obfs password (or 'auto')")
	ipExp := fs.String("ip", "", "Export IP stack (4 or 6)")
	vlessEnc := fs.Bool("vless-enc", false, "Enable Xray VLESS Encryption (disabled by default for client compatibility)")
	noVlessEnc := fs.Bool("no-vless-enc", false, "Disable Xray VLESS Encryption")
	hy2_block_private := fs.Bool("hy2-block-private", cfg.Hy2_block_private, "Reject private Hysteria2 destinations")
	argo := fs.String("argo", "", "Cloudflare Argo target (vless-ws, vmess-ws, vless-xhttp, or off)")
	argoDomain := fs.String("argo-domain", "", "Cloudflare Argo fixed tunnel domain")
	argoToken := fs.String("argo-token", "", "Cloudflare Argo fixed tunnel token")
	argoUDP := fs.Bool("argo-udp", cfg.ArgoUDP, "Use QUIC transport for cloudflared tunnel")
	cfip := fs.String("cfip", "", "Cloudflare preferred IPs/hosts for Argo export (comma/space separated, or 'off')")
	showQR := fs.Bool("qr", false, "Print terminal QR codes for generated node links")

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
	setPortIfFlag(*vwst, config.ProtoVWST)
	setPortIfFlag(*vgrt, config.ProtoVGRT)
	setPortIfFlag(*vhpt, config.ProtoVHPT)
	setPortIfFlag(*trrp, config.ProtoTRRP)
	setPortIfFlag(*vmpt, config.ProtoVMPT)
	setPortIfFlag(*vmst, config.ProtoVMST)
	setPortIfFlag(*trpt, config.ProtoTRPT)
	setPortIfFlag(*hypt, config.ProtoHYPT)
	setPortIfFlag(*tupt, config.ProtoTUPT)
	setPortIfFlag(*anpt, config.ProtoANPT)
	setPortIfFlag(*arpt, config.ProtoARPT)
	setPortIfFlag(*nvpt, config.ProtoNVPT)
	setPortIfFlag(*stpt, config.ProtoSTPT)
	setPortIfFlag(*sspt, config.ProtoSSPT)
	setPortIfFlag(*sopt, config.ProtoSOPT)
	setPortIfFlag(*mxpt, config.ProtoMXPT)
	setPortIfFlag(*htpt, config.ProtoHTPT)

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
	} else if cfg.Ports[config.ProtoHYPT] > 0 && cfg.HYJumpPort == "" {
		cfg.HYJumpPort = config.DefaultHY2JumpPorts
	}
	if *hyObfs != "" {
		if strings.EqualFold(*hyObfs, "auto") {
			cfg.HY2Obfs = strings.ReplaceAll(cfg.UUID, "-", "")[:16]
		} else {
			cfg.HY2Obfs = *hyObfs
		}
	}
	if *sni == "" && cfg.RealitySNI == "apple.com" && needsAutoSNI(cfg) {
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
	cfg.Hy2_block_private = *hy2_block_private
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
	cfg.ArgoUDP = *argoUDP
	if *cfip != "" {
		if strings.EqualFold(strings.TrimSpace(*cfip), "off") || strings.EqualFold(strings.TrimSpace(*cfip), "none") || strings.TrimSpace(*cfip) == "-" {
			cfg.CFIPs = nil
		} else {
			cfg.CFIPs = strings.Fields(strings.ReplaceAll(*cfip, ",", " "))
		}
	}

	if !cfg.HasXray() && !cfg.HasSingbox() {
		fmt.Fprintln(os.Stderr, "Error: no protocols enabled. Run 'tunx init' or pass flags like 'tunx up --vless-reality 443 --hy2 8443 --sub 18080'.")
		os.Exit(1)
	}

	fatalIf(config.EnsureCredentials(cfg))
	fatalIf(config.SaveToFile(cfg))
	fatalIf(deployConfig(cfg))
	if *showQR {
		printSummaryQR(filepath.Join(cfg.BaseDir, "jh.txt"))
	}
}

func needsAutoSNI(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	sniProtos := []config.ProtoKey{
		config.ProtoVLPT,
		config.ProtoXHPT,
		config.ProtoVGRT,
		config.ProtoTRRP,
		config.ProtoARPT,
		config.ProtoHYPT,
		config.ProtoTUPT,
		config.ProtoANPT,
		config.ProtoXUPT,
		config.ProtoXCPT,
		config.ProtoVWST,
		config.ProtoVMST,
		config.ProtoTRPT,
		config.ProtoSTPT,
		config.ProtoNVPT,
		config.ProtoHTPT,
	}
	for _, k := range sniProtos {
		if cfg.Ports[k] > 0 {
			return true
		}
	}
	return false
}

func deployConfig(cfg *config.Config) error {
	if (cfg.WarpPolicy.SingboxEnabled || cfg.WarpPolicy.XrayEnabled) && cfg.WarpPriv == "" {
		fmt.Println("Registering free Cloudflare WARP WireGuard account...")
		wCtx, wCancel := context.WithTimeout(context.Background(), 20*time.Second)
		creds, err := warp.Register(wCtx)
		wCancel()
		if err != nil {
			return err
		}
		cfg.WarpPriv = creds.PrivateKey
		cfg.WarpV6 = creds.IPv6
		cfg.WarpRes = creds.Reserved
		if err := config.SaveWarpCredentials(cfg.BaseDir, cfg.WarpPriv, cfg.WarpV6, cfg.WarpRes); err != nil {
			return err
		}
		fmt.Println("[OK] WARP account registered and saved under", cfg.BaseDir)
	}

	certPath, keyPath, err := core.EnsureSelfSignedCert(cfg.BaseDir, cfg.RealitySNI)
	if err != nil {
		return err
	}

	var xrKeys *xray.Keys
	if cfg.HasXray() {
		xrBin, err := core.EnsureXray(cfg.BaseDir, false)
		if err != nil {
			return err
		}
		xrKeys, err = xray.EnsureKeys(cfg, xrBin)
		if err != nil {
			return err
		}
		xrDoc := xray.BuildConfig(cfg, xrKeys, certPath, keyPath)
		xrCfg, err := writeValidatedConfig(cfg.BaseDir, "xr.json", xrDoc, func(tmpPath string) error {
			return core.ValidateConfig(xrBin, tmpPath, "xray")
		})
		if err != nil {
			return err
		}
		if err := core.StartService("xr", xrBin, []string{"run", "-c", xrCfg}); err != nil {
			return err
		}
		fmt.Println("[OK] Xray-core started:", xrCfg)
	} else {
		core.StopService("xr", filepath.Join(cfg.BaseDir, "xray"))
		_ = os.Remove(filepath.Join(cfg.BaseDir, "xr.json"))
	}

	var sbKeys *singbox.Keys
	if cfg.HasSingbox() {
		sbBin, err := core.EnsureSingbox(cfg.BaseDir, false)
		if err != nil {
			return err
		}
		sbKeys, err = singbox.EnsureKeys(cfg, sbBin)
		if err != nil {
			return err
		}
		sbDoc := singbox.BuildConfig(cfg, sbKeys, certPath, keyPath)
		sbCfg, err := writeValidatedConfig(cfg.BaseDir, "sb.json", sbDoc, func(tmpPath string) error {
			return core.ValidateConfig(sbBin, tmpPath, "sing-box")
		})
		if err != nil {
			return err
		}
		if err := core.StartService("sb", sbBin, []string{"run", "-c", sbCfg}); err != nil {
			return err
		}
		fmt.Println("[OK] Sing-box started:", sbCfg)
		if p := cfg.Ports[config.ProtoHYPT]; p > 0 {
			if jumpPorts := config.EffectiveHY2JumpPorts(cfg); jumpPorts != "" {
				if err := core.ApplyHY2PortHopping(p, jumpPorts); err != nil {
					fmt.Fprintf(os.Stderr, "[WARN] Hysteria2 port hopping firewall setup skipped: %v\n", err)
				} else {
					fmt.Printf("[OK] Hysteria2 port hopping rules applied (%s -> %d/udp)\n", jumpPorts, p)
				}
			} else {
				core.ClearHY2PortHopping()
			}
		} else {
			core.ClearHY2PortHopping()
		}
	} else {
		core.StopService("sb", filepath.Join(cfg.BaseDir, "sing-box"))
		_ = os.Remove(filepath.Join(cfg.BaseDir, "sb.json"))
		core.ClearHY2PortHopping()
	}

	if cfg.ArgoProto != "" {
		localPort := cfg.Ports[config.ProtoKey(cfg.ArgoProto)]
		if localPort <= 0 {
			return fmt.Errorf("argo target protocol %q is not enabled", cfg.ArgoProto)
		}
		cfBin, err := core.EnsureCloudflared(cfg.BaseDir, false)
		if err != nil {
			return err
		}
		argoLog := filepath.Join(cfg.BaseDir, "argo.log")
		if cfg.ArgoToken != "" {
			argoArgs := []string{"tunnel", "--no-autoupdate", "--logfile", argoLog}
			if cfg.ArgoUDP {
				argoArgs = append(argoArgs, "--protocol", "quic")
			}
			argoArgs = append(argoArgs, "run", "--token", cfg.ArgoToken)
			if err := core.StartService("argo", cfBin, argoArgs); err != nil {
				return err
			}
			fmt.Printf("[OK] Cloudflared fixed tunnel started (%s -> 127.0.0.1:%d)\n", cfg.ArgoProto, localPort)
			if cfg.ArgoDomain == "" {
				fmt.Fprintln(os.Stderr, "[WARN] Argo token set without --argo-domain; pass --argo-domain to export Argo TLS nodes.")
			}
		} else {
			_ = os.Remove(argoLog)
			argoArgs := []string{"tunnel", "--url", fmt.Sprintf("http://127.0.0.1:%d", localPort), "--no-autoupdate", "--logfile", argoLog}
			if cfg.ArgoUDP {
				argoArgs = append(argoArgs, "--protocol", "quic")
			}
			if err := core.StartService("argo", cfBin, argoArgs); err != nil {
				return err
			}
			fmt.Printf("Waiting for Cloudflare quick tunnel domain (target 127.0.0.1:%d)...\n", localPort)
			if domain := waitQuickTunnelDomain(argoLog, 15*time.Second); domain != "" {
				cfg.ArgoDomain = domain
				_ = config.SaveToFile(cfg)
				fmt.Println("[OK] Cloudflared quick tunnel domain:", domain)
			} else {
				fmt.Fprintln(os.Stderr, "[WARN] Timed out waiting for trycloudflare.com domain in", argoLog)
			}
		}
	} else {
		core.StopService("argo", filepath.Join(cfg.BaseDir, "cloudflared"))
	}

	serverIP := sub.DetectPublicIP(cfg.IPExport)
	summary, err := sub.Generate(cfg, xrKeys, sbKeys, serverIP)
	if err != nil {
		return err
	}

	if cfg.SubEnabled {
		_ = os.MkdirAll(cfg.SubDir, 0o755)
		exe, _ := os.Executable()
		if exe != "" {
			if err := core.StartService("tunx-sub", exe, []string{"serve-sub"}); err != nil {
				return err
			}
			fmt.Printf("[OK] Subscription server started on :%d (%s)\n", cfg.SubPort, cfg.SubDir)
		}
	} else {
		core.StopService("tunx-sub", "serve-sub")
	}
	fmt.Println()
	fmt.Print(summary)
	return nil
}

func writeValidatedConfig(baseDir, fileName string, doc any, validate func(tmpPath string) error) (string, error) {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')

	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return "", err
	}
	ext := filepath.Ext(fileName)
	stem := strings.TrimSuffix(fileName, ext)
	tmp, err := os.CreateTemp(baseDir, stem+".tmp.*"+ext)
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	if validate != nil {
		if err := validate(tmpPath); err != nil {
			return "", err
		}
	}

	dstPath := filepath.Join(baseDir, fileName)
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", err
	}
	cleanup = false
	return dstPath, nil
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	showQR := fs.Bool("qr", false, "Print terminal QR codes for node links")
	if len(args) > 0 {
		_ = fs.Parse(args)
	}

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
	if *showQR {
		printSummaryQR(jh)
	}
}

func printSummaryQR(jhPath string) {
	b, err := os.ReadFile(jhPath)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "vless://") || strings.HasPrefix(line, "vmess://") ||
			strings.HasPrefix(line, "hysteria2://") || strings.HasPrefix(line, "tuic://") ||
			strings.HasPrefix(line, "anytls://") || strings.HasPrefix(line, "ss://") ||
			strings.HasPrefix(line, "socks://") {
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
}

func runDown() {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	core.ClearHY2PortHopping()
	core.StopAll(baseDir)
	fmt.Println("[OK] All tunx services stopped.")
}

func runRestart() {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	fatalIf(restartServices(baseDir))
	fmt.Println("[OK] Services restarted.")
}

func restartServices(baseDir string) error {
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
	if fc, err := config.LoadFileConfig(baseDir); err == nil && fc.Subscription.Enabled {
		if exe, err := os.Executable(); err == nil && exe != "" {
			if err := core.StartService("tunx-sub", exe, []string{"serve-sub"}); err != nil {
				return err
			}
		}
	}
	return nil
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

func resolveSelfBin(baseDir string) string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	return filepath.Join(baseDir, "tunx")
}

func runSelfUpdate() {
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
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
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	targetBin := resolveSelfBin(baseDir)
	fatalIf(core.SelfRollback(baseDir, targetBin))
	fmt.Println("[OK] Restored previous tunx binary")
}

func runBackup(args []string) {
	if len(args) > 1 {
		fatalIf(fmt.Errorf("usage: tunx backup [out-dir]"))
	}
	home, err := os.UserHomeDir()
	fatalIf(err)
	baseDir := filepath.Join(home, ".tunx")
	outDir := ""
	if len(args) == 1 {
		outDir = args[0]
	}
	archivePath, err := core.BackupDeployment(baseDir, outDir)
	fatalIf(err)
	fmt.Printf("Deployment backup: %s\n", archivePath)
}

func run_firewall(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: tunx firewall <add|status|remove> <tcp-port>")
	}
	port, err := strconv.Atoi(args[1])
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid TCP port %q", args[1])
	}
	return core.Manage_tcp_rate_limit(args[0], port)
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
		ans := prompt(reader, fmt.Sprintf("Stop all services and delete %s? [y/N]: ", baseDir))
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			fmt.Println("Cancelled.")
			return
		}
	}
	core.ClearHY2PortHopping()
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
		fmt.Println("[OK] Xray binary ready on disk. Restart to activate:", p)
	case "sing-box":
		p, err := core.EnsureSingbox(baseDir, true)
		fatalIf(err)
		fmt.Println("[OK] Sing-box binary ready on disk. Restart to activate:", p)
	case "cloudflared":
		p, err := core.EnsureCloudflared(baseDir, true)
		fatalIf(err)
		fmt.Println("[OK] Upgraded cloudflared:", p)
	default:
		fmt.Fprintf(os.Stderr, "Unknown core %q (supported: xray, sing-box, cloudflared)\n", kind)
		os.Exit(1)
	}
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

func runUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18081", "Web UI listen address")
	if len(args) > 0 {
		_ = fs.Parse(args)
	}

	cfg, err := config.LoadFromEnv()
	fatalIf(err)

	fatalIf(ui.Serve(*listen, cfg.BaseDir, ui.Hooks{
		Deploy: func(c *config.Config) error {
			return deployConfig(c)
		},
		Restart: func(baseDir string) error {
			return restartServices(baseDir)
		},
		Stop: func(baseDir string) error {
			core.ClearHY2PortHopping()
			core.StopAll(baseDir)
			return nil
		},
	}))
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

var quickTunnelRe = regexp.MustCompile(`https://([a-z0-9-]+\.trycloudflare\.com)`)

func extractQuickTunnelDomain(logText string) string {
	m := quickTunnelRe.FindStringSubmatch(logText)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func waitQuickTunnelDomain(logPath string, timeout time.Duration) string {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(logPath); err == nil {
			if domain := extractQuickTunnelDomain(string(b)); domain != "" {
				return domain
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return ""
}
