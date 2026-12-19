package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/hysteria"
	"tunx/internal/naive"
	"tunx/internal/platform"
	"tunx/internal/singbox"
	"tunx/internal/snell"
	"tunx/internal/sub"
	"tunx/internal/warp"
	"tunx/internal/xray"
)

func deployConfig(ctx context.Context, cfg *config.Config) error {
	lock, err := lockDeployment(cfg.BaseDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	hy2Bridge, err := hysteria.NewBridge(cfg)
	if err != nil {
		return err
	}
	naiveBridge, err := naive.NewBridge(cfg)
	if err != nil {
		return err
	}
	// Phase 1: Run independent network/setup steps concurrently.
	var (
		serverIP string
		certPath string
		keyPath  string
		xrBin    string
		sbBin    string
		snellBin string
		caddyBin string
		cfBin    string

		wg      sync.WaitGroup
		errMu   sync.Mutex
		firstEr error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstEr == nil {
			firstEr = err
		}
		errMu.Unlock()
	}
	goTask := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recordErr(fn())
		}()
	}

	goTask(func() error {
		var err error
		serverIP, err = core.DetectPublicIP(ctx, cfg.IPExport)
		return err
	})
	goTask(func() error {
		var err error
		certPath, keyPath, err = deploymentTLS(ctx, cfg)
		return err
	})
	if (cfg.WarpPolicy.SingboxEnabled || cfg.WarpPolicy.XrayEnabled) && cfg.WarpPriv == "" {
		goTask(func() error {
			fmt.Println("Registering free Cloudflare WARP WireGuard account...")
			wCtx, wCancel := context.WithTimeout(ctx, 20*time.Second)
			defer wCancel()
			creds, err := warp.Register(wCtx)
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
			return nil
		})
	}
	if cfg.HasHysteria2() {
		goTask(func() error {
			_, err := core.EnsureHysteria2(cfg.BaseDir, false)
			return err
		})
	}
	if cfg.HasXray() {
		goTask(func() error {
			var err error
			xrBin, err = core.EnsureXray(cfg.BaseDir, false)
			return err
		})
	}
	if cfg.HasSingbox() || hy2Bridge != nil || naiveBridge != nil {
		goTask(func() error {
			var err error
			sbBin, err = core.EnsureSingbox(cfg.BaseDir, false)
			return err
		})
	}
	if cfg.HasSnell() {
		goTask(func() error {
			var err error
			snellBin, err = core.EnsureSnell(cfg.BaseDir, false)
			return err
		})
	}
	if cfg.HasNaive() {
		goTask(func() error {
			var err error
			caddyBin, err = core.EnsureCaddy(cfg.BaseDir, false)
			return err
		})
	}
	if cfg.ArgoProto != "" {
		if cfg.Ports[config.ProtoKey(cfg.ArgoProto)] <= 0 {
			return fmt.Errorf("argo target protocol %q is not enabled", cfg.ArgoProto)
		}
		goTask(func() error {
			var err error
			cfBin, err = core.EnsureCloudflared(cfg.BaseDir, false)
			return err
		})
	}
	wg.Wait()
	if firstEr != nil {
		return firstEr
	}

	var external *externalIdentity
	if cfg.UsesTLSCertificate() && cfg.TLSCert != "" {
		external, err = readExternal(cfg)
		if err != nil {
			return err
		}
	}
	if cfg.HasNaive() {
		leaf, err := core.LoadCertificate(certPath)
		if err != nil {
			return fmt.Errorf("Naive TLS: %w", err)
		}
		if err := sub.ValidateNaiveTLS(leaf, cfg.RealitySNI); err != nil {
			return err
		}
		if time.Until(leaf.NotAfter) <= 14*24*time.Hour {
			fmt.Fprintf(os.Stderr, "[WARN] Naive TLS certificate expires %s. After renewal, refresh client subscriptions.\n", leaf.NotAfter.UTC().Format(time.RFC3339))
		}
	}

	// Phase 2: Build, validate, and start core services.
	var xrKeys *xray.Keys
	if cfg.HasXray() {
		var err error
		xrKeys, err = xray.EnsureKeys(cfg, xrBin)
		if err != nil {
			return err
		}
		xrDoc := xray.BuildConfig(cfg, xrKeys, certPath, keyPath)
		xrCfg, err := writeValidatedConfig(
			cfg.BaseDir,
			"xr.json",
			xrDoc,
			func(tmpPath string) error {
				return core.ValidateConfig(xrBin, tmpPath, "xray")
			},
		)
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

	hyPath := filepath.Join(cfg.BaseDir, "hy2.yaml")
	var hyDoc []byte
	if cfg.HasHysteria2() {
		hyDoc, err = hysteria.BuildConfig(cfg, certPath, keyPath, hy2Bridge)
		if err != nil {
			return err
		}
	}
	var sbKeys *singbox.Keys
	if cfg.HasSingbox() || hy2Bridge != nil || naiveBridge != nil {
		var err error
		sbKeys, err = singbox.EnsureKeys(cfg, sbBin)
		if err != nil {
			return err
		}
		sbDoc := singbox.BuildConfig(cfg, sbKeys, certPath, keyPath)
		var bridgeTags []string
		if hy2Bridge != nil {
			bridgeTags = append(bridgeTags, "hy2-warp")
			sbDoc.Inbounds = append(sbDoc.Inbounds, singbox.Inbound{
				Type: "socks", Tag: "hy2-warp", Listen: "127.0.0.1", ListenPort: hy2Bridge.Port,
				Users: []singbox.User{{Username: hysteria.Username, Password: hy2Bridge.Password}},
			})
		}
		if naiveBridge != nil {
			bridgeTags = append(bridgeTags, "naive-warp")
			sbDoc.Inbounds = append(sbDoc.Inbounds, singbox.Inbound{
				Type: "socks", Tag: "naive-warp", Listen: "127.0.0.1", ListenPort: naiveBridge.Port,
				Users: []singbox.User{{Username: naive.BridgeUsername, Password: naiveBridge.Password}},
			})
		}
		if len(bridgeTags) > 0 {
			if len(sbDoc.Endpoints) == 0 {
				return fmt.Errorf("missing WARP endpoint for an independent core bridge")
			}
			for i, rule := range sbDoc.Route.Rules {
				if rule.Action == "sniff" {
					sbDoc.Route.Rules[i].Inbound = bridgeTags
					sbDoc.Route.Rules[i].Invert = true
				}
			}
		}
		sbCfg, err := writeValidatedConfig(
			cfg.BaseDir,
			"sb.json",
			sbDoc,
			func(tmpPath string) error {
				return core.ValidateConfig(sbBin, tmpPath, "sing-box")
			},
		)
		if err != nil {
			return err
		}
		if err := core.StartService("sb", sbBin, []string{"run", "-c", sbCfg}); err != nil {
			return err
		}
		fmt.Println("[OK] Sing-box started:", sbCfg)
	} else {
		core.StopService("sb", filepath.Join(cfg.BaseDir, "sing-box"))
		_ = os.Remove(filepath.Join(cfg.BaseDir, "sb.json"))
	}
	if cfg.HasHysteria2() {
		if err := config.WriteFileAtomic(hyPath, hyDoc, 0o600); err != nil {
			return err
		}
		if err := startHysteria2(cfg.BaseDir, cfg.HY2Realtime, cfg.Ports[config.ProtoHYPT], config.EffectiveHY2JumpPorts(cfg)); err != nil {
			return err
		}
		fmt.Println("[OK] Hysteria2 started:", hyPath)
	} else {
		core.StopService("tunx-hy2", filepath.Join(cfg.BaseDir, "hysteria2"))
		_ = os.Remove(hyPath)
	}
	applyOrClearHY2Hopping(cfg)

	if cfg.HasSnell() {
		snellConf, err := snell.BuildConfig(cfg)
		if err != nil {
			return err
		}
		snellCfg := filepath.Join(cfg.BaseDir, "snell.conf")
		if err := config.WriteFileAtomic(snellCfg, []byte(snellConf), 0o600); err != nil {
			return err
		}
		if err := core.StartService("snell", snellBin, []string{"-c", snellCfg}); err != nil {
			return err
		}
		fmt.Println("[OK] Snell v6 started:", snellCfg)
	} else {
		core.StopService("snell", filepath.Join(cfg.BaseDir, "snell-server"))
		_ = os.Remove(filepath.Join(cfg.BaseDir, "snell.conf"))
	}

	if cfg.HasNaive() {
		if err := naive.EnsureCoverSite(cfg.BaseDir); err != nil {
			return err
		}
		naiveText, err := naive.BuildConfig(cfg, certPath, keyPath, naiveBridge)
		if err != nil {
			return err
		}
		naiveCfg, err := writeValidatedContent(
			cfg.BaseDir,
			naive.ConfigFileName,
			[]byte(naiveText),
			func(tmpPath string) error {
				return core.ValidateConfig(caddyBin, tmpPath, "caddy")
			},
		)
		if err != nil {
			return err
		}
		if err := core.StartService("tunx-naive", caddyBin, naive.Args(naiveCfg)); err != nil {
			return err
		}
		fmt.Println("[OK] Naive server (Caddy forwardproxy) started:", naiveCfg)
	} else {
		core.StopService("tunx-naive", filepath.Join(cfg.BaseDir, "caddy"))
		_ = os.Remove(naive.ConfigPath(cfg.BaseDir))
	}

	if cfg.ArgoProto != "" {
		if err := startArgoService(ctx, cfg, cfBin); err != nil {
			return err
		}
	} else {
		core.StopService("argo", filepath.Join(cfg.BaseDir, "cloudflared"))
	}

	summary, err := sub.Generate(cfg, xrKeys, sbKeys, serverIP)
	if err != nil {
		return err
	}

	if cfg.SubEnabled {
		if err := os.MkdirAll(cfg.SubDir, 0o700); err != nil {
			return err
		}
		exe, err := os.Executable()
		if err != nil || exe == "" {
			return fmt.Errorf("resolve tunx executable for subscription server: %w", err)
		}
		if err := core.StartService("tunx-sub", exe, []string{"serve-sub"}); err != nil {
			return err
		}
		fmt.Printf("[OK] Subscription server started on :%d (%s)\n", cfg.SubPort, cfg.SubDir)
	} else {
		core.StopService("tunx-sub", "serve-sub")
	}
	if err := configureRenewal(cfg, serverIP, xrKeys, sbKeys, external); err != nil {
		return err
	}
	fmt.Println()
	if platform.InteractiveOutput(os.Stdout) {
		fmt.Print(summary)
	} else {
		fmt.Println("Node links hidden. Run tunx status in a terminal to view them.")
	}
	return nil
}

func startHysteria2(dir string, realtime bool, hy2Port int, hopRanges string) error {
	return core.StartHysteria2Service(
		filepath.Join(dir, "hysteria2"),
		hysteria.Args(filepath.Join(dir, "hy2.yaml")),
		realtime,
		hy2Port,
		hopRanges,
	)
}

func applyOrClearHY2Hopping(cfg *config.Config) {
	if p := cfg.Ports[config.ProtoHYPT]; p > 0 {
		if jumpPorts := config.EffectiveHY2JumpPorts(cfg); jumpPorts != "" {
			if err := core.ApplyHY2PortHopping(p, jumpPorts); err != nil {
				fmt.Fprintf(os.Stderr, "[WARN] Hysteria2 port hopping firewall setup skipped: %v\n", err)
			} else {
				fmt.Printf("[OK] Hysteria2 port hopping rules applied (%s -> %d/udp)\n", jumpPorts, p)
			}
			return
		}
	}
	core.ClearHY2PortHopping()
}

func startArgoService(ctx context.Context, cfg *config.Config, cfBin string) error {
	localPort := cfg.Ports[config.ProtoKey(cfg.ArgoProto)]
	if localPort <= 0 {
		return fmt.Errorf("argo target protocol %q is not enabled", cfg.ArgoProto)
	}
	argoLog := filepath.Join(cfg.BaseDir, "argo.log")
	if cfg.ArgoToken == "" {
		if err := config.WriteFileAtomic(argoLog, nil, 0600); err != nil {
			return err
		}
	} else {
		logFile, err := os.OpenFile(argoLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = logFile.Chmod(0600)
		_ = logFile.Close()
		if err != nil {
			return err
		}
	}
	if cfg.ArgoToken != "" {
		argoArgs := []string{"tunnel", "--no-autoupdate", "--logfile", argoLog}
		if cfg.ArgoUDP {
			argoArgs = append(argoArgs, "--protocol", "quic")
		}
		argoArgs = append(argoArgs, "run")
		// Pass token via TUNNEL_TOKEN environment variable so it never appears in process argv.
		if err := core.StartServiceWithEnv("argo", cfBin, argoArgs, []string{"TUNNEL_TOKEN=" + cfg.ArgoToken}); err != nil {
			return err
		}
		fmt.Printf("[OK] Cloudflared fixed tunnel started (%s -> 127.0.0.1:%d)\n", cfg.ArgoProto, localPort)
		if cfg.ArgoDomain == "" {
			fmt.Fprintln(os.Stderr, "[WARN] Argo token set without --argo-domain; pass --argo-domain to export Argo TLS nodes.")
		}
		return nil
	}

	argoArgs := []string{"tunnel", "--url", fmt.Sprintf("http://127.0.0.1:%d", localPort), "--no-autoupdate", "--logfile", argoLog}
	if cfg.ArgoUDP {
		argoArgs = append(argoArgs, "--protocol", "quic")
	}
	if err := core.StartService("argo", cfBin, argoArgs); err != nil {
		return err
	}
	fmt.Printf("Waiting for Cloudflare quick tunnel domain (target 127.0.0.1:%d)...\n", localPort)
	if domain := waitQuickTunnelDomain(ctx, argoLog, 15*time.Second); domain != "" {
		cfg.ArgoDomain = domain
		if err := config.SaveToFile(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] Failed to persist quick tunnel domain: %v\n", err)
		}
		fmt.Println("[OK] Cloudflared quick tunnel domain:", domain)
	} else {
		fmt.Fprintln(os.Stderr, "[WARN] Timed out waiting for trycloudflare.com domain in", argoLog)
	}
	return nil
}

func writeValidatedConfig(
	baseDir, fileName string,
	doc any,
	validate func(tmpPath string) error,
) (string, error) {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return writeValidatedContent(baseDir, fileName, append(data, '\n'), validate)
}

func writeValidatedContent(
	baseDir, fileName string,
	data []byte,
	validate func(tmpPath string) error,
) (string, error) {
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return "", err
	}
	dstPath := filepath.Join(baseDir, fileName)
	if err := config.WriteFileAtomicWithValidate(dstPath, data, 0o600, validate); err != nil {
		return "", err
	}
	return dstPath, nil
}

var quickTunnelRe = regexp.MustCompile(
	`https://([a-z0-9-]+\.trycloudflare\.com)`,
)

func extractQuickTunnelDomain(logText string) string {
	m := quickTunnelRe.FindStringSubmatch(logText)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func waitQuickTunnelDomain(ctx context.Context, logPath string, timeout time.Duration) string {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		if b, err := os.ReadFile(logPath); err == nil {
			if domain := extractQuickTunnelDomain(string(b)); domain != "" {
				return domain
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-deadline.C:
			return ""
		case <-ticker.C:
		}
	}
}
