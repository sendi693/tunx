package engine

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

// LockDeployment acquires an exclusive flock on ~/.tunx/.deploy.lock.
func LockDeployment(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".deploy.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = platform.LockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Deploy reconciles binaries, TLS certificates, keys, core configs, services,
// subscriptions, structured runtime state (state.json), and renewal daemon.
func Deploy(ctx context.Context, cfg *config.Config) error {
	lock, err := LockDeployment(cfg.BaseDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	if cfg.ArgoProto != "" && cfg.Ports[config.ProtoKey(cfg.ArgoProto)] <= 0 {
		return fmt.Errorf("argo target protocol %q is not enabled", cfg.ArgoProto)
	}
	hy2Bridge, err := hysteria.NewBridge(cfg)
	if err != nil {
		return err
	}
	naiveBridge, err := naive.NewBridge(cfg)
	if err != nil {
		return err
	}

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
	defer wg.Wait()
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

	var xrKeys *xray.Keys
	if cfg.HasXray() {
		xrKeys, err = xray.EnsureKeys(cfg, xrBin)
		if err != nil {
			return err
		}
		xrDoc := xray.BuildConfig(cfg, xrKeys, certPath, keyPath)
		xrCfg, err := WriteValidatedConfig(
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
		sbKeys, err = singbox.EnsureKeys(cfg, sbBin)
		if err != nil {
			return err
		}
		var bridges []singbox.BridgeInbound
		if hy2Bridge != nil {
			bridges = append(bridges, singbox.BridgeInbound{
				Tag:      "hy2-warp",
				Port:     hy2Bridge.Port,
				Username: hysteria.Username,
				Password: hy2Bridge.Password,
			})
		}
		if naiveBridge != nil {
			bridges = append(bridges, singbox.BridgeInbound{
				Tag:      "naive-warp",
				Port:     naiveBridge.Port,
				Username: naive.BridgeUsername,
				Password: naiveBridge.Password,
			})
		}
		sbDoc, err := singbox.BuildConfigWithBridges(cfg, sbKeys, certPath, keyPath, bridges)
		if err != nil {
			return err
		}
		sbCfg, err := WriteValidatedConfig(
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
		if err := StartHysteria2(cfg.BaseDir, cfg.HY2Realtime, cfg.Ports[config.ProtoHYPT], config.EffectiveHY2JumpPorts(cfg)); err != nil {
			return err
		}
		fmt.Println("[OK] Hysteria2 started:", hyPath)
	} else {
		core.StopService("tunx-hy2", filepath.Join(cfg.BaseDir, "hysteria2"))
		_ = os.Remove(hyPath)
	}
	ApplyOrClearHY2Hopping(cfg)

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
		naiveCfg, err := WriteValidatedContent(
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
		if err := StartArgoService(ctx, cfg, cfBin); err != nil {
			return err
		}
	} else {
		core.StopService("argo", filepath.Join(cfg.BaseDir, "cloudflared"))
	}

	res, err := sub.GenerateArtifacts(cfg, xrKeys, sbKeys, serverIP)
	if err != nil {
		return err
	}

	if cfg.SubEnabled {
		if err := StartSubServer(cfg); err != nil {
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
		fmt.Print(res.Summary)
	} else {
		fmt.Println("Node links hidden. Run tunx status in a terminal to view them.")
	}
	return nil
}

// Down stops all managed services and clears Hysteria2 port-hopping rules.
func Down(baseDir string) error {
	lock, err := LockDeployment(baseDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	core.ClearHY2PortHopping()
	core.StopAll(baseDir)
	return nil
}

// Restart stops all services and starts enabled services from persisted configs in baseDir.
func Restart(ctx context.Context, baseDir string) error {
	lock, err := LockDeployment(baseDir)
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
		if err := StartHysteria2(baseDir, fcErr == nil && fc.HY2Realtime, hy2Port, hy2Jump); err != nil {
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
	caddyCfg := naive.ConfigPath(baseDir)
	if _, err := os.Stat(caddyCfg); err == nil {
		if err := core.StartService("tunx-naive", caddyBin, naive.Args(caddyCfg)); err != nil {
			return err
		}
	}
	if fcErr == nil {
		cfg := &config.Config{
			BaseDir: baseDir,
			SubDir:  filepath.Join(baseDir, "sub"),
			Ports:   make(map[config.ProtoKey]int),
		}
		if err := config.ApplyFileConfig(cfg, fc); err == nil {
			ApplyOrClearHY2Hopping(cfg)
			if cfg.ArgoProto != "" {
				cfBin := filepath.Join(baseDir, "cloudflared")
				if _, err := os.Stat(cfBin); err == nil {
					if err := StartArgoService(ctx, cfg, cfBin); err != nil {
						return err
					}
				}
			}
		}
		if fc.Subscription.Enabled {
			if err := StartSubServer(&config.Config{BaseDir: baseDir, SubDir: filepath.Join(baseDir, "sub")}); err != nil {
				return err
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

func StartSubServer(cfg *config.Config) error {
	if err := os.MkdirAll(cfg.SubDir, 0o700); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return fmt.Errorf("resolve tunx executable for subscription server: %w", err)
	}
	return core.StartService("tunx-sub", exe, []string{"serve-sub"})
}

func StartHysteria2(dir string, realtime bool, hy2Port int, hopRanges string) error {
	return core.StartHysteria2Service(
		filepath.Join(dir, "hysteria2"),
		hysteria.Args(filepath.Join(dir, "hy2.yaml")),
		realtime,
		hy2Port,
		hopRanges,
	)
}

func ApplyOrClearHY2Hopping(cfg *config.Config) {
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

func StartArgoService(ctx context.Context, cfg *config.Config, cfBin string) error {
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

func WriteValidatedConfig(
	baseDir, fileName string,
	doc any,
	validate func(tmpPath string) error,
) (string, error) {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return WriteValidatedContent(baseDir, fileName, append(data, '\n'), validate)
}

func WriteValidatedContent(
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

func ExtractQuickTunnelDomain(logText string) string {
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
			if domain := ExtractQuickTunnelDomain(string(b)); domain != "" {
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
