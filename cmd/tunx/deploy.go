package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/singbox"
	"tunx/internal/snell"
	"tunx/internal/sub"
	"tunx/internal/warp"
	"tunx/internal/xray"
)

func deployConfig(ctx context.Context, cfg *config.Config) error {
	serverIP, err := core.DetectPublicIP(ctx, cfg.IPExport)
	if err != nil {
		return err
	}
	if (cfg.WarpPolicy.SingboxEnabled || cfg.WarpPolicy.XrayEnabled) &&
		cfg.WarpPriv == "" {
		fmt.Println("Registering free Cloudflare WARP WireGuard account...")
		wCtx, wCancel := context.WithTimeout(ctx, 20*time.Second)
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

	certPath, keyPath, err := core.EnsureSelfSignedCert(
		cfg.BaseDir,
		cfg.RealitySNI,
	)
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
		if p := cfg.Ports[config.ProtoHYPT]; p > 0 {
			if jumpPorts := config.EffectiveHY2JumpPorts(cfg); jumpPorts != "" {
				if err := core.ApplyHY2PortHopping(p, jumpPorts); err != nil {
					fmt.Fprintf(
						os.Stderr,
						"[WARN] Hysteria2 port hopping firewall setup skipped: %v\n",
						err,
					)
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

	if cfg.HasSnell() {
		snellBin, err := core.EnsureSnell(cfg.BaseDir, false)
		if err != nil {
			return err
		}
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

	if cfg.ArgoProto != "" {
		localPort := cfg.Ports[config.ProtoKey(cfg.ArgoProto)]
		if localPort <= 0 {
			return fmt.Errorf(
				"argo target protocol %q is not enabled",
				cfg.ArgoProto,
			)
		}
		cfBin, err := core.EnsureCloudflared(cfg.BaseDir, false)
		if err != nil {
			return err
		}
		argoLog := filepath.Join(cfg.BaseDir, "argo.log")
		if cfg.ArgoToken != "" {
			argoArgs := []string{
				"tunnel",
				"--no-autoupdate",
				"--logfile",
				argoLog,
			}
			if cfg.ArgoUDP {
				argoArgs = append(argoArgs, "--protocol", "quic")
			}
			argoArgs = append(argoArgs, "run", "--token", cfg.ArgoToken)
			if err := core.StartService("argo", cfBin, argoArgs); err != nil {
				return err
			}
			fmt.Printf(
				"[OK] Cloudflared fixed tunnel started (%s -> 127.0.0.1:%d)\n",
				cfg.ArgoProto,
				localPort,
			)
			if cfg.ArgoDomain == "" {
				fmt.Fprintln(
					os.Stderr,
					"[WARN] Argo token set without --argo-domain; pass --argo-domain to export Argo TLS nodes.",
				)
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
			fmt.Printf(
				"[OK] Subscription server started on :%d (%s)\n",
				cfg.SubPort,
				cfg.SubDir,
			)
		}
	} else {
		core.StopService("tunx-sub", "serve-sub")
	}
	fmt.Println()
	fmt.Print(summary)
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
	data = append(data, '\n')

	if err := os.MkdirAll(baseDir, 0o700); err != nil {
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
