package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"tunx/internal/config"
	"tunx/internal/engine"
	"tunx/internal/platform"
)

var runDeploy = engine.Deploy

type upOptions struct {
	protoPorts                         map[config.ProtoKey]*int
	snellMode                          string
	snellDNSPref                       string
	subPort                            int
	subOff                             bool
	sni                                string
	tlsCert                            string
	tlsKey                             string
	acmeDomain, acmeEmail, acmeWebroot string
	agreeTOS, autoRenew                bool
	warp                               string
	name                               string
	hyPorts                            string
	hyObfs                             string
	ipExp                              string
	vlessEnc                           bool
	noVlessEnc                         bool
	blockPrivate                       bool
	hy2BlockPrivate                    bool
	hy2Realtime                        bool
	argo                               string
	argoDomain                         string
	argoToken                          string
	argoUDP                            bool
	cfip                               string
	showQR                             bool
}

func newUpCmd() (*cobra.Command, *upOptions) {
	opts := &upOptions{
		protoPorts: make(map[config.ProtoKey]*int, len(config.AllProtocolSpecs)),
	}
	cmd := &cobra.Command{
		Use:     "up",
		Aliases: []string{"apply", "install", "rep"},
		Short:   "Apply ~/.tunx/tunx.json (or flags) and start services",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(cmd, opts)
		},
	}
	f := cmd.Flags()
	for _, spec := range config.AllProtocolSpecs {
		p := new(int)
		opts.protoPorts[spec.Key] = p
		f.IntVar(p, spec.CLIFlag, 0, spec.Description)
	}
	f.StringVar(&opts.snellMode, "snell-mode", "", "Snell v6 transport mode (default, unshaped, unsafe-raw)")
	f.StringVar(&opts.snellDNSPref, "snell-dns-ip-pref", "", "Snell v6 DNS IP preference (default, prefer-ipv4, prefer-ipv6, ipv4-only, ipv6-only)")
	f.IntVar(&opts.subPort, "sub", 0, "Enable HTTP subscription server on port")
	f.BoolVar(&opts.subOff, "sub-off", false, "Disable HTTP subscription server")
	f.StringVar(&opts.sni, "sni", "", "Reality SNI domain")
	f.StringVar(&opts.tlsCert, "tls-cert", "", "Custom PEM TLS certificate chain path (or 'off' to revert to self-signed)")
	f.StringVar(&opts.acmeDomain, "acme-domain", "", "Let's Encrypt DNS name or off")
	f.StringVar(&opts.acmeEmail, "acme-email", "", "ACME contact email")
	f.StringVar(&opts.acmeWebroot, "acme-webroot", "", "Existing HTTP webroot (default standalone HTTP-01)")
	f.BoolVar(&opts.agreeTOS, "acme-agree-tos", false, "Accept Let's Encrypt terms for this ACME account")
	f.BoolVar(&opts.autoRenew, "auto-renew", false, "Check managed certificates daily and external files every 5 minutes")
	f.StringVar(&opts.tlsKey, "tls-key", "", "Custom PEM TLS private key path (or 'off' to revert to self-signed)")
	f.StringVar(&opts.warp, "warp", "", "WARP routing mode (e.g. s, x, sx, s4x6)")
	f.StringVar(&opts.name, "name", "", "Node name prefix")
	f.StringVar(&opts.hyPorts, "hy2-ports", "", "Hysteria2 port hopping range (default '20000:30000', 'off' to disable)")
	f.StringVar(&opts.hyObfs, "hy2-obfs", "", "Hysteria2 salamander obfs password (or 'auto')")
	f.StringVar(&opts.ipExp, "ip", "", "Export IP stack (4 or 6)")
	f.BoolVar(&opts.vlessEnc, "vless-enc", false, "Enable Xray VLESS Encryption (disabled by default for client compatibility)")
	f.BoolVar(&opts.noVlessEnc, "no-vless-enc", false, "Disable Xray VLESS Encryption")
	f.BoolVar(&opts.hy2Realtime, "hy2-realtime", false, "Use real-time RR priority 99 for Hysteria2 (may delay other services)")
	f.BoolVar(&opts.hy2BlockPrivate, "hy2-block-private", false, "Reject private Hysteria2 destinations")
	f.BoolVar(&opts.blockPrivate, "block-private", false, "Reject private Xray destinations")
	f.StringVar(&opts.argo, "argo", "", "Cloudflare Argo target (vless-ws, vmess-ws, vless-xhttp, or off)")
	f.StringVar(&opts.argoDomain, "argo-domain", "", "Cloudflare Argo fixed tunnel domain")
	f.StringVar(&opts.argoToken, "argo-token", "", "Cloudflare Argo fixed tunnel token")
	f.BoolVar(&opts.argoUDP, "argo-udp", false, "Use QUIC transport for cloudflared tunnel")
	f.StringVar(&opts.cfip, "cfip", "", "Cloudflare preferred IPs/hosts for Argo export (comma/space separated, or 'off')")
	f.BoolVar(&opts.showQR, "qr", false, "Print terminal QR codes for generated node links")

	flagCompletions := map[string][]string{
		"snell-mode":        {"default", "unshaped", "unsafe-raw"},
		"snell-dns-ip-pref": {"default", "prefer-ipv4", "prefer-ipv6", "ipv4-only", "ipv6-only"},
		"ip":                {"4", "6"},
		"argo":              {"vless-ws", "vmess-ws", "vless-xhttp", "off"},
		"hy2-ports":         {"20000:30000", "off"},
		"hy2-obfs":          {"auto"},
		"warp":              {"s", "x", "sx", "s4", "s6", "x4", "x6", "s4x6", "off"},
	}
	for name, values := range flagCompletions {
		_ = cmd.RegisterFlagCompletionFunc(name, fixedCompletions(values...))
	}
	return cmd, opts
}

func runUp(cmd *cobra.Command, fl *upOptions) error {
	cfg, err := config.InitializeFromEnv()
	if err != nil {
		return err
	}

	prevBytes, prevErr := os.ReadFile(config.ConfigFilePath(cfg.BaseDir))
	if fc, err := config.LoadFileConfig(cfg.BaseDir); err == nil {
		if err := config.ApplyFileConfig(cfg, fc); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("parse %s: %w", config.ConfigFilePath(cfg.BaseDir), err)
	}

	changed := func(name string) bool { return cmd.Flags().Changed(name) }

	if changed("auto-renew") {
		cfg.DisableRenewal = !fl.autoRenew
	}
	if changed("acme-domain") && isClearOption(fl.acmeDomain) {
		cfg.ACME = nil
	} else if changed("acme-domain") || changed("acme-email") || changed("acme-webroot") || changed("acme-agree-tos") {
		if cfg.ACME == nil {
			cfg.ACME = &config.ACMEConfig{}
		}
		if changed("acme-domain") {
			cfg.ACME.Domain = strings.ToLower(strings.TrimSpace(fl.acmeDomain))
		}
		if changed("acme-email") {
			cfg.ACME.Email = strings.TrimSpace(fl.acmeEmail)
		}
		if changed("acme-webroot") {
			cfg.ACME.Webroot = fl.acmeWebroot
		}
		if changed("acme-agree-tos") {
			cfg.ACME.AgreeTOS = fl.agreeTOS
		}
	}

	for _, spec := range config.AllProtocolSpecs {
		if !changed(spec.CLIFlag) {
			continue
		}
		val := *fl.protoPorts[spec.Key]
		if val == 0 {
			delete(cfg.Ports, spec.Key)
		} else if val > 0 && val <= 65535 {
			cfg.Ports[spec.Key] = val
		} else {
			return fmt.Errorf("invalid port %d for --%s", val, spec.CLIFlag)
		}
	}
	if fl.snellMode != "" {
		mode, err := config.NormalizeSnellMode(fl.snellMode)
		if err != nil {
			return err
		}
		cfg.SnellMode = mode
	}
	if fl.snellDNSPref != "" {
		pref, err := config.NormalizeSnellDNSIPPref(fl.snellDNSPref)
		if err != nil {
			return err
		}
		cfg.SnellDNSIPPref = pref
	}

	if fl.subPort > 0 && fl.subPort <= 65535 {
		cfg.SubEnabled = true
		cfg.SubPort = fl.subPort
	}
	if fl.subOff {
		cfg.SubEnabled = false
	}
	if fl.sni != "" {
		if strings.EqualFold(fl.sni, "auto") {
			best, err := autoSelectSNI()
			if err != nil {
				return err
			}
			cfg.RealitySNI = best
		} else {
			cfg.RealitySNI = fl.sni
		}
	}
	if fl.tlsCert != "" {
		raw := strings.TrimSpace(fl.tlsCert)
		if isClearOption(raw) {
			cfg.TLSCert = ""
			if !changed("tls-key") {
				cfg.TLSKey = ""
			}
		} else {
			abs, err := filepath.Abs(raw)
			if err != nil {
				return err
			}
			cfg.TLSCert = abs
		}
	}
	if fl.tlsKey != "" {
		raw := strings.TrimSpace(fl.tlsKey)
		if isClearOption(raw) {
			cfg.TLSKey = ""
			if !changed("tls-cert") {
				cfg.TLSCert = ""
			}
		} else {
			abs, err := filepath.Abs(raw)
			if err != nil {
				return err
			}
			cfg.TLSKey = abs
		}
	}
	if fl.warp != "" {
		cfg.WarpRaw = strings.TrimSpace(fl.warp)
		cfg.WarpPolicy = config.ParseWarpPolicy(cfg.WarpRaw)
		if !cfg.WarpPolicy.SingboxEnabled && !cfg.WarpPolicy.XrayEnabled {
			return fmt.Errorf("unsupported warp mode %q", fl.warp)
		}
	}
	if fl.name != "" {
		cfg.NamePrefix = fl.name
	}
	if fl.hyPorts != "" {
		cfg.HYJumpPort = fl.hyPorts
	} else if cfg.Ports[config.ProtoHYPT] > 0 && cfg.HYJumpPort == "" {
		cfg.HYJumpPort = config.DefaultHY2JumpPorts
	}
	if fl.hyObfs != "" {
		cfg.HY2Obfs = strings.TrimSpace(fl.hyObfs)
	}
	if fl.sni == "" && needsAutoSNI(cfg) &&
		(cfg.RealitySNI == "apple.com" || strings.EqualFold(cfg.RealitySNI, "auto")) {
		if best, err := autoSelectSNI(); err == nil {
			cfg.RealitySNI = best
		} else {
			fmt.Fprintf(os.Stderr, "[WARN] Auto-scan skipped (%v), keeping %s\n", err, cfg.RealitySNI)
		}
	}
	if fl.ipExp != "" {
		cfg.IPExport = fl.ipExp
	}
	if fl.vlessEnc {
		cfg.VLESSEnc = true
	}
	if fl.noVlessEnc {
		cfg.VLESSEnc = false
	}
	if changed("block-private") {
		cfg.BlockPrivate = fl.blockPrivate
	}
	if changed("hy2-block-private") {
		cfg.HY2BlockPrivate = fl.hy2BlockPrivate
	}
	if changed("hy2-realtime") {
		cfg.HY2Realtime = fl.hy2Realtime
	}
	if fl.argo != "" {
		norm, err := config.NormalizeArgoProto(fl.argo)
		if err != nil {
			return err
		}
		cfg.ArgoProto = norm
		if norm == "" {
			cfg.ArgoDomain = ""
			cfg.ArgoToken = ""
			cfg.ArgoUDP = false
		}
	} else if cfg.ArgoProto != "" {
		norm, err := config.NormalizeArgoProto(cfg.ArgoProto)
		if err != nil {
			return err
		}
		cfg.ArgoProto = norm
	}
	if cfg.ArgoProto != "" {
		config.EnsureArgoTargetPort(cfg)
	}
	if fl.argoDomain != "" {
		cfg.ArgoDomain = strings.TrimSpace(fl.argoDomain)
	}
	if fl.argoToken != "" {
		cfg.ArgoToken = strings.TrimSpace(fl.argoToken)
	}
	if changed("argo-udp") {
		cfg.ArgoUDP = fl.argoUDP
	}
	if fl.cfip != "" {
		if isClearOption(fl.cfip) {
			cfg.CFIPs = nil
		} else {
			cfg.CFIPs = strings.Fields(strings.ReplaceAll(fl.cfip, ",", " "))
		}
	}

	if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
		return fmt.Errorf("no protocols enabled. Run 'tunx init' or pass flags like 'tunx up --vless-reality 443 --hy2 8443 --sub 18080'")
	}

	return persistNodes(cmd.Root(), cfg, prevBytes, prevErr, true, fl.showQR)
}

func persistNodes(root *cobra.Command, cfg *config.Config, prevBytes []byte, prevErr error, deploy, showQR bool) error {
	if err := cfg.ResolveHY2Obfs(); err != nil {
		return err
	}
	if err := config.ValidateConfig(cfg); err != nil {
		return err
	}
	if err := config.EnsureCredentials(cfg); err != nil {
		return err
	}
	if err := config.SaveToFile(cfg); err != nil {
		return err
	}
	if !deploy {
		return nil
	}
	ctx, stop := signalContext()
	defer stop()
	if err := runDeploy(ctx, cfg); err != nil {
		if prevErr == nil {
			_ = config.WriteFileAtomic(config.ConfigFilePath(cfg.BaseDir), prevBytes, 0o600)
		} else if errors.Is(prevErr, os.ErrNotExist) {
			_ = os.Remove(config.ConfigFilePath(cfg.BaseDir))
		}
		return err
	}
	if showQR && platform.InteractiveOutput(os.Stdout) {
		if b, err := os.ReadFile(filepath.Join(cfg.BaseDir, "jh.txt")); err == nil {
			printSummaryQRContent(string(b))
		}
	}
	autoInstallCompletion(root)
	return nil
}

func needsAutoSNI(cfg *config.Config) bool {
	return cfg.NeedsSNI()
}

func isClearOption(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.EqualFold(s, "off") || strings.EqualFold(s, "none") || s == "-"
}
