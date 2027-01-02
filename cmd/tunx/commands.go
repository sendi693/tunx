package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/engine"
)

func fixedCompletions(values ...string) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		out := make([]string, 0, len(values))
		for _, v := range values {
			if strings.HasPrefix(v, toComplete) {
				out = append(out, v)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func newRootCmd() *cobra.Command {
	upCmd, upOpts := newUpCmd()

	root := &cobra.Command{
		Use:   "tunx",
		Short: "Minimalist multi-core proxy manager",
		Long: "tunx - Minimalist multi-core proxy manager " +
			"(Xray-core + Sing-box + Hysteria2 + Snell + Caddy NaiveProxy + Cloudflared)",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if hasProtocolEnv() {
				return runUp(upCmd, upOpts)
			}
			if interactiveMenu() {
				return runMenu(cmd.Root(), func() error { return runUp(upCmd, upOpts) })
			}
			return runInit(cmd.Root())
		},
	}
	root.SetVersionTemplate("tunx {{.Version}}\n")

	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(
		newInitCmd(),
		upCmd,
		newStatusCmd(),
		newRenewCmd(),
		&cobra.Command{
			Use:    "renew-daemon <dir>",
			Short:  "Run the certificate renewal worker",
			Hidden: true,
			Args:   cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				ctx, stop := signalContext()
				defer stop()
				return engine.RunRenewal(ctx, true)
			},
		},
		newDownCmd(),
		newRestartCmd(),
		newUpgradeCmd(),
		newFirewallCmd(),
		newHY2HopSyncCmd(),
		newRollbackCmd(),
		newSelfUpdateCmd(),
		newSelfRollbackCmd(),
		newBackupCmd(),
		newShortcutUpgradeCmd("upx", "xray"),
		newShortcutUpgradeCmd("ups", "sing-box"),
		newShortcutUpgradeCmd("upa", "cloudflared"),
		newUninstallCmd(),
		newServeSubCmd(),
		newScanSNICmd(),
		newMCPCmd(),
		newCompletionCmd(root),
		newVersionCmd(),
	)
	root.AddCommand(opsCommands()...)
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print CLI version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("tunx", version)
		},
	}
}

func newInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Interactive configuration wizard (~/.tunx/tunx.json)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit(cmd.Root())
		},
	}
}

func newStatusCmd() *cobra.Command {
	var showQR bool
	cmd := &cobra.Command{
		Use:     "status",
		Aliases: []string{"list"},
		Short:   "Show running services, node links, and optional QR codes",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			runStatus(showQR)
			return nil
		},
	}
	cmd.Flags().BoolVar(&showQR, "qr", false, "Print terminal QR codes for node links")
	return cmd
}

func newRenewCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "renew",
		Short: "Renew managed certificates or sync external changes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signalContext()
			defer stop()
			return engine.RunRenewal(ctx, false)
		},
	}
}

func newDownCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "down",
		Short: "Stop all running services (keep configs)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDown()
		},
	}
}

func newRestartCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "restart",
		Aliases: []string{"res"},
		Short:   "Restart all deployed services",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRestart()
		},
	}
}

var upgradeCores = []string{"xray", "sing-box", "hysteria2", "snell", "caddy", "cloudflared"}

var rollbackCores = []string{"xray", "sing-box", "hysteria2", "snell", "caddy"}

func newUpgradeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "upgrade [core...]",
		Short: "Upgrade cores (installed cores if omitted)",
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return fixedCompletions(upgradeCores...)(cmd, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUpgrade(args)
		},
	}
}

func newShortcutUpgradeCmd(use, coreName string) *cobra.Command {
	return &cobra.Command{
		Use:    use,
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return upgradeCore(coreName)
		},
	}
}

func newRollbackCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rollback <core>",
		Short: "Restore previous core binary",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return fmt.Errorf("usage: tunx rollback <xray|sing-box|hysteria2|snell|caddy>")
			}
			return nil
		},
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return fixedCompletions(rollbackCores...)(cmd, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			baseDir, err := config.BaseDir()
			if err != nil {
				return err
			}
			if err := core.RestorePreviousCore(baseDir, args[0]); err != nil {
				return err
			}
			fmt.Printf(
				"[OK] Restored %s on disk. Restart to activate it.\n",
				args[0],
			)
			return nil
		},
	}
}

func newSelfUpdateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "self-update",
		Short: "Download and atomically update the tunx binary",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := runSelfUpdate(); err != nil {
				return err
			}
			autoInstallCompletion(cmd.Root())
			return nil
		},
	}
}

func newSelfRollbackCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "self-rollback",
		Short: "Restore previous tunx binary",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := runSelfRollback(); err != nil {
				return err
			}
			autoInstallCompletion(cmd.Root())
			return nil
		},
	}
}

func newBackupCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "backup [out-dir]",
		Short: "Archive ~/.tunx deployment to a .tar.gz snapshot",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outDir := ""
			if len(args) == 1 {
				outDir = args[0]
			}
			return runBackup(outDir)
		},
	}
}

func newFirewallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "firewall <add|status|remove> <tcp-port>",
		Short: "Manage a per-IP TCP connection rate limit",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 2 {
				return fmt.Errorf("usage: tunx firewall <add|status|remove> <tcp-port>")
			}
			return nil
		},
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) == 0 {
				return fixedCompletions("add", "status", "remove")(cmd, args, toComplete)
			}
			return nil, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFirewall(args[0], args[1])
		},
	}
}

func newHY2HopSyncCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "hy2-hop-sync <port> <ranges>",
		Hidden: true,
		Args:   cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHY2HopSync(args[0], args[1])
		},
	}
}

func newUninstallCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:     "uninstall",
		Aliases: []string{"del"},
		Short:   "Stop services and remove ~/.tunx",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUninstall(force)
		},
	}
	cmd.Flags().BoolVarP(&force, "yes", "y", false, "Skip confirmation prompt")
	return cmd
}

func newServeSubCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "serve-sub",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServeSub()
		},
	}
}

func newScanSNICmd() *cobra.Command {
	var (
		publicIP    string
		concurrency int
		top         int
	)
	cmd := &cobra.Command{
		Use:   "scan-sni",
		Short: "Scan local /24 subnet for Reality SNI candidates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScanSNI(publicIP, concurrency, top)
		},
	}
	cmd.Flags().StringVar(&publicIP, "ip", "", "Public IPv4 address (auto-detected if omitted)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 64, "Max concurrent TLS probes (capped at 128)")
	cmd.Flags().IntVar(&top, "top", 10, "Max candidates to display")
	return cmd
}

func newMCPCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Run stdio MCP (Model Context Protocol) server for external agents",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMCP()
		},
	}
}
