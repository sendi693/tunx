package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"tunx/internal/config"
)

func newCompletionCmd(root *cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion",
		Short: "Generate or install shell completion (bash, zsh, fish)",
		Args:  cobra.NoArgs,
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		shell := shell
		cmd.AddCommand(&cobra.Command{
			Use:   shell,
			Short: fmt.Sprintf("Generate %s completion script", shell),
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				script, err := completionScript(root, shell)
				if err != nil {
					return err
				}
				fmt.Print(script)
				return nil
			},
		})
	}

	installCmd := &cobra.Command{
		Use:       "install [bash|zsh|fish]",
		Short:     "Install completion for your shell",
		Args:      cobra.MaximumNArgs(1),
		ValidArgs: []string{"bash", "zsh", "fish"},
		RunE: func(cmd *cobra.Command, args []string) error {
			shell := detectShell()
			if len(args) >= 1 {
				shell = args[0]
			}
			baseDir, err := config.BaseDir()
			if err != nil {
				return err
			}
			homeDir, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			rcPath, scriptPath, err := installCompletion(root, shell, baseDir, homeDir)
			if err != nil {
				return err
			}
			fmt.Printf("[OK] Installed %s completion to %s\n", shell, scriptPath)
			if rcPath != "" {
				fmt.Printf("     Added source hook to %s\n", rcPath)
				fmt.Printf("     Run: source %s (or open a new shell)\n", rcPath)
			} else {
				fmt.Printf("     Run: source %s (or open a new shell)\n", scriptPath)
			}
			return nil
		},
	}
	cmd.AddCommand(installCmd)
	return cmd
}

func detectShell() string {
	sh := filepath.Base(strings.TrimSpace(os.Getenv("SHELL")))
	switch sh {
	case "zsh", "fish":
		return sh
	default:
		return "bash"
	}
}

func completionScript(root *cobra.Command, shell string) (string, error) {
	var buf bytes.Buffer
	var err error
	switch shell {
	case "bash":
		err = root.GenBashCompletionV2(&buf, true)
	case "zsh":
		err = root.GenZshCompletion(&buf)
	case "fish":
		err = root.GenFishCompletion(&buf, true)
	default:
		return "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", shell)
	}
	if err != nil {
		return "", err
	}
	return buf.String(), nil
}

func installCompletion(root *cobra.Command, shell, baseDir, homeDir string) (rcPath, scriptPath string, err error) {
	script, err := completionScript(root, shell)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create base dir: %w", err)
	}

	switch shell {
	case "bash":
		scriptPath = filepath.Join(baseDir, "completion.bash")
		if err := config.WriteFileAtomic(scriptPath, []byte(script), 0o644); err != nil {
			return "", "", fmt.Errorf("write %s: %w", scriptPath, err)
		}
		// Also install to /etc/bash_completion.d/tunx when writable (e.g. root).
		if info, statErr := os.Stat("/etc/bash_completion.d"); statErr == nil && info.IsDir() {
			_ = os.WriteFile("/etc/bash_completion.d/tunx", []byte(script), 0o644)
		}
		rcPath = filepath.Join(homeDir, ".bashrc")
		hook := fmt.Sprintf(`[ -f %q ] && source %q`, scriptPath, scriptPath)
		if err := ensureLineInFile(rcPath, hook); err != nil {
			return "", scriptPath, fmt.Errorf("update %s: %w", rcPath, err)
		}
		return rcPath, scriptPath, nil

	case "zsh":
		scriptPath = filepath.Join(baseDir, "completion.zsh")
		if err := config.WriteFileAtomic(scriptPath, []byte(script), 0o644); err != nil {
			return "", "", fmt.Errorf("write %s: %w", scriptPath, err)
		}
		rcPath = filepath.Join(homeDir, ".zshrc")
		hook := fmt.Sprintf(`[ -f %q ] && source %q`, scriptPath, scriptPath)
		if err := ensureLineInFile(rcPath, hook); err != nil {
			return "", scriptPath, fmt.Errorf("update %s: %w", rcPath, err)
		}
		return rcPath, scriptPath, nil

	case "fish":
		fishDir := filepath.Join(homeDir, ".config", "fish", "completions")
		if err := os.MkdirAll(fishDir, 0o755); err != nil {
			return "", "", fmt.Errorf("create fish completions dir: %w", err)
		}
		scriptPath = filepath.Join(fishDir, "tunx.fish")
		if err := config.WriteFileAtomic(scriptPath, []byte(script), 0o644); err != nil {
			return "", "", fmt.Errorf("write %s: %w", scriptPath, err)
		}
		return "", scriptPath, nil

	default:
		return "", "", fmt.Errorf("unsupported shell %q", shell)
	}
}

func ensureLineInFile(path, line string) error {
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.Contains(string(existing), line) {
		return nil
	}
	var b strings.Builder
	b.Write(existing)
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		b.WriteByte('\n')
	}
	b.WriteString("# tunx shell completion\n")
	b.WriteString(line)
	b.WriteByte('\n')
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
