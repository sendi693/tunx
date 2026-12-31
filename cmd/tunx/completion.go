package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"tunx/internal/config"
)

var systemBashCompletionPath = "/etc/bash_completion.d/tunx"

func newCompletionCmd(root *cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion",
		Short: "Generate or install shell completion (bash, zsh, fish)",
		Args:  cobra.NoArgs,
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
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
		Use:   "install [bash|zsh|fish]",
		Short: "Install completion for your shell",
		Args:  cobra.MaximumNArgs(1),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return fixedCompletions("bash", "zsh", "fish")(cmd, args, toComplete)
		},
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
			rcPath, scriptPath, _, err := installCompletion(root, shell, baseDir, homeDir)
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

const bashInitFunc = `__tunx_init_completion()
{
    COMPREPLY=()
    _get_comp_words_by_ref "$@" cur prev words cword
}`

const bashInitFallback = `__tunx_init_completion()
{
    COMPREPLY=()
    if declare -F _get_comp_words_by_ref >/dev/null 2>&1; then
        _get_comp_words_by_ref "$@" cur prev words cword
        return 0
    fi
    words=("${COMP_WORDS[@]}")
    cword=$COMP_CWORD
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if (( COMP_CWORD > 0 )); then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    return 0
}`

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
		if err == nil {

			script := strings.Replace(buf.String(), bashInitFunc, bashInitFallback, 1)
			buf.Reset()
			buf.WriteString(script)
		}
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

func installCompletion(root *cobra.Command, shell, baseDir, homeDir string) (rcPath, scriptPath string, changed bool, err error) {
	script, err := completionScript(root, shell)
	if err != nil {
		return "", "", false, err
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return "", "", false, fmt.Errorf("create base dir: %w", err)
	}

	scriptChanged := func(path string) bool {
		existing, readErr := os.ReadFile(path)
		return readErr != nil || string(existing) != script
	}

	switch shell {
	case "bash":
		scriptPath = filepath.Join(baseDir, "completion.bash")
		changed = scriptChanged(scriptPath)
		if err := config.WriteFileAtomic(scriptPath, []byte(script), 0o644); err != nil {
			return "", "", false, fmt.Errorf("write %s: %w", scriptPath, err)
		}

		if info, statErr := os.Stat("/etc/bash_completion.d"); statErr == nil && info.IsDir() {
			_ = os.WriteFile("/etc/bash_completion.d/tunx", []byte(script), 0o644)
		}
		rcPath = filepath.Join(homeDir, ".bashrc")
		hook := fmt.Sprintf(`[ -f %q ] && source %q`, scriptPath, scriptPath)
		existing, readErr := os.ReadFile(rcPath)
		if readErr != nil || !strings.Contains(string(existing), hook) {
			changed = true
		}
		if err := ensureLineInFile(rcPath, hook); err != nil {
			return "", scriptPath, changed, fmt.Errorf("update %s: %w", rcPath, err)
		}
		return rcPath, scriptPath, changed, nil

	case "zsh":
		scriptPath = filepath.Join(baseDir, "completion.zsh")
		changed = scriptChanged(scriptPath)
		if err := config.WriteFileAtomic(scriptPath, []byte(script), 0o644); err != nil {
			return "", "", false, fmt.Errorf("write %s: %w", scriptPath, err)
		}
		rcPath = filepath.Join(homeDir, ".zshrc")
		hook := fmt.Sprintf(`[ -f %q ] && source %q`, scriptPath, scriptPath)
		existing, readErr := os.ReadFile(rcPath)
		if readErr != nil || !strings.Contains(string(existing), hook) {
			changed = true
		}
		if err := ensureLineInFile(rcPath, hook); err != nil {
			return "", scriptPath, changed, fmt.Errorf("update %s: %w", rcPath, err)
		}
		return rcPath, scriptPath, changed, nil

	case "fish":
		fishDir := filepath.Join(homeDir, ".config", "fish", "completions")
		if err := os.MkdirAll(fishDir, 0o755); err != nil {
			return "", "", false, fmt.Errorf("create fish completions dir: %w", err)
		}
		scriptPath = filepath.Join(fishDir, "tunx.fish")
		changed = scriptChanged(scriptPath)
		if err := config.WriteFileAtomic(scriptPath, []byte(script), 0o644); err != nil {
			return "", "", false, fmt.Errorf("write %s: %w", scriptPath, err)
		}
		return "", scriptPath, changed, nil

	default:
		return "", "", false, fmt.Errorf("unsupported shell %q", shell)
	}
}

func autoInstallCompletion(root *cobra.Command) {
	shell := filepath.Base(strings.TrimSpace(os.Getenv("SHELL")))
	if shell != "bash" && shell != "zsh" && shell != "fish" {
		return
	}
	baseDir, err := config.BaseDir()
	if err != nil {
		return
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return
	}
	rcPath, scriptPath, changed, err := installCompletion(root, shell, baseDir, homeDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] Shell completion not installed: %v\n", err)
		return
	}
	if !changed {
		return
	}
	fmt.Printf("[OK] Shell completion ready for %s: %s\n", shell, scriptPath)
	if rcPath != "" {
		fmt.Printf("     Restart your shell or run: source %s\n", rcPath)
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

func removeCompletions(homeDir, systemBashPath string) {
	if systemBashPath != "" {
		if err := os.Remove(systemBashPath); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			fmt.Fprintf(os.Stderr, "[WARN] Failed to remove %s: %v\n", systemBashPath, err)
		}
	}
	if homeDir == "" {
		return
	}
	fishPath := filepath.Join(homeDir, ".config", "fish", "completions", "tunx.fish")
	if err := os.Remove(fishPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "[WARN] Failed to remove %s: %v\n", fishPath, err)
	}
	for _, rcName := range []string{".bashrc", ".zshrc"} {
		rcPath := filepath.Join(homeDir, rcName)
		if err := removeCompletionBlockFromFile(rcPath); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] Failed to clean %s: %v\n", rcPath, err)
		}
	}
}

func removeCompletionBlockFromFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	updated, changed := stripCompletionBlock(string(existing))
	if !changed {
		return nil
	}
	return os.WriteFile(path, []byte(updated), info.Mode().Perm())
}

func stripCompletionBlock(content string) (string, bool) {
	lines := strings.SplitAfter(content, "\n")
	var out strings.Builder
	changed := false
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "# tunx shell completion" {
			changed = true
			if i+1 < len(lines) && isTunxCompletionHookLine(lines[i+1]) {
				i++
			}
			continue
		}
		out.WriteString(lines[i])
	}
	return out.String(), changed
}

func isTunxCompletionHookLine(line string) bool {
	s := strings.TrimSpace(line)
	return strings.Contains(s, "completion.bash") ||
		strings.Contains(s, "completion.zsh") ||
		(strings.Contains(s, "source") && strings.Contains(s, "tunx"))
}
