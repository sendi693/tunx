package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"tunx/internal/config"
)

var topLevelCommands = []string{
	"init",
	"up",
	"status",
	"restart",
	"renew",
	"down",
	"upgrade",
	"firewall",
	"rollback",
	"self-update",
	"self-rollback",
	"backup",
	"uninstall",
	"scan-sni",
	"ui",
	"completion",
	"version",
	"help",
}

var upFlagValueEnums = map[string][]string{
	"--snell-mode":        {"default", "unshaped", "unsafe-raw"},
	"--snell-dns-ip-pref": {"default", "prefer-ipv4", "prefer-ipv6", "ipv4-only", "ipv6-only"},
	"--ip":                {"4", "6"},
	"--argo":              {"vless-ws", "vmess-ws", "vless-xhttp", "off"},
	"--hy2-ports":         {"20000:30000", "off"},
	"--hy2-obfs":          {"auto"},
	"--warp":              {"s", "x", "sx", "s4", "s6", "x4", "x6", "s4x6", "off"},
}

func runCompletion(args []string) {
	if len(args) == 0 {
		fatalIf(fmt.Errorf("usage: tunx completion <bash|zsh|fish|install>"))
	}
	switch args[0] {
	case "bash", "zsh", "fish":
		script, err := completionScript(args[0])
		fatalIf(err)
		fmt.Print(script)
	case "install":
		shell := detectShell()
		if len(args) >= 2 {
			shell = args[1]
		}
		if len(args) > 2 {
			fatalIf(fmt.Errorf("usage: tunx completion install [bash|zsh|fish]"))
		}
		baseDir, err := config.BaseDir()
		fatalIf(err)
		homeDir, err := os.UserHomeDir()
		fatalIf(err)
		rcPath, scriptPath, err := installCompletion(shell, baseDir, homeDir)
		fatalIf(err)
		fmt.Printf("[OK] Installed %s completion to %s\n", shell, scriptPath)
		if rcPath != "" {
			fmt.Printf("     Added source hook to %s\n", rcPath)
			fmt.Printf("     Run: source %s (or open a new shell)\n", rcPath)
		} else {
			fmt.Printf("     Run: source %s (or open a new shell)\n", scriptPath)
		}
	default:
		fatalIf(fmt.Errorf("unsupported shell %q (expected bash, zsh, fish, or install)", args[0]))
	}
}

func runDynamicComplete(args []string, out io.Writer) {
	for _, cand := range computeCompletions(args) {
		fmt.Fprintln(out, cand)
	}
}

func computeCompletions(words []string) []string {
	if len(words) == 0 {
		return filterPrefix(topLevelCommands, "")
	}
	if len(words) == 1 {
		return filterPrefix(topLevelCommands, words[0])
	}

	cmd := normalizeCommandAlias(words[0])
	cur := words[len(words)-1]
	prev := words[len(words)-2]
	argIndex := len(words) - 1 // 1-based position after subcommand

	switch cmd {
	case "up":
		if vals, ok := upFlagValueEnums[prev]; ok {
			return filterPrefix(vals, cur)
		}
		return filterPrefix(upFlagNames(), cur)
	case "status":
		return filterPrefix([]string{"--qr"}, cur)
	case "upgrade":
		if argIndex == 1 {
			return filterPrefix([]string{"xray", "sing-box", "hysteria2", "snell", "caddy", "cloudflared"}, cur)
		}
		return nil
	case "rollback":
		if argIndex == 1 {
			return filterPrefix([]string{"xray", "sing-box", "hysteria2", "snell", "caddy"}, cur)
		}
		return nil
	case "firewall":
		if argIndex == 1 {
			return filterPrefix([]string{"add", "status", "remove"}, cur)
		}
		return nil
	case "uninstall":
		return filterPrefix([]string{"--yes", "-y"}, cur)
	case "ui":
		return filterPrefix([]string{"--listen"}, cur)
	case "scan-sni":
		return filterPrefix([]string{"--ip", "--concurrency", "--top"}, cur)
	case "completion":
		if argIndex == 1 {
			return filterPrefix([]string{"bash", "zsh", "fish", "install"}, cur)
		}
		if argIndex == 2 && words[1] == "install" {
			return filterPrefix([]string{"bash", "zsh", "fish"}, cur)
		}
		return nil
	default:
		return nil
	}
}

func normalizeCommandAlias(cmd string) string {
	switch cmd {
	case "apply", "install", "rep":
		return "up"
	case "list":
		return "status"
	case "res":
		return "restart"
	case "del":
		return "uninstall"
	default:
		return cmd
	}
}

func upFlagNames() []string {
	fs, _ := newUpFlagSet(&config.Config{})
	names := make([]string, 0, len(config.AllProtocolSpecs)+20)
	fs.VisitAll(func(f *flag.Flag) {
		names = append(names, "--"+f.Name)
	})
	sort.Strings(names)
	return names
}

func filterPrefix(candidates []string, prefix string) []string {
	if len(candidates) == 0 {
		return nil
	}
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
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

func completionScript(shell string) (string, error) {
	switch shell {
	case "bash":
		return bashCompletionScript, nil
	case "zsh":
		return zshCompletionScript, nil
	case "fish":
		return fishCompletionScript, nil
	default:
		return "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", shell)
	}
}

func installCompletion(shell, baseDir, homeDir string) (rcPath, scriptPath string, err error) {
	script, err := completionScript(shell)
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

const bashCompletionScript = `# bash completion for tunx
_tunx_completions() {
    (( COMP_CWORD < 1 )) && return 0
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local -a words=("${COMP_WORDS[@]:1:COMP_CWORD}")
    local out
    out="$("${COMP_WORDS[0]}" __complete "${words[@]}" 2>/dev/null)" || return 0
    if [[ -z "$out" ]]; then
        if [[ "${COMP_WORDS[1]}" == "backup" ]]; then
            COMPREPLY=( $(compgen -d -- "$cur") )
        fi
        return 0
    fi
    local IFS=$'\n'
    COMPREPLY=( $(compgen -W "$out" -- "$cur") )
}
complete -o default -F _tunx_completions tunx
`

const zshCompletionScript = `#compdef tunx
_tunx_completions() {
    local -a words_after
    words_after=("${words[@]:1:$((CURRENT - 1))}")
    if (( ${#words_after[@]} == 0 )); then
        words_after=("")
    fi
    local -a completions
    completions=("${(@f)$("${words[1]}" __complete "${words_after[@]}" 2>/dev/null)}")
    if (( ${#completions[@]} > 0 )) && [[ -n "${completions[1]}" ]]; then
        compadd -a completions
    else
        _files
    fi
}
compdef _tunx_completions tunx
`

const fishCompletionScript = `# fish completion for tunx
function __tunx_complete
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    set -l bin $tokens[1]
    set -l args $tokens[2..-1] $cur
    $bin __complete $args 2>/dev/null
end
complete -c tunx -f -a '(__tunx_complete)'
`
