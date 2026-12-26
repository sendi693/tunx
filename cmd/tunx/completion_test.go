package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRootCommandsRegistered(t *testing.T) {
	root := newRootCmd()
	for _, name := range []string{
		"init", "up", "status", "restart", "renew", "down", "upgrade",
		"firewall", "rollback", "self-update", "self-rollback", "backup",
		"uninstall", "scan-sni", "ui", "completion", "version",
	} {
		cmd, _, err := root.Find([]string{name})
		if err != nil || cmd == nil || cmd.Name() != name {
			t.Fatalf("command %q not registered: %v", name, err)
		}
	}
}

func TestRootCommandAliases(t *testing.T) {
	root := newRootCmd()
	cases := map[string]string{
		"apply":   "up",
		"install": "up",
		"rep":     "up",
		"list":    "status",
		"res":     "restart",
		"del":     "uninstall",
	}
	for alias, want := range cases {
		cmd, _, err := root.Find([]string{alias})
		if err != nil || cmd == nil || cmd.Name() != want {
			t.Fatalf("alias %q resolved to %v, want %q (err=%v)", alias, cmd, want, err)
		}
	}
}

func TestUpCommandFlags(t *testing.T) {
	root := newRootCmd()
	up, _, err := root.Find([]string{"up"})
	if err != nil {
		t.Fatalf("find up: %v", err)
	}
	for _, want := range []string{
		"vless-reality", "vless-ws", "vless-enc", "hy2", "sni",
		"sub", "tls-cert", "acme-domain", "auto-renew", "qr",
	} {
		if up.Flags().Lookup(want) == nil {
			t.Fatalf("up flag --%s missing", want)
		}
	}
}

func TestValidArgsFunctions(t *testing.T) {
	root := newRootCmd()

	fw, _, err := root.Find([]string{"firewall"})
	if err != nil || fw == nil {
		t.Fatalf("find firewall: %v", err)
	}
	got, directive := fw.ValidArgsFunction(fw, nil, "")
	want := []string{"add", "status", "remove"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("firewall completions = %v, want %v", got, want)
	}
	if directive != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("firewall directive = %v, want ShellCompDirectiveNoFileComp", directive)
	}
	got, _ = fw.ValidArgsFunction(fw, nil, "re")
	if !reflect.DeepEqual(got, []string{"remove"}) {
		t.Fatalf("firewall prefix completions = %v, want [remove]", got)
	}

	up, _, err := root.Find([]string{"upgrade"})
	if err != nil || up == nil {
		t.Fatalf("find upgrade: %v", err)
	}
	got, directive = up.ValidArgsFunction(up, nil, "")
	if !reflect.DeepEqual(got, upgradeCores) {
		t.Fatalf("upgrade completions = %v, want %v", got, upgradeCores)
	}
	if directive != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("upgrade directive = %v, want ShellCompDirectiveNoFileComp", directive)
	}

	comp, _, err := root.Find([]string{"completion", "install"})
	if err != nil || comp == nil {
		t.Fatalf("find completion install: %v", err)
	}
	got, directive = comp.ValidArgsFunction(comp, nil, "z")
	if !reflect.DeepEqual(got, []string{"zsh"}) || directive != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("completion install completions = %v, directive=%v", got, directive)
	}
}

func TestUpFlagCompletionFunctions(t *testing.T) {
	root := newRootCmd()
	up, _, err := root.Find([]string{"up"})
	if err != nil {
		t.Fatalf("find up: %v", err)
	}
	cases := []struct {
		flag   string
		prefix string
		want   []string
	}{
		{"snell-mode", "u", []string{"unshaped", "unsafe-raw"}},
		{"snell-dns-ip-pref", "prefer", []string{"prefer-ipv4", "prefer-ipv6"}},
		{"ip", "", []string{"4", "6"}},
		{"argo", "v", []string{"vless-ws", "vmess-ws", "vless-xhttp"}},
		{"hy2-ports", "", []string{"20000:30000", "off"}},
		{"hy2-obfs", "", []string{"auto"}},
		{"warp", "s4", []string{"s4", "s4x6"}},
	}
	for _, tc := range cases {
		fn, ok := up.GetFlagCompletionFunc(tc.flag)
		if !ok {
			t.Fatalf("no completion function registered for --%s", tc.flag)
		}
		got, directive := fn(up, nil, tc.prefix)
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("--%s completions(%q) = %v, want %v", tc.flag, tc.prefix, got, tc.want)
		}
		if directive != cobra.ShellCompDirectiveNoFileComp {
			t.Fatalf("--%s directive = %v, want ShellCompDirectiveNoFileComp", tc.flag, directive)
		}
	}
}

func TestCompletionScriptsGenerated(t *testing.T) {
	root := newRootCmd()
	for _, shell := range []string{"bash", "zsh", "fish"} {
		script, err := completionScript(root, shell)
		if err != nil {
			t.Fatalf("completionScript(%s): %v", shell, err)
		}
		if len(script) == 0 || !strings.Contains(script, "tunx") {
			t.Fatalf("%s completion script looks invalid", shell)
		}
	}
	if _, err := completionScript(root, "powershell"); err == nil {
		t.Fatal("expected error for unsupported shell")
	}
}

func TestInstallCompletionBashIdempotent(t *testing.T) {
	root := newRootCmd()
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, ".tunx")
	homeDir := tmp

	rcPath, scriptPath, changed, err := installCompletion(root, "bash", baseDir, homeDir)
	if err != nil {
		t.Fatalf("installCompletion #1 failed: %v", err)
	}
	if !changed {
		t.Fatal("expected first installCompletion call to report a change")
	}
	if rcPath != filepath.Join(homeDir, ".bashrc") {
		t.Fatalf("rcPath = %q, want %q", rcPath, filepath.Join(homeDir, ".bashrc"))
	}
	if scriptPath != filepath.Join(baseDir, "completion.bash") {
		t.Fatalf("scriptPath = %q, want %q", scriptPath, filepath.Join(baseDir, "completion.bash"))
	}
	scriptBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	if !strings.Contains(string(scriptBytes), "tunx") {
		t.Fatalf("completion script missing tunx reference")
	}

	// Second call must not duplicate the hook line in .bashrc.
	if _, _, changed, err := installCompletion(root, "bash", baseDir, homeDir); err != nil {
		t.Fatalf("installCompletion #2 failed: %v", err)
	} else if changed {
		t.Fatal("expected second installCompletion call to be a no-op")
	}
	rcBytes, err := os.ReadFile(rcPath)
	if err != nil {
		t.Fatalf("read %s: %v", rcPath, err)
	}
	if count := strings.Count(string(rcBytes), "completion.bash"); count != 2 {
		// Hook line mentions scriptPath twice: [ -f "..." ] && source "..."
		t.Fatalf(".bashrc hook duplicated or missing (occurrences=%d):\n%s", count, string(rcBytes))
	}
}

func TestAutoInstallCompletionBash(t *testing.T) {
	root := newRootCmd()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("SHELL", "/bin/bash")

	autoInstallCompletion(root)
	scriptPath := filepath.Join(tmp, ".tunx", "completion.bash")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("expected completion script at %s: %v", scriptPath, err)
	}
	rcPath := filepath.Join(tmp, ".bashrc")
	rc, err := os.ReadFile(rcPath)
	if err != nil || !strings.Contains(string(rc), "completion.bash") {
		t.Fatalf("expected bashrc hook, err=%v content=%q", err, string(rc))
	}
}
