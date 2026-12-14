package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestComputeCompletionsTopLevel(t *testing.T) {
	got := computeCompletions([]string{"u"})
	want := []string{"up", "upgrade", "uninstall", "ui"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("computeCompletions([u]) = %v, want %v", got, want)
	}

	all := computeCompletions([]string{""})
	if len(all) != len(topLevelCommands) {
		t.Fatalf("got %d top-level commands, want %d", len(all), len(topLevelCommands))
	}
}

func TestComputeCompletionsSubcommandsAndFlags(t *testing.T) {
	cases := []struct {
		name  string
		words []string
		want  []string
	}{
		{
			name:  "upgrade cores",
			words: []string{"upgrade", ""},
			want:  []string{"xray", "sing-box", "hysteria2", "snell", "caddy", "cloudflared"},
		},
		{
			name:  "upgrade prefix",
			words: []string{"upgrade", "s"},
			want:  []string{"sing-box", "snell"},
		},
		{
			name:  "rollback cores",
			words: []string{"rollback", ""},
			want:  []string{"xray", "sing-box", "hysteria2", "snell", "caddy"},
		},
		{
			name:  "firewall actions",
			words: []string{"firewall", ""},
			want:  []string{"add", "status", "remove"},
		},
		{
			name:  "completion shells",
			words: []string{"completion", ""},
			want:  []string{"bash", "zsh", "fish", "install"},
		},
		{
			name:  "completion install shells",
			words: []string{"completion", "install", "b"},
			want:  []string{"bash"},
		},
		{
			name:  "up snell-mode enum",
			words: []string{"up", "--snell-mode", "u"},
			want:  []string{"unshaped", "unsafe-raw"},
		},
		{
			name:  "up alias argo enum",
			words: []string{"apply", "--argo", "v"},
			want:  []string{"vless-ws", "vmess-ws", "vless-xhttp"},
		},
		{
			name:  "status qr flag",
			words: []string{"status", "--"},
			want:  []string{"--qr"},
		},
		{
			name:  "ui listen flag",
			words: []string{"ui", "--l"},
			want:  []string{"--listen"},
		},
		{
			name:  "scan-sni flags",
			words: []string{"scan-sni", "--"},
			want:  []string{"--ip", "--concurrency", "--top"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := computeCompletions(tc.words)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("computeCompletions(%v) = %v, want %v", tc.words, got, tc.want)
			}
		})
	}
}

func TestUpFlagsIncludesProtocolFlags(t *testing.T) {
	got := computeCompletions([]string{"up", "--vless-"})
	has := make(map[string]bool, len(got))
	for _, f := range got {
		has[f] = true
	}
	for _, want := range []string{"--vless-reality", "--vless-ws", "--vless-enc"} {
		if !has[want] {
			t.Fatalf("up completion missing %q in %v", want, got)
		}
	}
}

func TestRunDynamicCompleteOutput(t *testing.T) {
	var buf bytes.Buffer
	runDynamicComplete([]string{"firewall", "r"}, &buf)
	if buf.String() != "remove\n" {
		t.Fatalf("runDynamicComplete output = %q, want %q", buf.String(), "remove\n")
	}
}

func TestInstallCompletionBashIdempotent(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, ".tunx")
	homeDir := tmp

	rcPath, scriptPath, err := installCompletion("bash", baseDir, homeDir)
	if err != nil {
		t.Fatalf("installCompletion #1 failed: %v", err)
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
	if !strings.Contains(string(scriptBytes), "_tunx_completions") {
		t.Fatalf("completion script missing _tunx_completions")
	}

	// Second call must not duplicate the hook line in .bashrc.
	if _, _, err := installCompletion("bash", baseDir, homeDir); err != nil {
		t.Fatalf("installCompletion #2 failed: %v", err)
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
