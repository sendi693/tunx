package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
)

func TestDashboardSize(t *testing.T) {
	for _, lang := range []language{"en", "zh"} {
		for _, color := range []string{"", "1"} {
			t.Setenv("NO_COLOR", color)
			items := menuItems(nil, lang, false, func() error { return nil })
			d := &dashboard{nodes: []string{"VLESS Reality\t443"}, cores: []string{"xray", "sing-box"}, monitor: monitor{up: []float64{20, 70}, down: []float64{1, 2}}}
			for _, size := range [][2]int{{32, 14}, {38, 25}, {80, 24}, {108, 32}, {160, 40}} {
				w, h := size[0], size[1]
				frame := renderMenu(d, "", items, lang, 8, w, h)
				if color != "" && strings.Contains(frame, "\033") {
					t.Fatal("NO_COLOR ignored")
				}
				if strings.Contains(frame, "VLESS Reality") != (w >= 80) {
					t.Fatal("incorrect layout")
				}
				lines := strings.Split(frame, "\r\n")
				if len(lines) > h || !strings.Contains(frame, lang.pick("Manage nodes", "节点管理")) {
					t.Fatal(frame)
				}
				if w >= 80 && h >= 24 {
					if len(lines) != h {
						t.Fatalf("expected full height %d, got %d", h, len(lines))
					}
					if got := ansi.StringWidth(lines[3]); got != w-1 {
						t.Fatalf("expected host resources width %d, got %d", w-1, got)
					}
				}
				for _, line := range lines {
					if ansi.StringWidth(line) >= w {
						t.Fatal(line)
					}
				}
			}
		}
	}
}

func TestHostMetrics(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "net"), 0700); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{"stat": "cpu 20 0 10 70 0 0 0 0 99", "meminfo": "MemTotal: 100 kB\nMemAvailable: 25 kB", "net/dev": "lo: 500 0 0 0 0 0 0 0 500\neth0: 20 0 0 0 0 0 0 0 10"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := readCounters(dir)
	if c.total != 100 || c.ram != 75 || c.rx != 20 || c.tx != 10 {
		t.Fatal(c)
	}
	var m monitor
	m.sample(c)
	c.at = c.at.Add(2 * time.Second)
	c.total += 100
	c.idle += 60
	c.rx += 400
	c.tx += 20
	m.sample(c)
	if m.cpu != 40 || m.up[0] != 10 || m.down[0] != 200 {
		t.Fatal(m)
	}
}

func TestSubMenuSize(t *testing.T) {
	items := []menuItem{
		{title: "Create a backup"},
		{title: "Restore settings and credentials"},
	}
	for _, lang := range []language{"en", "zh"} {
		for _, size := range [][2]int{{32, 14}, {80, 24}, {160, 40}} {
			w, h := size[0], size[1]
			frame := renderSubMenu(lang.pick("Backup and restore", "备份与恢复"), lang.pick("Choose an action", "请选择操作"), items, lang, 0, w, h)
			lines := strings.Split(frame, "\r\n")
			if len(lines) != h {
				t.Fatalf("expected full height %d, got %d", h, len(lines))
			}
			for _, line := range lines {
				if ansi.StringWidth(line) >= w {
					t.Fatalf("line too wide for %d: %q", w, line)
				}
			}
		}
	}
}

func TestViewBoxSize(t *testing.T) {
	body := strings.Repeat("[OK] check passed with a fairly long description that should wrap cleanly\n", 40)
	colored := colorizeReport(body)
	for _, lang := range []language{"en", "zh"} {
		for _, size := range [][2]int{{32, 14}, {80, 24}, {160, 40}} {
			w, h := size[0], size[1]
			frame, maxOff := renderViewBox(lang.pick("Diagnostics", "故障诊断"), "", colored, lang, 5, w, h)
			if maxOff <= 0 {
				t.Fatalf("expected scrollable content for %dx%d", w, h)
			}
			lines := strings.Split(frame, "\r\n")
			if len(lines) != h {
				t.Fatalf("expected full height %d, got %d", h, len(lines))
			}
			for _, line := range lines {
				if ansi.StringWidth(line) >= w {
					t.Fatalf("line too wide for %d: %q", w, line)
				}
			}
		}
	}
}
