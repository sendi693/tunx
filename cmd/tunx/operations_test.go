package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSafeLogLines(t *testing.T) {
	for _, v := range []string{"token=example", "https://example.invalid/path", "password: test", "Authorization: example"} {
		if safeLine(v) != "[redacted]" {
			t.Fatal("sensitive line exposed")
		}
	}
	if safeLine("\033[31mready\033[0m") != "ready" {
		t.Fatal("terminal escapes retained")
	}
}

func TestSocketTables(t *testing.T) {
	dir := t.TempDir()
	for name, rows := range map[string]string{"tcp": "0: 00000000:01BB 00 0A\n1: 00000000:0050 00 01", "udp": "0: 00000000:20FB 00 07"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(rows), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, ok := listeningPorts(dir)
	if !ok || !p[443] || !p[8443] || p[80] {
		t.Fatal(p)
	}
}
func TestOperationKeys(t *testing.T) {
	for _, fresh := range []bool{true, false} {
		items := menuItems(nil, "zh", fresh, nil)
		n := len(items)
		if menuKey(n-1, n) != 'D' || menuKey(n-2, n) != 'G' || (!fresh && menuKey(8, n) != '9') {
			t.Fatal("operation keys changed")
		}
	}
}
