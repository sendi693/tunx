package qr

import (
	"strings"
	"testing"
)

func TestRenderTerminal(t *testing.T) {
	out, err := RenderTerminal("vless://fdacd9fa-4556-4487-8f01-916ccafe8be2@1.2.3.4:443?encryption=none&security=reality&sni=example.org#node")
	if err != nil {
		t.Fatalf("RenderTerminal failed: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) < 15 {
		t.Fatalf("expected multi-line QR output, got %d lines", len(lines))
	}
	// Every line should have identical rune width.
	width := len([]rune(lines[0]))
	for i, l := range lines {
		if got := len([]rune(l)); got != width {
			t.Fatalf("line %d width %d != %d", i, got, width)
		}
	}

	svg, err := RenderSVG("https://example.org")
	if err != nil {
		t.Fatalf("RenderSVG failed: %v", err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, "<path ") {
		t.Fatalf("unexpected SVG output: %s", svg)
	}
}
