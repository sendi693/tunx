package qr

import (
	"strings"
	"testing"
)

func TestRenderTerminal(t *testing.T) {
	out, err := RenderTerminal(
		"vless://fdacd9fa-4556-4487-8f01-916ccafe8be2@1.2.3.4:443?encryption=none&security=reality&sni=example.org#node",
	)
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

func TestWriteFormatISO18004(t *testing.T) {
	// ISO/IEC 18004 Table C.1 format info bitstrings for ECC Level L (masks 0..7),
	// bit 14 = MSB at (8,0) and (n-1,8), bit 0 = LSB at (0,8) and (8,n-1).
	wantBits := [8]int{
		0x77C4, // mask 0
		0x72F3, // mask 1
		0x7DAA, // mask 2
		0x789D, // mask 3
		0x662F, // mask 4
		0x6318, // mask 5
		0x6C41, // mask 6
		0x6976, // mask 7
	}

	const n = 21
	for mask := 0; mask < 8; mask++ {
		m := make([][]bool, n)
		for i := range m {
			m[i] = make([]bool, n)
		}
		writeFormat(m, mask)

		// Read top-left copy in ISO/IEC 18004 MSB-first order:
		// (8,0)..(8,5), (8,7), (8,8), (7,8), (5,8)..(0,8).
		topLeftCoords := [15][2]int{
			{8, 0},
			{8, 1},
			{8, 2},
			{8, 3},
			{8, 4},
			{8, 5},
			{8, 7},
			{8, 8},
			{7, 8},
			{5, 8},
			{4, 8},
			{3, 8},
			{2, 8},
			{1, 8},
			{0, 8},
		}
		gotTopLeft := 0
		for _, rc := range topLeftCoords {
			gotTopLeft <<= 1
			if m[rc[0]][rc[1]] {
				gotTopLeft |= 1
			}
		}

		// Read second copy in ISO/IEC 18004 MSB-first order:
		// (n-1,8)..(n-7,8), (8,n-8)..(8,n-1).
		gotSecond := 0
		for r := n - 1; r >= n-7; r-- {
			gotSecond <<= 1
			if m[r][8] {
				gotSecond |= 1
			}
		}
		for c := n - 8; c < n; c++ {
			gotSecond <<= 1
			if m[8][c] {
				gotSecond |= 1
			}
		}

		if gotTopLeft != wantBits[mask] {
			t.Errorf(
				"mask %d top-left format = 0x%04X, want 0x%04X",
				mask,
				gotTopLeft,
				wantBits[mask],
			)
		}
		if gotSecond != wantBits[mask] {
			t.Errorf(
				"mask %d second format = 0x%04X, want 0x%04X",
				mask,
				gotSecond,
				wantBits[mask],
			)
		}
		if gotTopLeft != gotSecond {
			t.Errorf(
				"mask %d format copies mismatch: top-left=0x%04X second=0x%04X",
				mask,
				gotTopLeft,
				gotSecond,
			)
		}
	}
}
