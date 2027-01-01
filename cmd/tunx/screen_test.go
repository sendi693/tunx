package main

import (
	"strings"
	"testing"
)

func TestMenuIncrementalRefresh(t *testing.T) {
	var s menuScreen
	first := "TUNX\r\nCPU 10%\r\n节点管理"
	s.update(first, 90, 24)
	if s.update(first, 90, 24) != "" {
		t.Fatal("static frame redrawn")
	}
	got := s.update("TUNX\r\nCPU 11%\r\n节点管理", 90, 24)
	if got != "\x1b[2;1H\x1b[2KCPU 11%" {
		t.Fatalf("unexpected patch %q", got)
	}
	if got := s.update("TUNX", 90, 24); got != "\x1b[2;1H\x1b[J" {
		t.Fatalf("stale rows: %q", got)
	}
}

func TestMenuResize(t *testing.T) {
	var s menuScreen
	for _, size := range [][2]int{{98, 32}, {123, 38}, {36, 17}, {36, 3}, {98, 32}} {
		w, h := size[0], size[1]
		frame := renderMenu(&dashboard{}, "", menuItems(nil, "zh", false, func() error { return nil }), "zh", 0, w, h)
		patch := s.update(frame, w, h)
		if !strings.HasPrefix(patch, "\x1b[2J\x1b[1;1H") || strings.ContainsAny(patch, "\r\n") || strings.Count(patch, "\x1b[2K") > h {
			t.Fatalf("unsafe redraw %dx%d: %q", w, h, patch)
		}
	}
}
