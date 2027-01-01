package main

import (
	"fmt"
	"strings"
)

// Keep dashboard updates out of the shell's scrollback. Restore normal
// wrapping before returning to prompts, logs and QR output.
const (
	enterMenu = "\x1b[?1049h\x1b[?25l\x1b[?7l"
	leaveMenu = "\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l"
)

type menuScreen struct {
	width, height int
	lines         []string
}

// Absolute row addressing avoids scrolling even if the terminal resizes
// between measuring the window and writing a frame.
func (s *menuScreen) update(frame string, w, h int) string {
	lines := strings.Split(frame, "\r\n")
	if h > 0 && len(lines) > h {
		lines = lines[:h]
	}
	var b strings.Builder
	if s.lines == nil || s.width != w || s.height != h {
		b.WriteString("\x1b[2J")
		s.lines = nil
	}
	for i, line := range lines {
		if i < len(s.lines) && line == s.lines[i] {
			continue
		}
		fmt.Fprintf(&b, "\x1b[%d;1H\x1b[2K%s", i+1, line)
	}
	if len(lines) < len(s.lines) {
		fmt.Fprintf(&b, "\x1b[%d;1H\x1b[J", len(lines)+1)
	}
	s.lines, s.width, s.height = lines, w, h
	return b.String()
}
