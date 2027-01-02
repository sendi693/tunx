package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"tunx/internal/config"
)

type language string

func (l language) pick(en, zh string) string {
	if l == "zh" {
		return zh
	}
	return en
}

func menuLanguage(dir string) language {
	b, _ := os.ReadFile(filepath.Join(dir, "language"))
	if strings.TrimSpace(string(b)) == "zh" {
		return "zh"
	}
	return "en"
}

func (l language) toggle(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return config.WriteFileAtomic(filepath.Join(dir, "language"), []byte(l.pick("zh", "en")+"\n"), 0600)
}

func interactiveMenu() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb"
}

type menuItem struct {
	title   string
	confirm bool
	run     func() error
}

func menuItems(root *cobra.Command, l language, fresh bool, apply func() error) []menuItem {
	t := l.pick
	items := []menuItem{}
	if fresh {
		items = append(items, menuItem{t("Set up nodes", "配置节点"), false, func() error { return editNodes(root, l) }})
	} else {
		items = append(items, menuItem{t("Apply config and start", "应用已保存的配置并启动"), true, apply})
	}
	items = append(items,
		menuItem{t("Links and subscriptions", "节点链接与订阅"), false, func() error { showStatus(false, l); return nil }},
		menuItem{t("Show QR codes and links", "查看二维码和链接"), false, func() error { showStatus(true, l); return nil }},
		menuItem{t("Restart services", "重启服务"), true, runRestart},
		menuItem{t("Stop services", "停止服务"), true, runDown},
		menuItem{t("Backup and restore", "备份与恢复"), false, operation(l, backupMenu)},
		menuItem{t("Core versions", "内核版本管理"), false, operation(l, coreMenu)},
		menuItem{t("Language → 中文", "语言 → English"), false, nil},
	)
	if !fresh {
		items = append(items, menuItem{t("Manage nodes", "节点管理"), false, func() error { return editNodes(root, l) }})
	}
	return append(items,
		menuItem{t("Security status", "安全状态"), false, operation(l, securityReport)},
		menuItem{t("Service logs", "运行日志"), false, operation(l, logMenu)},
		menuItem{t("Diagnostics", "故障诊断"), false, operation(l, doctor)},
	)
}

func menuKey(i, n int) byte {
	if i == n-3 {
		return 'S'
	}
	if i == n-2 {
		return 'G'
	}
	if i == n-1 {
		return 'D'
	}
	return '1' + byte(i)
}

const (
	menuCancel = -1
	menuReview = -2
)

// A multi-select result in the second range indicates E (edit port).
// Restore cooked mode before handing control to an action or prompt.
func choose(header string, items []menuItem, l language, pos int, d *dashboard) (int, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return -1, err
	}
	defer term.Restore(fd, state)
	reader := bufio.NewReader(os.Stdin)
	multi := d == nil
	fmt.Print(enterMenu)
	defer fmt.Print(leaveMenu)
	var screen menuScreen
	for {
		if d != nil {
			d.refresh()
		}
		w, h, _ := term.GetSize(fd)
		frame := renderMenu(d, header, items, l, pos, w, h)
		if patch := screen.update(frame, w, h); patch != "" {
			fmt.Print(patch)
		}
		if reader.Buffered() == 0 {
			ms := 500
			if d != nil {
				ms = max(1, int(time.Until(d.prev.at.Add(time.Second)).Milliseconds()))
			}
			ready, e := inputReady(fd, ms)
			if e != nil {
				return -1, e
			}
			if !ready {
				continue
			}
		}
		key, err := reader.ReadByte()
		if err != nil {
			return -1, err
		}
		if key == 27 {
			if reader.Buffered() == 0 {
				ready, e := inputReady(fd, 120)
				if e != nil || !ready {
					return menuCancel, e
				}
			}
			prefix, e := reader.ReadByte()
			if e != nil {
				return -1, e
			}
			if prefix != '[' && prefix != 'O' {
				continue
			}
			key, err = reader.ReadByte()
			if err != nil {
				return -1, err
			}
			if key == 'A' {
				pos = (pos + len(items) - 1) % len(items)
			}
			if key == 'B' {
				pos = (pos + 1) % len(items)
			}
			continue
		}
		if multi {
			switch key {
			case ' ':
				return pos, nil
			case 'e', 'E':
				return pos + len(items), nil
			case 3, 4, 'q', 'Q':
				return -1, nil
			case '\r', '\n':
				return menuReview, nil
			}
			continue
		}
		switch key {
		case 3, 4, 'q', 'Q':
			return -1, nil
		case 'l', 'L':
			for i, item := range items {
				if item.run == nil {
					return i, nil
				}
			}
		case '\r', '\n':
			return pos, nil
		default:
			if key >= 'a' && key <= 'z' {
				key -= 'a' - 'A'
			}
			for i := range items {
				if key == menuKey(i, len(items)) {
					return i, nil
				}
			}
		}
	}
}

func runMenu(root *cobra.Command, apply func() error) error {
	dir, err := config.BaseDir()
	if err != nil {
		return err
	}
	for {
		l := menuLanguage(dir)
		t := l.pick
		fc, loadErr := config.LoadFileConfig(dir)
		items := menuItems(root, l, errors.Is(loadErr, os.ErrNotExist) || (loadErr == nil && len(fc.Protocols) == 0), apply)
		i, err := choose("", items, l, 0, overview(dir, l, fc, loadErr))

		if err != nil || i < 0 {
			return err
		}
		item := items[i]
		if item.run == nil {
			if err := l.toggle(dir); err != nil {
				return err
			}
			continue
		}
		fmt.Println(item.title)
		r := bufio.NewReader(os.Stdin)
		if item.confirm && !strings.EqualFold(prompt(r, t("Continue? [y/N] ", "确认执行？[y/N] ")), "y") {
			continue
		}
		if err := item.run(); err != nil {
			fmt.Println(t("Error: ", "错误："), err)
		}
		fmt.Print(t("\nPress Enter to return ", "\n按回车返回 "))
		if _, err := r.ReadString('\n'); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		// Do not leave node links visible when the dashboard closes.
		fmt.Print("\033[2J\033[H")
	}
}
