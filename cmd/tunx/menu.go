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
		menuItem{t("Security status", "安全状态"), false, operation(l, securityTUI)},
		menuItem{t("Service logs", "运行日志"), false, operation(l, logMenu)},
		menuItem{t("Diagnostics", "故障诊断"), false, operation(l, doctorTUI)},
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

var errCancelled = errors.New("cancelled")

// A multi-select result in the second range indicates E (edit port).
// Restore cooked mode before handing control to an action or prompt.
func choose(header string, items []menuItem, l language, pos int, d *dashboard) (int, error) {
	return runChoice(items, pos, d != nil, d == nil, func(pos, w, h int) string {
		if d != nil {
			d.refresh()
		}
		return renderMenu(d, header, items, l, pos, w, h)
	}, func(i int) byte { return menuKey(i, len(items)) }, d)
}

func chooseSubMenu(title, subtitle string, items []menuItem, l language, pos int) (int, error) {
	return runChoice(items, pos, false, false, func(pos, w, h int) string {
		return renderSubMenu(title, subtitle, items, l, pos, w, h)
	}, func(i int) byte { return subMenuKey(i) }, nil)
}

func runChoice(items []menuItem, pos int, allowLang, multi bool, render func(pos, w, h int) string, keyFor func(int) byte, d *dashboard) (int, error) {
	if len(items) == 0 {
		return menuCancel, nil
	}
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return -1, err
	}
	defer term.Restore(fd, state)
	reader := bufio.NewReader(os.Stdin)
	fmt.Print(enterMenu)
	defer fmt.Print(leaveMenu)
	var screen menuScreen
	for {
		w, h, _ := term.GetSize(fd)
		frame := render(pos, w, h)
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
			if allowLang {
				for i, item := range items {
					if item.run == nil {
						return i, nil
					}
				}
			}
		case '\r', '\n':
			return pos, nil
		default:
			if key >= 'a' && key <= 'z' {
				key -= 'a' - 'A'
			}
			for i := range items {
				if key == keyFor(i) {
					return i, nil
				}
			}
		}
	}
}

func confirmBox(title, message string, l language) (bool, error) {
	items := []menuItem{
		{title: l.pick("Confirm", "确认执行")},
		{title: l.pick("Cancel", "取消")},
	}
	pick, err := chooseSubMenu(title, message, items, l, 1)
	if err != nil {
		return false, err
	}
	return pick == 0, nil
}

func captureOutput(fn func() error) (string, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	orig := os.Stdout
	os.Stdout = w
	var out strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, e := r.Read(buf)
			if n > 0 {
				out.Write(buf[:n])
			}
			if e != nil {
				return
			}
		}
	}()
	runErr := fn()
	os.Stdout = orig
	_ = w.Close()
	<-done
	_ = r.Close()
	return out.String(), runErr
}

func viewBox(title, subtitle, body string, l language) error {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, state)
	reader := bufio.NewReader(os.Stdin)
	fmt.Print(enterMenu)
	defer fmt.Print(leaveMenu)
	var screen menuScreen
	offset := 0
	for {
		w, h, _ := term.GetSize(fd)
		frame, maxOffset := renderViewBox(title, subtitle, body, l, offset, w, h)
		if offset > maxOffset {
			offset = maxOffset
		}
		if patch := screen.update(frame, w, h); patch != "" {
			fmt.Print(patch)
		}
		if reader.Buffered() == 0 {
			ready, e := inputReady(fd, 500)
			if e != nil {
				return e
			}
			if !ready {
				continue
			}
		}
		key, err := reader.ReadByte()
		if err != nil {
			return err
		}
		if key == 27 {
			if reader.Buffered() == 0 {
				ready, e := inputReady(fd, 120)
				if e != nil || !ready {
					return e
				}
			}
			prefix, e := reader.ReadByte()
			if e != nil {
				return e
			}
			if prefix != '[' && prefix != 'O' {
				continue
			}
			key, err = reader.ReadByte()
			if err != nil {
				return err
			}
			switch key {
			case 'A':
				offset = max(0, offset-1)
			case 'B':
				offset = min(maxOffset, offset+1)
			case '5':
				_, _ = reader.ReadByte()
				offset = max(0, offset-max(1, h-6))
			case '6':
				_, _ = reader.ReadByte()
				offset = min(maxOffset, offset+max(1, h-6))
			case 'H':
				offset = 0
			case 'F':
				offset = maxOffset
			}
			continue
		}
		switch key {
		case 3, 4, 'q', 'Q', '\r', '\n':
			return nil
		case 'k', 'K':
			offset = max(0, offset-1)
		case 'j', 'J', ' ':
			offset = min(maxOffset, offset+1)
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
		if item.confirm {
			ok, err := confirmBox(item.title, t("Proceed with this action?", "确认执行此操作？"), l)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
		}
		r := bufio.NewReader(os.Stdin)
		if err := item.run(); errors.Is(err, errCancelled) {
			continue
		} else if err != nil {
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
