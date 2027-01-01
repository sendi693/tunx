package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"tunx/internal/config"
	"tunx/internal/core"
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
		items = append(items, menuItem{t("Apply saved configuration and start", "应用已保存的配置并启动"), true, apply})
	}
	items = append(items,
		menuItem{t("Node links and subscriptions", "节点链接与订阅"), false, func() error { showStatus(false, l); return nil }},
		menuItem{t("Show QR codes and links", "查看二维码和链接"), false, func() error { showStatus(true, l); return nil }},
		menuItem{t("Restart services", "重启服务"), true, runRestart},
		menuItem{t("Stop services", "停止服务"), true, runDown},
		menuItem{t("Back up deployment", "备份部署"), false, func() error { return runBackup("") }},
		menuItem{t("Upgrade installed cores", "升级已安装的内核"), true, func() error { return runUpgrade(nil) }},
		menuItem{"Language / 语言  ·  " + t("English → 中文", "中文 → English"), false, nil},
	)
	if !fresh {
		items = append(items, menuItem{t("Manage nodes", "节点管理"), false, func() error { return editNodes(root, l) }})
	}
	return items
}

func overview(dir string, l language, fc *config.FileConfig, err error) string {
	var b strings.Builder
	t := l.pick
	fmt.Fprintf(&b, "  tunx  /  %s    %s\n\n", t("Dashboard", "管理面板"), version)
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintln(&b, t("  No saved configuration", "  暂无已保存的配置"))
	case err != nil:
		fmt.Fprintln(&b, t("  Cannot read configuration", "  无法读取配置"))
	default:
		var nodes []string
		for name, port := range fc.Protocols {
			if port > 0 {
				nodes = append(nodes, fmt.Sprintf("%s :%d", name, port))
			}
		}
		sort.Strings(nodes)
		fmt.Fprintln(&b, "  "+t("Configured", "已配置")+"  "+strings.Join(nodes, "  ·  "))
	}
	statuses := core.ServiceStatuses(dir)
	var running []string
	for _, svc := range core.ManagedServiceDescriptors(dir) {
		if statuses[svc.Key] {
			running = append(running, svc.Label)
		}
	}
	if len(running) == 0 {
		running = []string{t("None", "无")}
	}
	fmt.Fprintln(&b, "  "+t("Running", "运行中")+"  "+strings.Join(running, ", "))
	return b.String()
}

const (
	menuCancel = -1
	menuReview = -2
)

// A multi-select result in the second range indicates E (edit port).
// Restore cooked mode before handing control to an action or prompt.
func choose(header string, items []menuItem, l language, pos int, multi bool) (int, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return -1, err
	}
	defer term.Restore(fd, state)
	reader := bufio.NewReader(os.Stdin)
	_, rows, _ := term.GetSize(fd)
	limit := max(4, rows-9)
	for {
		var b strings.Builder
		b.WriteString("\033[2J\033[H" + header + "\n")
		start := max(0, min(pos-limit/2, len(items)-limit))
		for i := start; i < min(start+limit, len(items)); i++ {
			item := items[i]
			mark := " "
			if i == pos {
				mark = "›"
			}
			if multi {
				fmt.Fprintf(&b, " %s %s\n", mark, item.title)
			} else {
				fmt.Fprintf(&b, " %s %d  %s\n", mark, i+1, item.title)
			}
		}
		if multi {
			fmt.Fprintf(&b, "\n  %d/%d  ", pos+1, len(items))
			b.WriteString(l.pick("↑↓ Move  Space Toggle  E Port  Enter Review  Q Cancel", "↑↓ 移动  空格 勾选  E 端口  回车 预览  Q 取消"))
		} else {
			b.WriteString(l.pick("\n  ↑↓ Move   Enter Select   L Language   Q Quit", "\n  ↑↓ 移动   回车 选择   L 语言   Q 退出"))
		}
		fmt.Print(strings.ReplaceAll(b.String(), "\n", "\r\n"))
		key, err := reader.ReadByte()
		if err != nil {
			return -1, err
		}
		if key == 27 {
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
			if key >= '1' && int(key-'1') < len(items) {
				return int(key - '1'), nil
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
		i, err := choose(overview(dir, l, fc, loadErr), items, l, 0, false)
		fmt.Print("\033[2J\033[H")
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
	}
}
