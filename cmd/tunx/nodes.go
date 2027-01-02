package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"tunx/internal/config"
)

func nodeLabel(spec config.ProtocolSpec) string {
	return strings.TrimSuffix(spec.Description, " port")
}

func editNodes(root *cobra.Command, l language) error {
	dir, err := config.BaseDir()
	if err != nil {
		return err
	}
	path := config.ConfigFilePath(dir)
	prev, readErr := os.ReadFile(path)
	fresh := errors.Is(readErr, os.ErrNotExist)
	if readErr != nil && !fresh {
		return readErr
	}
	cfg, err := config.InitializeFromEnv()
	if err != nil {
		return err
	}
	if !fresh {
		fc, err := config.LoadFileConfig(dir)
		if err != nil {
			return err
		}
		for name := range fc.Protocols {
			if _, ok := config.FriendlyToProtoKey[name]; !ok {
				return fmt.Errorf(l.pick("Unknown protocol %q, configuration unchanged", "未知协议 %q，配置未修改"), name)
			}
		}
		if err := config.ApplyFileConfig(cfg, fc); err != nil {
			return err
		}
	}
	before := *cfg
	before.Ports = maps.Clone(cfg.Ports)
	if len(cfg.Ports) == 0 {
		cfg.Ports[config.ProtoVLPT] = 443
		cfg.Ports[config.ProtoHYPT] = 8443
		if fresh && !cfg.SubEnabled {
			cfg.SubEnabled = true
			cfg.SubPort = 18080
		}
	}
	t := l.pick
	r := bufio.NewReader(os.Stdin)
	pos := 0
	message := ""
	specs := config.AllProtocolSpecs
	for {
		var items []menuItem
		for _, s := range specs {
			label := "[ ] " + nodeLabel(s)
			if p := cfg.Ports[s.Key]; p > 0 {
				label = fmt.Sprintf("[x] %-32s :%d", nodeLabel(s), p)
			}
			items = append(items, menuItem{title: label})
		}
		header := fmt.Sprintf("  tunx  /  %s (%d)\n  %s\n", t("Selected nodes", "已选节点"), len(cfg.Ports), message)
		pick, err := choose(header, items, l, pos, nil)

		if err != nil {
			return err
		}
		if pick == menuCancel {
			return errCancelled
		}
		message = ""
		if pick != menuReview {
			pos = pick % len(specs)
			s := specs[pos]
			if pick < len(specs) && cfg.Ports[s.Key] > 0 {
				if string(s.Key) == cfg.ArgoProto {
					message = t("This node is used by Argo", "此节点被 Argo 使用")
					continue
				}
				delete(cfg.Ports, s.Key)
				continue
			}
			def := cfg.Ports[s.Key]
			if def == 0 {
				def = before.Ports[s.Key]
			}
			port, ok := askPort(r, l, nodeLabel(s), def)
			if ok {
				cfg.Ports[s.Key] = port
			}
			continue
		}
		if len(cfg.Ports) == 0 {
			message = t("Select at least one node", "请至少选择一个节点")
			continue
		}
		if !nodeSettings(r, l, cfg) {
			continue
		}
		if err := config.ValidateConfig(cfg); err != nil {
			message = err.Error()
			continue
		}
		fmt.Print(styledPreview(nodePreview(l, &before, cfg)))
		answer := strings.ToLower(prompt(r, t("\n[D] Save and deploy  [S] Save only  [B] Back  [Enter] Cancel: ", "\n[D] 保存并部署  [S] 仅保存  [B] 返回编辑  [回车] 取消：")))
		if answer == "b" {
			continue
		}
		if answer != "s" && answer != "d" {
			return nil
		}
		now, e := os.ReadFile(path)
		if (fresh && !errors.Is(e, os.ErrNotExist)) || (!fresh && (e != nil || !bytes.Equal(prev, now))) {
			return errors.New(t("Configuration changed. Reopen the editor.", "配置已变更，请重新打开编辑器。"))
		}
		if err := persistNodes(root, cfg, prev, readErr, answer == "d", false); err != nil {
			return err
		}
		fmt.Println(t("Configuration saved.", "配置已保存。"))
		return nil
	}
}

func askPort(r *bufio.Reader, l language, label string, def int) (int, bool) {
	hint := ""
	if def > 0 {
		hint = fmt.Sprintf(" [%d]", def)
	}
	for {
		fmt.Printf("%s %s%s: ", label, l.pick("port (Q back)", "端口（Q 返回）"), hint)
		line, err := r.ReadString('\n')
		v := strings.TrimSpace(line)
		if err != nil || strings.EqualFold(v, "q") {
			return 0, false
		}
		if v == "" && def > 0 {
			return def, true
		}
		p, err := strconv.Atoi(v)
		if err == nil && p > 0 && p <= 65535 {
			return p, true
		}
		fmt.Println(l.pick("Enter a port from 1 to 65535.", "请输入 1 到 65535 之间的端口。"))
	}
}

func nodeSettings(r *bufio.Reader, l language, c *config.Config) bool {
	t := l.pick
	if c.NeedsSNI() {
		v := prompt(r, fmt.Sprintf("%s [%s]: ", t("Shared Reality/TLS SNI", "共用 Reality/TLS SNI"), c.RealitySNI))
		if strings.EqualFold(v, "auto") {
			fmt.Println(t("Enter a hostname.", "请输入主机名。"))
			return false
		}
		if v != "" {
			c.RealitySNI = v
		}
	}
	if c.Ports[config.ProtoHYPT] > 0 {
		def := config.EffectiveHY2JumpPorts(c)
		if def == "" {
			def = "off"
		}
		v := prompt(r, fmt.Sprintf("%s [%s]: ", t("Hysteria2 port hopping (off to disable)", "Hysteria2 跳跃端口（off 关闭）"), def))
		if v != "" {
			c.HYJumpPort = v
		} else {
			c.HYJumpPort = def
		}
	}
	def := "y/N"
	if c.SubEnabled {
		def = "Y/n"
	}
	v := strings.ToLower(prompt(r, fmt.Sprintf("%s [%s]: ", t("HTTP subscription", "HTTP 订阅"), def)))
	switch v {
	case "y", "yes":
		c.SubEnabled = true
	case "n", "no":
		c.SubEnabled = false
	case "":
	default:
		return false
	}
	if c.SubEnabled {
		p := c.SubPort
		if p == 0 {
			p = 18080
		}
		port, ok := askPort(r, l, t("Subscription", "订阅"), p)
		if !ok {
			return false
		}
		c.SubPort = port
	}
	return true
}

func nodePreview(l language, old, c *config.Config) string {
	var b strings.Builder
	t := l.pick
	fmt.Fprintln(&b, t("Review changes", "变更预览"))
	for _, s := range config.AllProtocolSpecs {
		a, z := old.Ports[s.Key], c.Ports[s.Key]
		name := nodeLabel(s)
		switch {
		case z == 0 && a > 0:
			fmt.Fprintf(&b, "- %s :%d\n", name, a)
		case a == 0 && z > 0:
			fmt.Fprintf(&b, "+ %s :%d\n", name, z)
		case a != z:
			fmt.Fprintf(&b, "~ %s :%d → :%d\n", name, a, z)
		case z > 0:
			fmt.Fprintf(&b, "  %s :%d\n", name, z)
		}
	}
	setting := func(name, a, z string) {
		if a == "" {
			a = t("off", "关闭")
		}
		if z == "" {
			z = t("off", "关闭")
		}
		if a == z {
			fmt.Fprintf(&b, "  %s  %s\n", name, z)
		} else {
			fmt.Fprintf(&b, "~ %s  %s → %s\n", name, a, z)
		}
	}
	if c.NeedsSNI() {
		setting("SNI", old.RealitySNI, c.RealitySNI)
	}
	if c.Ports[config.ProtoHYPT] > 0 {
		setting(t("Port hopping", "跳跃端口"), config.EffectiveHY2JumpPorts(old), config.EffectiveHY2JumpPorts(c))
	}
	sub := func(cfg *config.Config) string {
		if !cfg.SubEnabled {
			return t("off", "关闭")
		}
		return strconv.Itoa(cfg.SubPort)
	}
	setting(t("HTTP subscription", "HTTP 订阅"), sub(old), sub(c))
	return b.String()
}
