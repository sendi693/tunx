# tunx

Go CLI and terminal dashboard for deploying multi-protocol proxy nodes (`Xray`, `sing-box`, `Hysteria2`, `Snell v6`, `Caddy NaiveProxy`, `Cloudflared`) on Linux (`amd64`/`arm64`). Runtime state lives in `~/.tunx/`.

## Quick start

Run `tunx` in a terminal to open the dashboard. Use ↑/↓ and Enter or a number to select an action, L to switch languages, and Q to quit. English is the default. The preference is saved in `~/.tunx/language`.

在终端输入 `tunx` 打开管理面板。按 L 切换中文，使用方向键和回车或数字选择操作，按 Q 退出。语言选择会自动保存。

On Linux, the dashboard samples host CPU, memory and aggregate network rates (excluding loopback) every second. Traffic includes other applications. Use a terminal at least 79 columns wide for the side panels. Set `NO_COLOR=1` to disable colors.

Linux 面板每秒更新主机 CPU、内存和非回环网卡合计速率，包含其他程序的流量。终端宽度达到 79 列且高度足够时显示双栏。设置 `NO_COLOR=1` 可关闭颜色。

### Node editor / 节点管理

Choose **Set up nodes** on first use or **Manage nodes** (9) for an existing deployment. Interactive `tunx init` also opens the editor. Use Space to add or remove a protocol, E to edit its port, and Enter to review shared settings and changes. Each protocol has one port. Keep at least one node selected. Use **Stop services** to take everything offline.

首次使用选择**配置节点**，已有配置按 **9** 进入**节点管理**。空格添加或移除协议，E 修改端口，回车检查共享设置和变更。每种协议对应一个端口，至少保留一个节点。要全部下线，请选择**停止服务**。

| Preview / 预览 | Action / 操作 |
| --- | --- |
| D | Save and deploy / 保存并部署 |
| S | Save only, leave services running as before / 仅保存，不改变运行中的服务 |
| B | Back to editing / 返回编辑 |
| Enter | Discard changes / 放弃更改 |

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunx ./cmd/tunx
tunx init
tunx up --vless-reality 443 --sni auto --sub 18080
```

## Updating

Run `tunx self-update` to update from GitHub Releases. For v0.1.50 and earlier, use `TUNX_REPO=sendi693/tunx tunx self-update`. Verify with `tunx version`. A custom `TUNX_BIN_URL` takes priority over `TUNX_REPO`.

## Commands

| Command | Action |
| :--- | :--- |
| `tunx init` | Run the interactive setup wizard |
| `tunx up [flags]` | Apply config and start services |
| `tunx status [--qr]` | Show service status, node links, and subscription URLs |
| `tunx restart` / `tunx down` | Restart or stop services |
| `tunx renew` | Check and renew certificates |
| `tunx scan-sni` | Scan local `/24` for Reality SNI candidates |
| `tunx mcp` | Run stdio MCP server for external AI agents |
| `tunx upgrade [core]` / `tunx rollback [core]` | Upgrade or restore core binaries |
| `tunx uninstall [--yes]` | Stop services and remove `~/.tunx` |
| `tunx completion <shell\|install>` | Generate or install shell completion |
| `tunx version` | Print CLI version |

Run `tunx up --help` for protocol and tunnel flags (`vless-reality`, `hy2`, `tuic`, `anytls`, `naive`, `snell`, `--sub`, `--warp`, `--argo`, `--acme-domain`).

## Subscriptions

`--sub <port>` serves `/<sub-id>/` endpoints: `sub`, `sr`, `clash.yaml`, `singbox.json`, and `singbox-proxy.json`. `sing-box` profiles require core 1.14+.

## Notes

- Keep `~/.tunx/jh.txt` and backup archives private because they contain credentials.
- Clash/Mihomo profiles omit NaiveProxy and `any-reality`.
- Hysteria2 port hopping redirects UDP ports (`--hy2-ports off` disables it).
