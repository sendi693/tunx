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

### Operations / 运维管理

| Key | Menu | CLI |
| --- | --- | --- |
| G | Service logs / 运行日志 | `tunx logs`, `tunx logs xray -f`, `tunx logs argo.log` |
| D | Diagnostics / 故障诊断 | `tunx doctor` |
| 6 | Backup and restore / 备份与恢复 | `tunx backup`, `tunx restore /path/to/deployment.tar.gz` |
| 7 | Core versions / 内核版本管理 | `tunx versions`, `tunx upgrade xray`, `tunx rollback xray` |

Logs show the last 80 lines from systemd or a local `argo.log` or `renewal.log`. Press Ctrl+C to end live mode. Detached processes may have no recorded logs. Redaction is best effort. Keep logs private. Diagnostics inspect local sockets, not port ownership or external connectivity. Version information refers to files on disk. Restart services to activate a changed binary.

Restore only trusted archives. Type `RESTORE` to confirm. A safety backup is created before replacing saved settings and supported credential files. Files absent from the archive remain in place. Binaries, generated runtime state, managed ACME certificates and external files are not imported. Use menu 1 or `tunx up` to apply the restored settings.

日志默认显示最近 80 行，实时跟踪按 Ctrl+C 退出。无 systemd 时可查看已有的本地日志。脱敏不能覆盖所有敏感内容，请勿公开原始日志。诊断只检查本机端口是否监听，不能确认进程归属或外网可达性。内核版本指磁盘上的文件，升级或回滚后需重启服务。

仅恢复可信归档，输入 `RESTORE` 确认。恢复前自动备份当前目录，随后覆盖保存的配置及支持的凭据文件。归档中缺少的文件保留原状。程序、运行状态、托管的 ACME 证书和外部文件不导入。恢复后按 1 或运行 `tunx up` 应用。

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
