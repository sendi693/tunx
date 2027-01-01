# tunx

Go CLI and Web Console for deploying multi-protocol proxy nodes (`Xray`, `sing-box`, `Hysteria2`, `Snell v6`, `Caddy NaiveProxy`, `Cloudflared`) on Linux (`amd64`/`arm64`). Runtime state lives in `~/.tunx/`.

## Quick start

Run `tunx` in a terminal to open the dashboard. Use ↑/↓ and Enter or a number to select an action, L to switch languages, and Q to quit. English is the default. The preference is saved in `~/.tunx/language`.

在终端输入 `tunx` 打开管理面板。按 L 切换中文，使用方向键和回车或数字选择操作，按 Q 退出。语言选择会自动保存。


```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunx ./cmd/tunx
tunx init
tunx up --vless-reality 443 --sni auto --sub 18080
```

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
