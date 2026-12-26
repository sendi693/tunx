# tunx

Go CLI for deploying and managing multi-protocol proxy nodes (`Xray`, `sing-box`, `Hysteria2`, `Snell v6`, `Caddy NaiveProxy`, `Cloudflared`) on Linux (`amd64`/`arm64`). All data lives in `~/.tunx/`.

## Quick Start

```bash
tunx init                                        # interactive setup
tunx up --vless-reality 443 --sni auto --sub 18080
TUNX_REPO="sendi693/tunx" vlpt=443 sub=y bash tunx.sh   # bootstrap
```

Build: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunx ./cmd/tunx`

## Commands

| Command | Description |
| :--- | :--- |
| `tunx init` / `tunx up [flags]` | Configure / apply and start services |
| `tunx status [--qr]` | Show services, links, subscription URLs |
| `tunx restart` / `tunx down` | Restart / stop services |
| `tunx renew` | Immediate certificate check |
| `tunx scan-sni` | Scan `/24` for Reality SNI candidates |
| `tunx ui` | Web Console (`127.0.0.1:18081`) |
| `tunx upgrade [core]` / `tunx rollback [core]` | Manage core versions |
| `tunx uninstall [--yes]` | Stop services and remove `~/.tunx` |
| `tunx completion <shell\|install>` | Shell completion |
| `tunx version` | Print version |

## Protocols

Enable with `tunx up --<flag> <port>`, e.g. `--vless-reality 443 --hy2 8443 --naive 11444`.

`vless-reality`, `vless-xhttp-reality`, `vless-xhttp`, `vless-ws`, `vless-ws-tls`, `vless-grpc-reality`, `vless-httpupgrade`, `trojan-reality`, `trojan`, `vmess-ws`, `vmess-ws-tls`, `hy2`, `tuic`, `anytls`, `any-reality`, `naive`, `shadowtls`, `ss2022`, `socks5`, `mixed`, `http`, `snell`.

Other common flags: `--sni auto`, `--tls-cert`/`--tls-key`, `--sub`/`--sub-off`, `--warp`, `--argo`, `--block-private`, `--snell-mode`, `--hy2-ports`, `--qr`, `--name`. Run `tunx up --help` for the full list.

## Subscriptions

`--sub <port>` serves `/<sub-id>/` endpoints: `sub` (Base64), `sr` (Shadowrocket), `clash.yaml`, `singbox.json` (TUN), `singbox-proxy.json` (mixed). sing-box profiles need core 1.14+.

## Certificates

`tunx up` runs a background renewal worker; self-signed certs rotate automatically. For ACME use `--acme-domain`, `--acme-email`, `--acme-agree-tos` (optional `--acme-webroot`).

## Notes

- NaiveProxy uses Caddy (`~/.tunx/caddy`, cover site in `~/.tunx/naive-www`); Clash/Mihomo omits Naive.
- Hysteria2 uses the standalone core; port hopping needs UDP redirection (`--hy2-ports off` to disable).
- Clash/Mihomo listens on loopback; share links never disable certificate verification.
- Shell completion is installed automatically for `bash`/`zsh`/`fish` on `tunx up`, `tunx init`, and `tunx self-update`; manual: `tunx completion install`.
- Keep `~/.tunx/jh.txt` and backups private — they contain credentials.
