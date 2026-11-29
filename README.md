# tunx

[中文](README_ZH.md) | **English**

Minimalist, zero-dependency Go CLI for deploying and managing multi-core proxy nodes (`Xray-core` + `Sing-box` + `Cloudflared`).  
Supports `linux/amd64` and `linux/arm64`, **root and non-root** execution (`systemd` / `OpenRC` / detached background process), built-in ECDSA self-signed TLS generation, built-in HTTP subscription server, and SAP BTP Cloud Foundry orchestration.

---

## Quick Start

### Build from Source (Go 1.22+)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunx ./cmd/tunx
vlpt=443 hypt=8443 sub=y ./tunx
```

### Bootstrapper (`tunx.sh`)

```bash
# If Go is installed locally, builds directly; otherwise downloads release binary via TUNX_REPO or TUNX_BIN_URL
TUNX_REPO="owner/repo" vlpt=443 hypt=8443 bash tunx.sh
```

> At least one protocol port variable must be set (leaving a port empty, e.g., `vlpt=""`, allocates a random port). Runtime configs, binaries, and persisted credentials are stored under `$HOME/.tunx/`.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| [cmd/tunx/main.go](cmd/tunx/main.go) | CLI entrypoint (`install`, `rep`, `list`, `res`, `del`, `upx`, `ups`, `upa`, `serve-sub`, `container`, `sap`) |
| [internal/config/](internal/config/) | Environment variable parsing, port/UUID/per-protocol credential persistence, 15-mode WARP matrix |
| [internal/xray/](internal/xray/) | Spec-compliant Xray-core `xr.json` builder and key manager |
| [internal/singbox/](internal/singbox/) | Spec-compliant Sing-box `sb.json` builder and key manager |
| [internal/core/](internal/core/) | Upstream binary downloader (`XTLS/Xray-core`, `SagerNet/sing-box`, `cloudflare/cloudflared`), config validator (`run -test` / `check`), TLS & daemon manager |
| [internal/sub/](internal/sub/) | Built-in `net/http` subscription file server |
| [internal/sap/](internal/sap/) | SAP BTP Cloud Foundry multi-account deploy / keepalive / delete |
| [tunx.sh](tunx.sh) | Minimal bootstrapper script |
| [.github/workflows/release.yml](.github/workflows/release.yml) | Static cross-compilation CI (`tunx-linux-amd64` / `tunx-linux-arm64`) |
| [container/Dockerfile](container/Dockerfile) | Multi-stage Docker image running `tunx container` (pure Go single-port VLESS-WS + HTTP) |
| [_worker.js](_worker.js) | Cloudflare Workers / Pages reverse-proxy snippet |

---

## Cores & Protocol Matrix

### Xray-core Protocols (`$HOME/.tunx/xr.json`)

| Variable | Protocol | Notes |
| :--- | :--- | :--- |
| `vlpt` | `Vless-tcp-reality-enc` | TCP + Reality + `xtls-rprx-vision` + VLESS Encryption |
| `xhpt` | `Vless-xhttp-reality-enc` | XHTTP + Reality + VLESS Encryption |
| `vxpt` | `Vless-xhttp-enc` | XHTTP + VLESS Encryption (Argo / origin-pull CDN) |
| `vwpt` | `Vless-ws-enc` | WebSocket + VLESS Encryption (Argo / CDN) |
| `xupt` | `Vless-xhttp-tls-UDP` | XHTTP + TLS (`h3`) |
| `xcpt` | `Vless-xhttp-tls-TCP/UDP` | XHTTP + TLS (`h2`, `http/1.1`) |

### Sing-box Protocols (`$HOME/.tunx/sb.json`)

| Variable | Protocol | Password / Auth |
| :--- | :--- | :--- |
| `vmpt` | `Vmess-ws` | `uuid` |
| `hypt` | `Hysteria2` | Independent random password (`hypt_pass` to override) |
| `tupt` | `Tuic` | `uuid` + independent random password (`tupt_pass` to override) |
| `anpt` | `AnyTLS` | Independent random password (`anpt_pass` to override) |
| `arpt` | `Any-reality` | Independent random password (`arpt_pass` to override) |
| `nvpt` | `Naiveproxy` | Independent random username/password (`nvpt_user` / `nvpt_pass`) |
| `sspt` | `Shadowsocks-2022` | Independent random 16-byte base64 key (`2022-blake3-aes-128-gcm`) |
| `sopt` | `Socks5` | Independent random username/password (`sopt_user` / `sopt_pass`) |

---

## Global, Tunnel & Mirror Environment Variables

| Variable | Purpose | Default / Notes |
| :--- | :--- | :--- |
| `uuid` | Shared UUID | Auto-generated UUIDv4 if omitted (persisted in `$HOME/.tunx/uuid`) |
| `reym` | Reality SNI / target | Defaults to `apple.com` |
| `alns` | Domain/IP TLS mode | `y` to enable |
| `hyjpt` | Hysteria2 port hopping | Space-separated ranges/ports, e.g. `"123:456 789"` |
| `cdnym` | CF-resolved domain | Used by `vmpt` / `vwpt` / `vxpt` CDN setups |
| `cfip` | Preferred CDN IP/domain | Space-separated entries |
| `ippz` | Dual-stack export filter | `4` or `6`; auto by default |
| `name` | Node name prefix | Optional |
| `sub` / `subid` / `subpt` | Subscription HTTP server | `sub=y` enables built-in HTTP server on `subpt` |
| `argo` / `agqc` / `agn` / `agk` | Cloudflared Argo tunnel | `argo=vmpt\|vwpt\|vxpt`, `agqc=y` for UDP |
| `warp` | 15-mode WARP routing matrix | `s`, `s4`, `s6`, `x`, `x4`, `x6`, `s4x4`, `s4x6`, `s6x4`, `s6x6`, `sx4`, `sx6`, `s4x`, `s6x`, `sx` |
| `warp_priv` / `warp_v6` / `warp_res` | Go CLI WARP credentials | Required with `warp`; provide the private key, IPv6 address without a prefix, and three reserved bytes (for example, `215,69,233`). |
| `TUNX_XRAY_URL` / `TUNX_SINGBOX_URL` / `TUNX_CF_URL` | Binary download overrides | Defaults to official upstream GitHub Releases |

---

## CLI Commands

| Command | Action |
| :--- | :--- |
| `tunx install` / `tunx rep` | Generate/update configs, validate via core, and start services |
| `tunx list` | Print node summary (`$HOME/.tunx/jh.txt`) |
| `tunx res` | Restart deployed services |
| `tunx upx` / `ups` / `upa` | Upgrade `xray` / `sing-box` / `cloudflared` from upstream releases |
| `tunx del` | Stop services and remove `$HOME/.tunx` |
| `tunx sap [deploy\|keepalive\|delete]` | Manage SAP BTP Cloud Foundry deployments (see [SAP.md](SAP.md)) |
| `tunx version` | Print CLI version |

---

## Client Compatibility

| Platform | Recommended Clients |
| :--- | :--- |
| **Android** | [Throne](https://github.com/throneproj/ThroneForAndroid/releases) / [v2rayNG](https://github.com/2dust/v2rayNG/releases) / [sing-box](https://github.com/SagerNet/sing-box/releases) / Clash / Mihomo |
| **Windows** | [Throne](https://github.com/throneproj/Throne/releases) / [v2rayN](https://github.com/2dust/v2rayN/releases) / [sing-box](https://github.com/SagerNet/sing-box/releases) / Clash / Mihomo |
| **iOS** | Shadowrocket / sing-box / Clash / Mihomo |
