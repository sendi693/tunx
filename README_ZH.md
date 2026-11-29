# tunx

**中文** | [English](README.md)

极简、零外部依赖的 Go 多内核代理部署与管理工具（`Xray-core` + `Sing-box` + `Cloudflared`）。  
支持 `linux/amd64` 与 `linux/arm64`，兼容 **root / 非 root** 运行（自动适配 `systemd` / `OpenRC` / 后台守护），内置 ECDSA 自签 TLS 证书生成、内置 HTTP 订阅服务与 SAP BTP Cloud Foundry 管理。

---

## 快速开始

### 从源码编译（Go 1.22+）

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunx ./cmd/tunx
vlpt=443 hypt=8443 sub=y ./tunx
```

### 引导脚本（`tunx.sh`）

```bash
# 本地有 Go 时直接编译；否则通过 TUNX_REPO 或 TUNX_BIN_URL 下载预编译二进制
TUNX_REPO="owner/repo" vlpt=443 hypt=8443 bash tunx.sh
```

> 至少需设置一个协议端口变量（端口留空值如 `vlpt=""` 则自动分配随机端口）。运行时配置、内核与持久化凭据统一保存在 `$HOME/.tunx/` 下。

---

## 仓库结构

| 路径 | 说明 |
| :--- | :--- |
| [cmd/tunx/main.go](cmd/tunx/main.go) | CLI 主入口（`install`、`rep`、`list`、`res`、`del`、`upx`、`ups`、`upa`、`serve-sub`、`container`、`sap`） |
| [internal/config/](internal/config/) | 环境变量解析、端口/UUID/分协议独立凭据持久化、15 种 WARP 出站矩阵 |
| [internal/xray/](internal/xray/) | 符合 Xray-core 规范的 `xr.json` 生成器与密钥管理 |
| [internal/singbox/](internal/singbox/) | 符合 Sing-box 规范的 `sb.json` 生成器与密钥管理 |
| [internal/core/](internal/core/) | 上游内核下载（`XTLS/Xray-core`、`SagerNet/sing-box`、`cloudflare/cloudflared`）、配置校验（`run -test` / `check`）、TLS 与服务管理 |
| [internal/sub/](internal/sub/) | 内置 `net/http` 订阅文件服务 |
| [internal/sap/](internal/sap/) | SAP BTP Cloud Foundry 多账号部署、保活与删除 |
| [tunx.sh](tunx.sh) | 极简引导脚本 |
| [.github/workflows/release.yml](.github/workflows/release.yml) | 静态交叉编译 CI（`tunx-linux-amd64` / `tunx-linux-arm64`） |
| [container/Dockerfile](container/Dockerfile) | 多阶段构建 Docker 镜像，运行 `tunx container`（纯 Go 单端口 VLESS-WS + HTTP） |
| [_worker.js](_worker.js) | Cloudflare Workers / Pages 反代脚本 |

---

## 内核与协议矩阵

### Xray-core 协议（`$HOME/.tunx/xr.json`）

| 变量 | 协议 | 说明 |
| :--- | :--- | :--- |
| `vlpt` | `Vless-tcp-reality-enc` | TCP + Reality + `xtls-rprx-vision` + VLESS Encryption |
| `xhpt` | `Vless-xhttp-reality-enc` | XHTTP + Reality + VLESS Encryption |
| `vxpt` | `Vless-xhttp-enc` | XHTTP + VLESS Encryption（支持 Argo / 回源 CDN） |
| `vwpt` | `Vless-ws-enc` | WebSocket + VLESS Encryption（支持 Argo / CDN） |
| `xupt` | `Vless-xhttp-tls-UDP` | XHTTP + TLS (`h3`) |
| `xcpt` | `Vless-xhttp-tls-TCP/UDP` | XHTTP + TLS (`h2`, `http/1.1`) |

### Sing-box 协议（`$HOME/.tunx/sb.json`）

| 变量 | 协议 | 认证凭据 |
| :--- | :--- | :--- |
| `vmpt` | `Vmess-ws` | `uuid` |
| `hypt` | `Hysteria2` | 独立随机密码（可通过 `hypt_pass` 覆盖） |
| `tupt` | `Tuic` | `uuid` + 独立随机密码（可通过 `tupt_pass` 覆盖） |
| `anpt` | `AnyTLS` | 独立随机密码（可通过 `anpt_pass` 覆盖） |
| `arpt` | `Any-reality` | 独立随机密码（可通过 `arpt_pass` 覆盖） |
| `nvpt` | `Naiveproxy` | 独立随机用户名/密码（`nvpt_user` / `nvpt_pass`） |
| `sspt` | `Shadowsocks-2022` | 独立随机 16 字节 Base64 密钥（`2022-blake3-aes-128-gcm`） |
| `sopt` | `Socks5` | 独立随机用户名/密码（`sopt_user` / `sopt_pass`） |

---

## 全局、隧道与镜像环境变量

| 变量 | 作用 | 默认值 / 说明 |
| :--- | :--- | :--- |
| `uuid` | 通用 UUID | 留空自动生成 UUIDv4（持久化于 `$HOME/.tunx/uuid`） |
| `reym` | Reality 伪装域名 | 默认 `apple.com` |
| `alns` | 启用域名/IP 证书 TLS | `y` 开启 |
| `hyjpt` | Hysteria2 端口跳跃 | 空格分隔范围/单端口，如 `"123:456 789"` |
| `cdnym` | CF 解析 IP 的域名 | `vmpt` / `vwpt` / `vxpt` 启用 CDN 时使用 |
| `cfip` | CDN 优选 IP/域名 | 空格分隔 |
| `ippz` | 双栈导出筛选 | `4` 或 `6`，默认自动 |
| `name` | 节点名称前缀 | 可选 |
| `sub` / `subid` / `subpt` | 订阅 HTTP 服务 | `sub=y` 时在 `subpt` 启动内置 HTTP 服务 |
| `argo` / `agqc` / `agn` / `agk` | Cloudflared Argo 隧道 | `argo=vmpt\|vwpt\|vxpt`，`agqc=y` 启用 UDP |
| `warp` | 15 种 WARP 出站策略 | `s`、`s4`、`s6`、`x`、`x4`、`x6`、`s4x4`、`s4x6`、`s6x4`、`s6x6`、`sx4`、`sx6`、`s4x`、`s6x`、`sx` |
| `warp_priv` / `warp_v6` / `warp_res` | Go CLI 的 WARP 凭据 | 设置 `warp` 时必填：私钥、不带前缀的 IPv6 地址、3 个保留字节（如 `215,69,233`）。 |
| `TUNX_XRAY_URL` / `TUNX_SINGBOX_URL` / `TUNX_CF_URL` | 内核下载地址覆盖 | 默认从官方上游 GitHub Releases 拉取 |

---

## CLI 运维命令

| 命令 | 功能 |
| :--- | :--- |
| `tunx install` / `tunx rep` | 生成/更新配置、调用内核校验并启动服务 |
| `tunx list` | 查看节点汇总（`$HOME/.tunx/jh.txt`） |
| `tunx res` | 重启已部署服务 |
| `tunx upx` / `ups` / `upa` | 从上游 Release 升级 `xray` / `sing-box` / `cloudflared` |
| `tunx del` | 停止服务并清理 `$HOME/.tunx` |
| `tunx sap [deploy\|keepalive\|delete]` | 管理 SAP BTP Cloud Foundry 实例（详见 [SAP.md](SAP.md)） |
| `tunx version` | 查看当前版本 |

---

## 客户端推荐

| 平台 | 推荐客户端 |
| :--- | :--- |
| **Android** | [Throne](https://github.com/throneproj/ThroneForAndroid/releases) / [v2rayNG](https://github.com/2dust/v2rayNG/releases) / [sing-box](https://github.com/SagerNet/sing-box/releases) / Clash / Mihomo |
| **Windows** | [Throne](https://github.com/throneproj/Throne/releases) / [v2rayN](https://github.com/2dust/v2rayN/releases) / [sing-box](https://github.com/SagerNet/sing-box/releases) / Clash / Mihomo |
| **iOS** | Shadowrocket / sing-box / Clash / Mihomo |
