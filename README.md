# tunx

A minimalist Go CLI for deploying and managing multi-protocol proxy nodes (`Xray-core`, `Sing-box`, `Hysteria2`, `Snell v6`, `Caddy NaiveProxy`, and `Cloudflared`) on Linux (`amd64` / `arm64`, root or non-root).

---

## 1. Quick Start

### Option A: Interactive Setup

```bash
tunx init
```

Follow the prompts to choose protocols, ports, Reality SNI (enter `auto` to scan your local `/24` subnet for a clean TLS 1.3 + `h2` neighbor domain), and whether to enable the built-in HTTP subscription server.

### Option B: One-Line Flag Deployment

```bash
# Deploy VLESS-Reality (auto-scanned SNI) + Hysteria2 + Subscription server
tunx up --vless-reality 443 --sni auto --hy2 8443 --sub 18080
```

### Option C: Build from Source

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tunx ./cmd/tunx
./tunx up --vless-reality 443 --sni auto --hy2 8443 --sub 18080
```

### Option D: Bootstrapper Script

```bash
TUNX_REPO="sendi693/tunx" vlpt=443 hypt=8443 sub=y bash tunx.sh
```

> All configs, keys, core binaries, and subscription files are stored in `~/.tunx/`.

---

## 2. Common Commands

| Command | Description |
| :--- | :--- |
| `tunx init` | Interactive configuration wizard (`~/.tunx/tunx.json`) |
| `tunx up [flags]` | Apply config/flags, validate, and start services |
| `tunx status [--qr]` | Show running services, node links, subscription URLs, and optional QR codes |
| `tunx restart` | Restart all deployed services |
| `tunx down` | Stop all running services (keep configs) |
| `tunx scan-sni` | Scan local `/24` subnet for Reality SNI candidates (TLS 1.3 + `h2`, non-CDN) |
| `tunx ui [--listen addr]` | Start built-in Web Console (default `127.0.0.1:18081`; use via `ssh -L 18081:127.0.0.1:18081`) |
| `tunx upgrade [core]` | Upgrade `xray`, `sing-box`, `hysteria2`, `snell`, `caddy`, or `cloudflared` (installed cores if omitted) |
| `tunx uninstall [--yes]` | Stop services and remove `~/.tunx` |
| `tunx completion <bash\|zsh\|fish\|install>` | Generate or install shell Tab completion |
| `tunx version` | Print CLI version |

---

## 3. `tunx up` Flags

| Flag | Example | Description |
| :--- | :--- | :--- |
| `--vless-reality` | `--vless-reality 443` | VLESS-TCP-Reality (Vision + VLESS Encryption) |
| `--vless-xhttp-reality` | `--vless-xhttp-reality 2053` | VLESS-XHTTP-Reality |
| `--vless-xhttp` | `--vless-xhttp 2082` | VLESS-XHTTP (for Argo / CDN) |
| `--vless-ws` | `--vless-ws 2086` | VLESS-WS (for Argo / CDN) |
| `--vless-ws-tls` | `--vless-ws-tls 2096` | VLESS-WS-TLS |
| `--vless-grpc-reality` | `--vless-grpc-reality 2083` | VLESS-gRPC-Reality |
| `--vless-httpupgrade` | `--vless-httpupgrade 2087` | VLESS-HTTPUpgrade (for Argo / CDN) |
| `--trojan-reality` | `--trojan-reality 2052` | Trojan-TCP-Reality |
| `--vmess-ws` | `--vmess-ws 2095` | VMess-WS |
| `--vmess-ws-tls` | `--vmess-ws-tls 2097` | VMess-WS-TLS |
| `--trojan` | `--trojan 7443` | Trojan-TCP-TLS |
| `--hy2` | `--hy2 8443` | Hysteria2 |
| `--tuic` | `--tuic 9443` | TUIC v5 |
| `--anytls` | `--anytls 10443` | AnyTLS |
| `--any-reality` | `--any-reality 11443` | Any-Reality |
| `--naive` | `--naive 11444` | NaiveProxy (standalone Caddy forwardproxy) |
| `--shadowtls` | `--shadowtls 12442` | ShadowTLS v3 + Shadowsocks-2022 |
| `--ss2022` | `--ss2022 12443` | Shadowsocks-2022 (`2022-blake3-aes-128-gcm`) |
| `--socks5` | `--socks5 1080` | SOCKS5 |
| `--mixed` | `--mixed 1081` | Mixed (SOCKS5 + HTTP) |
| `--http` | `--http 8080` | HTTP(S) proxy |
| `--snell` | `--snell 6160` | Snell v6 (`snell-server` v6.0.0) |
| `--snell-mode` | `--snell-mode default` | Snell v6 transport mode (`default`, `unshaped`, `unsafe-raw`) |
| `--snell-dns-ip-pref` | `--snell-dns-ip-pref default` | Snell v6 DNS IP preference (`default`, `prefer-ipv4`, `prefer-ipv6`, `ipv4-only`, `ipv6-only`) |
| `--sni` | `--sni auto` | Reality SNI domain, or `auto` to scan `/24` neighbors |
| `--tls-cert` | `--tls-cert /etc/letsencrypt/live/example.com/fullchain.pem` | Custom PEM TLS certificate chain for TLS-based protocols (or `off` to use the self-signed certificate) |
| `--tls-key` | `--tls-key /etc/letsencrypt/live/example.com/privkey.pem` | Custom PEM TLS private key matching `--tls-cert` (or `off` to use the self-signed certificate) |
| `--sub` / `--sub-off` | `--sub 18080` | Enable/disable built-in HTTP subscription server |
| `--hy2-ports` | `--hy2-ports "20000:30000"` | Hysteria2 port hopping range (enabled by default as `20000:30000` with `60s` hop interval; pass `off` to disable) |
| `--hy2-obfs` | `--hy2-obfs auto` | Enable Hysteria2 Salamander UDP obfuscation (`auto` generates and persists an independent random secret; custom passwords are kept verbatim) |
| `--hy2-block-private` | `--hy2-block-private=false` | Reject private/CGNAT/link-local destinations in Hysteria2 (default enabled for new deployments; legacy configs preserve their stored setting) |
| `--block-private` | `--block-private=false` | Reject private/CGNAT/link-local destinations in Xray and sing-box server routing (default enabled for new deployments; legacy configs preserve their stored setting) |
| `--warp` | `--warp s4x6` | WARP routing policy (`s`/`x`/`4`/`6` combinations; auto-registers free WARP if credentials omitted) |
| `--argo` | `--argo vless-ws` | Start Cloudflare Argo tunnel (`vless-ws`, `vmess-ws`, `vless-xhttp`, or `off`) and export 443 TLS nodes |
| `--argo-domain` / `--argo-token` | `--argo-domain ws.example.com` | Fixed Cloudflare Tunnel domain & token (omit token for automatic quick tunnel) |
| `--argo-udp` | `--argo-udp` | Use QUIC transport for `cloudflared` |
| `--cfip` | `--cfip "104.16.1.1,visa.com"` | Cloudflare preferred IPs/hosts for exported Argo nodes (or `off`) |
| `--vless-enc` / `--no-vless-enc` | `--vless-enc` | Toggle Xray VLESS Encryption (off by default for client compatibility) |
| `--qr` | `--qr` | Print terminal QR codes for generated node links |
| `--name` | `--name us-la` | Node name prefix |
| `--ip` | `--ip 4` | Force exported IP stack (`4` or `6`) |

---

## 4. Reality SNI Auto-Scan

To avoid using popular CDN/big-tech domains (such as Apple, Microsoft, or Cloudflare) as your Reality `dest`/`serverNames`:

```bash
# List top candidates in your VPS's /24 subnet
tunx scan-sni

# Automatically pick the lowest-latency valid neighbor and deploy
tunx up --sni auto
```

---

## 5. Subscription Endpoints

When `--sub <port>` is enabled, `tunx status` prints five subscription URLs:

- `/<sub-id>/sub` — Base64 links (`v2rayN` / `v2rayNG` / `Shadowrocket`)
- `/<sub-id>/sr` — Shadowrocket filtered Base64 links
- `/<sub-id>/clash.yaml` — Clash / Mihomo YAML profile
- `/<sub-id>/singbox.json` — Sing-box JSON TUN profile for the official apps
- `/<sub-id>/singbox-proxy.json` — Sing-box JSON mixed-listener profile for system-proxy or self-managed TUN setups

The Clash / Mihomo profile uses `MetaCubeX/meta-rules-dat` binary `.mrs` rule sets (`geosite/cn.mrs`, `geosite/apple-cn.mrs`, `geosite/icloud.mrs`, `geoip/private.mrs`, and `geoip/cn.mrs`) via jsDelivr, refreshed every 24 hours, for domestic DNS and `DIRECT` routing before `MATCH,PROXY`.

Both Sing-box profiles share the same outbounds, DNS and routing rules. They use `MetaCubeX/meta-rules-dat` sing-format `.srs` rule sets via jsDelivr (`geosite-cn`, `geosite-apple-cn`, `geosite-icloud`, `geosite-category-ads-all`, `geosite-google`, `geosite-telegram`, `geosite-openai`, `geosite-anthropic`, `geoip-cn`, and `geoip-private`), downloaded through the proxy HTTP client with a persistent cache. Routing keeps the explicit Apple/iCloud/Douyin/DeepSeek and AI domain lists, rejects ad domains, proxies Google/Telegram/AI services and Telegram processes, and sends `.cn` and domestic rule sets direct before the proxy fallback. DNS mirrors the split and sends `.cn`, Apple/iCloud, and domestic rule sets to the domestic DoH resolver.

`singbox.json` contains only a `tun` inbound with `auto_route` and `strict_route` so the official sing-box apps on Android, Apple platforms and Desktop capture system traffic; Desktop clients need permission to create the TUN device. `singbox-proxy.json` contains only the mixed listener on `127.0.0.1:2080` for system-proxy setups or clients that manage their own TUN. Both use sing-box 1.14 configuration fields, so the client core must be 1.14.0 or newer.

---

## 6. Recommended Clients

| Platform | Clients |
| :--- | :--- |
| **Windows** | `v2rayN` / `Clash Verge Rev` / `Mihomo Party` / `sing-box` |
| **Android** | `v2rayNG` / `sing-box` / `Clash Meta` |
| **iOS** | `Shadowrocket` / `sing-box` |

---

## 7. Shell Completion

Enable Tab completion for subcommands, protocol flags, and enum values (`bash`, `zsh`, `fish`):

```bash
# Permanent installation for Bash (writes ~/.tunx/completion.bash and hooks ~/.bashrc)
tunx completion install bash
source ~/.bashrc
```

Or enable it temporarily in the current Bash session:

```bash
source <(tunx completion bash)
```

For `zsh` or `fish`, replace `bash` with `zsh` or `fish` (or run `tunx completion install` to auto-detect `$SHELL`).

## Certificate renewal

Run `tunx up` once after upgrading to register the `tunx-renew` service and capture the deployed certificate. It checks on startup, then every 5 minutes for external certificates or every 24 hours for tunx-managed certificates. Root installations use systemd or OpenRC when available. Detached installations, including non-root deployments, need `tunx restart` after a reboot. Use `tunx renew` for an immediate check, `tunx up --auto-renew=false` to disable the background service, or `tunx up --auto-renew=true` to re-enable it. `tunx down` stops the worker. The last background check is recorded in `~/.tunx/renewal.log`. Keep `renewal.json` and backups private because they contain subscription credentials.

**Existing Certbot or acme.sh deployments.** Keep `tls_cert` and `tls_key` set to stable paths, such as the full chain and private key under Certbot's `live` directory. Leave renewal enabled in your external tool. tunx follows symlinks, checks the key pair and leaf validity, and compares a SHA-256 digest of the ordered certificate chain. It never requests or replaces those external files. When the chain changes, tunx restarts running TLS consumers and refreshes local subscriptions. A mismatched pair or failed activation leaves the last successful fingerprint in place for retry. If the selected server name changes intentionally, verify the new identity and run `tunx up` again. Refresh client subscriptions after rotation.

Self-signed certificates rotate when 14 days or less remain. Manual `--tls-cert` and `--tls-key` files remain externally managed. During scheduled renewal tunx stages the new subscription files, replaces the certificate and key, and restarts running TLS consumers. Connections may briefly drop. If activation reports failure tunx restores the previous files and retries the affected services. Refresh clients after rotation, especially profiles that embed the certificate or a pin. Local file regeneration cannot update offline clients.

For public certificates install Certbot on the server and use a domain you control. Review the [Let's Encrypt subscriber agreement](https://letsencrypt.org/repository/) before using the agreement flag. The following example opts into ACME for an existing TLS deployment.

```bash
tunx up --acme-domain node.example.org --acme-email admin@example.org --acme-agree-tos
```

Point DNS at the server and allow inbound TCP 80. Standalone HTTP-01 requires a free port 80 and permission to bind it. For an existing HTTP server or non-root setup add `--acme-webroot /var/www/site` and ensure that user can write challenge files served at `/.well-known/acme-challenge/`. Certbot decides when to renew using its own renewal window. Its account, working files and logs live under `~/.tunx/acme/`. Use `--tls-cert off --tls-key off` when switching from manual files. Use `tunx up --acme-domain off` to return to self-signed certificates. ACME issuance sends the domain and account details to the CA.

## NaiveProxy

Before starting services, `tunx up` checks the TLS name selected for Naive subscriptions even when subscription serving is disabled. It warns on stderr when the certificate expires within 14 days. After replacing the certificate and key, run `tunx renew` for immediate synchronization or wait for the background check, then refresh client subscriptions. Naive usernames and passwords have surrounding whitespace removed consistently on the server and in exported profiles.

To test authentication locally, set `TUNX_CADDY_BIN` to the absolute path of a Naive-capable Caddy binary and run `go test -v -count=1 ./internal/sub -run '^TestNaiveLoopback$'`. The test uses a temporary loopback HTTPS origin, checks valid, incorrect and missing credentials, then repeats the valid request. Set `TUNX_NAIVE_BIN` to a Cronet-enabled sing-box binary to also test the generated client profile.

Enable Naive with `tunx up --naive 11444`. The server runs as `tunx-naive` using the official Caddy forwardproxy build (`~/.tunx/caddy` and `~/.tunx/naive.caddyfile`) and does not use sing-box unless the sing-box WARP policy is enabled. By default it serves a placeholder cover site from `~/.tunx/naive-www`; replace that directory with your own static site. The Sing-box profiles include the TLS server name, the public leaf certificate and UDP over TCP. Use a [Naive-capable sing-box build](https://sing-box.sagernet.org/configuration/outbound/naive/) with Cronet. Refresh the subscription after certificate renewal. Import profiles only from a trusted source.

Run `tunx up` once after updating so an existing sing-box Naive listener is migrated to the standalone `tunx-naive` service. A `tunx restart` alone reuses the previous generated configuration.

By default tunx generates a self-signed certificate under `~/.tunx` and embeds its public leaf certificate in the Sing-box profiles. For production, pass a certificate chain and private key with `--tls-cert` and `--tls-key` (or set `tls_cert` and `tls_key` in `~/.tunx/tunx.json` or the environment). The certificate must be currently valid and cover the selected server name. A wildcard certificate needs `--sni` set to a concrete host it covers. `--tls-cert off --tls-key off` returns to the generated self-signed certificate.

The Base64 subscription (`sub`) uses `naive+https://` for v2rayN. The Shadowrocket subscription (`sr`) uses `http2://` with `peer` and `uot=1`. These links do not embed a trust anchor. For self-signed deployments, verify and trust the public certificate separately if supported, or use a publicly trusted certificate matching the server name. Clash/Mihomo profiles omit Naive.

Use `tunx upgrade caddy` or `tunx rollback caddy`, followed by `tunx restart`, to maintain the server. The official `klzgrad/forwardproxy` release currently provides `linux/amd64` builds. On other architectures, set `TUNX_CADDY_URL` to a `.tar.xz` archive containing `caddy` and `TUNX_CADDY_SHA256` to its SHA-256; the binary must contain the Naive `http.forwardproxy` module. When `--warp s` is enabled, tunx starts sing-box only as an authenticated loopback SOCKS5 WARP bridge and configures Caddy to use it as its upstream.

## Standalone Hysteria 2

Run `tunx up` once after updating to migrate existing Hysteria2 listeners from sing-box. A restart alone reuses the previous configuration. Check `tunx status` after migration. The `--hy2` flag, credentials, certificate paths, port hopping settings and subscription formats are unchanged.

The official [Hysteria 2 core](https://github.com/HyNetworks/hysteria) runs as `tunx-hy2` with `~/.tunx/hy2.yaml` and BBR. Use `tunx upgrade hysteria2` or `tunx rollback hysteria2`, followed by `tunx restart`. Custom binary mirrors can set `TUNX_HYSTERIA2_URL` and `TUNX_HYSTERIA2_SHA256`.

The server uses the [upstream QUIC flow-control example](https://v2.hysteria.network/zh/docs/advanced/Performance/) with 26,843,545 bytes per stream and 67,108,864 bytes per connection for both initial and maximum credit. System socket buffers and client profiles are unchanged.

Use `tunx up --hy2-realtime` to opt into Linux round-robin scheduling at priority 99. This can delay other services. Use `tunx up --hy2-realtime=false` to restore normal scheduling. Systemd sets the scheduling policy on the service. OpenRC and detached launches use `chrt` when permitted.

A standalone HY2 deployment needs no sing-box unless the sing-box WARP policy is enabled. In that case, an authenticated loopback SOCKS5 listener connects HY2 to the existing WARP routing policy. Port hopping still requires working UDP redirection. Use `--hy2-ports off` on hosts without it.

For the official client and a self-signed certificate, configure `tls.ca` with a trusted copy of the public certificate in addition to the pin. Never distribute the private key.

## Security defaults

- Clash/Mihomo listens on loopback by default. Refresh your profile after upgrading.
- TLS subscriptions require a valid local certificate for certificate-based nodes. Share links no longer request disabled certificate verification. For self-signed deployments, use a profile with a certificate pin or configure trust explicitly in your client. Some link formats cannot carry pins.
- Redirected CLI output omits node links and QR codes. View them in a terminal with `tunx status --qr` or read the private summary in ~/.tunx/jh.txt. Protect terminal recordings and backups as credentials.
- When Web UI output is redirected, the log gives the path to a private login file. The file is removed on normal shutdown and excluded from backups.
