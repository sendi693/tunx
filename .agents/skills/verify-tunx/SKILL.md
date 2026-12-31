---
name: verify-tunx
description: "Verify tunx CLI, Web Console (tunx ui), and subscription HTTP server end-to-end against an isolated disposable ~/.tunx directory. Use when proving UI, API, CLI, or subscription behavior."
---

# Verify tunx

`tunx` is a Go CLI and embedded Web Console for multi-protocol proxy nodes and client subscriptions.

## Surface and isolation

- **CLI (`tunx`)**: `version`, `status [--qr]`, `up`, `down`, `restart`, `renew`, `scan-sni`, `backup`, `completion`, `ui`, and `serve-sub`.
- **Web Console (`tunx ui`)**: HTTP server (`127.0.0.1:18081` default; override with `--listen`), `tunx_ui_token` HttpOnly cookie auth, JSON APIs (`/api/state`, `/api/apply`, `/api/action`, `/api/qr`, `/api/scan-sni`), and HTML UI (`tunx Web Console`).
- **Subscription server (`tunx serve-sub`)**: Serves `/<sub-id>/` profiles without directory listings.
- **Platform boundary**: Full core deployment (`tunx up` / `Save & Apply`) requires Linux (`amd64`/`arm64`) with network access. On Windows or offline sandboxes, `tunx ui`, `tunx status`, `tunx version`, `tunx serve-sub`, QR rendering, and API validation run locally, while `deployConfig` is unverified.
- **Isolation**: Set both `HOME` and `USERPROFILE` to `<work>/home`, and pass `--listen 127.0.0.1:<free_port>`.

## Launch

1. Build `tunx`:
   ```powershell
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o <work>/tunx.exe ./cmd/tunx
   ```
   (Omit `.exe` on Linux/macOS.)
2. Seed fixtures when testing links, QR codes, or subscriptions without `tunx up`:
   ```powershell
   uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py seed --work <work>
   ```
3. Launch `tunx ui`:
   ```powershell
   uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py launch --work <work>
   ```
   Wait for `<work>/home/.tunx/ui-login-*.txt` and `GET /` HTTP `200`. On Windows sandboxes, run `launch -> doctor -> drive -> cleanup` in one command, or start `tunx ui` outside the sandbox (`BypassSandbox: true`) for browser subagents.

## Doctor

```powershell
uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py doctor --work <work>
```

Doctor checks that the recorded PID is alive, unauthenticated `/api/state` returns `401`, `/?token=<token>` sets the `tunx_ui_token` cookie, and authenticated `/api/state` returns `services`, `config`, `links`, and `subs`.

## Drive

### Browser handles (`tunx Web Console`)

- Heading: `h1` (`tunx Web Console`)
- Service pills: `#svc-xray`, `#svc-singbox`, `#svc-hysteria2`, `#svc-snell`, `#svc-naive`, `#svc-cloudflared`, `#svc-sub`
- Top buttons: `Refresh`, `Restart`, `Stop`
- Protocol inputs: `input[data-proto="<key>"]`, `input[data-port="<key>"]`
- Settings: `#reality_sni`, `#warp`, `#sub_enabled`, `#sub_port`, `#hy2_jump_ports`, `#hy2_obfs`, `#name_prefix`, `#ip_export`, `#vless_enc`, `#snell_mode`, `#snell_dns_ip_preference`
- Submit and status: `#apply-btn` (`Save & Apply`), `#scan-btn` (`Scan /24`), `#msg` (`msg ok` / `msg err`)
- Links and QR: `#links-list`, `#subs-list`, `#qr-modal.open`, `#qr-title`, `#qr-svg svg`, `Close`

### Scripted harness (`tunx_verify.py`)

Invoke with `uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py <cmd>`:
- `build --work <work>`
- `seed --work <work> [--sub-port 0]`
- `launch --work <work> [--port 0]`
- `doctor --work <work>`
- `drive-web-state --work <work> --evidence <dir>`
- `drive-cli-status --work <work> --evidence <dir>`
- `drive-sub-server --work <work> --evidence <dir>`
- `cleanup --work <work>`

## Evidence

Store proof artifacts outside `<work>`. Capture both the action and resulting state/side effects. Report Linux-only deploy failures on Windows as platform boundaries rather than weakening checks.

## Cleanup

Run after every verification run (including failures) to kill recorded PIDs and delete `<work>` while preserving `<evidence>`:

```powershell
uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py cleanup --work <work>
```
