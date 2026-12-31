# Web Console state & QR

Web Console state & QR lets a user authenticate to `tunx ui`, inspect service status pills, view deployed node links and subscription URLs, and open a QR code modal for any link.

## Sub-features

- `web-auth` rejects unauthenticated `/api/state` calls (`401`) and exchanges `/?token=<token>` for an `HttpOnly` `tunx_ui_token` cookie.
- `web-state` renders service status pills (`xray`, `sing-box`, `hysteria2`, `snell`, `naive`, `cloudflared`, `sub-server`), node links, and subscription links.
- `web-qr` fetches `/api/qr?text=...` as `image/svg+xml` and displays it in `#qr-modal`.

## How to get to it (user POV)

- Open the `tunx Web Console` login URL (`http://127.0.0.1:<port>/?token=<token>`) in a browser.
- Choose `Refresh` to reload `/api/state`, or choose `QR` next to any node link or subscription item.

## Driving it with tunx_verify.py

Preconditions:

- `tunx` is built in `<work>`, seeded with `tunx_verify.py seed --work <work>`, and launched with `tunx_verify.py launch --work <work>`.
- `tunx_verify.py doctor --work <work>` reports `Doctor OK`.

- **Verify auth & state.** Run `uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py drive-web-state --work <work> --evidence <evidence>/web-console-state`. Exit code is `0`; `<evidence>/web-console-state/index.html` contains `tunx Web Console`, and `api-state.json` contains `links` with `verify-vless-reality`.
- **Verify QR rendering.** Inspect `<evidence>/web-console-state/qr.svg`. It is a valid SVG (`<svg` root) returned with `Content-Type: image/svg+xml`.
- **Optional browser check.** Open `login_url` in a browser, confirm `#links-list` shows `verify-vless-reality`, click `QR`, and confirm `#qr-modal.open` displays `#qr-svg svg` until `Close` is clicked.

## Gotchas

- `tunx ui` writes the login URL to `<work>/home/.tunx/ui-login-*.txt` when stdout is non-interactive; do not look for it in stdout.
- Unauthenticated `/api/*` requests return `401`; always visit `/?token=<token>` first so the `tunx_ui_token` cookie is set.
- Without seeded `jh.txt` (or a prior `tunx up`), `#links-list` shows `No deployed nodes yet.` and QR cannot be tested from the list.
