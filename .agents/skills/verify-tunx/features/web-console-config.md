# Web Console configuration

Web Console configuration lets a user enable protocols, set ports, choose a Reality SNI or subscription port, and apply changes via `Save & Apply` (`/api/apply`).

## Sub-features

- `config-form` populates protocol checkboxes (`input[data-proto]`), port inputs (`input[data-port]`), `#reality_sni`, `#sub_enabled`, and `#sub_port` from `/api/state`.
- `config-validation` rejects an empty protocol selection (`400` `"at least one protocol must be enabled"`).
- `config-apply` saves `tunx.json` and invokes the deploy hook when at least one protocol is enabled.

## How to get to it (user POV)

- Open `tunx Web Console`, toggle protocol checkboxes and ports, edit `Reality SNI` or `Subscription HTTP Server`, and click `Save & Apply` (`#apply-btn`).

## Driving it with tunx Web Console

Preconditions:

- `tunx ui` is running and `tunx_verify.py doctor --work <work>` reports `Doctor OK`.
- For full `Save & Apply` deployment (`deployConfig`), the host must be Linux (`amd64`/`arm64`) with network access to download proxy core binaries.

- **Validation error.** Uncheck all `input[data-proto]` checkboxes and click `#apply-btn` (`Save & Apply`). `#msg` becomes visible with class `msg err` and text `at least one protocol must be enabled`.
- **Enable protocol & save (Linux target).** Check `input[data-proto="vless_reality"]`, set `input[data-port="vless_reality"]` to `443`, set `#reality_sni` to `apple.com`, and click `#apply-btn`. `#msg` shows `Configuration saved and services deployed.` and `<work>/home/.tunx/tunx.json` is updated on disk.
- **Restart / Stop actions.** Click `Restart` or `Stop` in the top bar (which POSTs `{"action":"restart"|"stop"}` to `/api/action`) and verify `#msg` shows `Action '...' completed.`.

## Gotchas

- `POST /api/apply` and `POST /api/action` require `Content-Type: application/json` and a same-origin `Origin` or `Referer` header; cross-origin POSTs return `403`.
- On Windows or offline sandboxes, `Save & Apply` with a protocol enabled fails during `deployConfig` because Linux core deployment is unsupported on Windows. Report this platform boundary rather than weakening the check.
