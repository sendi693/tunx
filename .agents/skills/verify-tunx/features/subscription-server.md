# Subscription HTTP server

Subscription HTTP server (`tunx serve-sub`) serves generated client subscription profiles under `/<sub-id>/` over HTTP without exposing directory listings.

## Sub-features

- `sub-serve` serves `/<sub-id>/sub` and `/<sub-id>/clash.yaml` with HTTP `200` and `X-Content-Type-Options: nosniff`.
- `sub-no-dirlist` returns HTTP `404` for directory paths such as `/<sub-id>/` and `/`.

## How to get to it (user POV)

- Enable subscription serving (`tunx up --sub <port>` or Web Console `Subscription HTTP Server`), then fetch `http://<host>:<port>/<sub-id>/sub` or `clash.yaml`.

## Driving it with tunx_verify.py

Preconditions:

- `tunx` is built in `<work>` and seeded with `tunx_verify.py seed --work <work>`.
- `<work>/home/.tunx/subport.log` contains a free port and `sub/verify-sub/sub` exists.

- **Start & probe `serve-sub`.** Run `uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py drive-sub-server --work <work> --evidence <evidence>/subscription-server`.
- **Verify proof.** Inspect `<evidence>/subscription-server/sub-server.json`:
  - `sub_body` matches the seeded subscription payload.
  - `x_content_type_options` equals `nosniff`.
  - `dir_listing_status` equals `404`.

## Gotchas

- `serve-sub` is a hidden subcommand (`tunx serve-sub`) that reads `<baseDir>/subport.log` and binds `:<port>` on all interfaces. Ensure the port in `subport.log` is free before starting it.
- On Windows, `tunx serve-sub` binds a local port inside the sandbox; probe it from the same command/script that launched it.
