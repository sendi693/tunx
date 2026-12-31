# CLI status & version

CLI status & version lets a user check the `tunx` build version, inspect managed service states, and view node links from the terminal.

## Sub-features

- `cli-version` prints `tunx <version>` and exits `0`.
- `cli-status` prints `=== Service Status ===` for all managed cores (`xray`, `sing-box`, `hysteria2`, `snell`, `naive`, `cloudflared`, `sub-server`) and handles missing or seeded `jh.txt`.

## How to get to it (user POV)

- Run `tunx version` in a terminal.
- Run `tunx status` (or `tunx status --qr`) in a terminal.

## Driving it with tunx_verify.py

Preconditions:

- `tunx` is built in `<work>`.
- `HOME` and `USERPROFILE` point to `<work>/home`.

- **Run CLI checks.** Run `uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py drive-cli-status --work <work> --evidence <evidence>/cli-status`.
- **Verify outputs.** Inspect `<evidence>/cli-status/cli-status.json`:
  - `tunx version` exits `0` and stdout starts with `tunx `.
  - `tunx status` exits `0` and stdout contains `=== Service Status ===`.

## Gotchas

- When stdout is piped (non-interactive), `tunx status` intentionally hides node links and prints `Node links hidden. Run tunx status in a terminal to view them.` even when `jh.txt` exists. Use a PTY if testing interactive link/QR output.
- Always set both `HOME` and `USERPROFILE` to `<work>/home` so `tunx status` does not read the user's real `~/.tunx`.
