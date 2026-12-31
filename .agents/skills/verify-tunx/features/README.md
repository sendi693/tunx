# tunx verification map

This directory is the maintained source for verifying the user-facing behavior of `tunx`. Read this index before driving the app, then follow the matching feature file.

## Baseline preconditions

- Build `tunx` from the current checkout into a disposable `<work>` directory.
- Isolate state by setting both `HOME=<work>/home` and `USERPROFILE=<work>/home` so `~/.tunx` never touches the user's real deployment.
- Launch `tunx ui --listen 127.0.0.1:<free_port>` and extract the login URL from `<work>/home/.tunx/ui-login-*.txt`.
- Run `uv run python .agents/skills/verify-tunx/scripts/tunx_verify.py doctor --work <work>` and require `Doctor OK`.
- Never drive an instance or port that was not started by this verification run.

## Driving conventions

- Start every recipe from an isolated `<work>` directory.
- Prefer stable DOM IDs, `data-proto`/`data-port` attributes, HTTP routes, and CLI flags over coordinates or CSS layout.
- Treat every command as literal.
- Store all proof artifacts outside `<work>` so `cleanup` never deletes them.

## Proof and skip reporting

- Capture both the user action and the resulting state/side effects.
- Web Console proof includes the authenticated response or browser ARIA snapshot + screenshot.
- CLI proof includes the exact command, stdout, stderr, and exit code.
- Report an unreachable path (such as Linux-only core binary deployment on Windows) with the exact attempted command and unmet precondition. Do not mark a skipped path as verified.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by four H2 sections in order:

1. `Sub-features`
2. `How to get to it (user POV)`
3. `Driving it with <harness>` (starting with `Preconditions:`)
4. `Gotchas`

## Features

- [Web Console state & QR](./web-console-state.md) covers token cookie login, service status pills, node links, subscription URLs, and QR SVG rendering.
- [Web Console configuration](./web-console-config.md) covers editing protocols, Reality SNI, subscription settings, validation errors, and `Save & Apply`.
- [CLI status & version](./cli-status-and-version.md) covers `tunx version`, `tunx status`, and `tunx status --qr` in an isolated home directory.
- [Subscription HTTP server](./subscription-server.md) covers `tunx serve-sub` serving subscription profiles without directory listings.
