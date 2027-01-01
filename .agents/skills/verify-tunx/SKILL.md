---
name: verify-tunx
description: Verify tunx CLI, stdio MCP server (tunx mcp), and subscription HTTP server end-to-end against an isolated disposable ~/.tunx directory. Use when proving MCP, CLI, or subscription behavior.
file_names:
    - features/README.md
    - features/cli-status-and-version.md
    - features/subscription-server.md
    - scripts/tunx_verify.py
---
# Verify tunx

`tunx` is a Go CLI, stdio MCP server, and subscription HTTP server for multi-protocol proxy nodes.

## Surface and isolation

- **CLI (`tunx`)**: `version`, `status [--qr]`, `up`, `down`, `restart`, `renew`, `scan-sni`, `backup`, `completion`, `mcp`, and `serve-sub`.
- **MCP (`tunx mcp`)**: JSON-RPC 2.0 over stdio (`tunx_status`, `tunx_apply`, `tunx_restart`, `tunx_stop`, `tunx_scan_sni`, `tunx_renew`).
- **Subscription server (`tunx serve-sub`)**: Serves `/<sub-id>/` profiles without directory listings.
- **Isolation**: Set both `HOME` and `USERPROFILE` to `<work>/home`.

## Scripted harness (`tunx_verify.py`)

Invoke with `python3 .agents/skills/verify-tunx/scripts/tunx_verify.py <cmd>`:
- `build --work <work>`
- `seed --work <work> [--sub-port 0]`
- `drive-mcp --work <work> --evidence <dir>`
- `drive-cli-status --work <work> --evidence <dir>`
- `drive-sub-server --work <work> --evidence <dir>`
- `cleanup --work <work>`
