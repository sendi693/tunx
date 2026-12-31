# AGENTS.md

Rules for agents changing protocol, configuration, or subscription code in `tunx`.

## Protocol rules

1. **Use official docs, not local state.** Verify protocol fields, transports, defaults, and credential formats against upstream core docs before editing. Treat files in `~/.tunx` and generated configs as outputs, not specifications.
2. **Keep layers distinct.** Separate proxy protocols, transports (`raw`, `websocket`, `grpc`, `httpupgrade`, `xhttp`), and transport security (`none`, `tls`, `reality`). Only combine them where the core's compatibility matrix allows it.
3. **Match server and client.** Keep negotiated settings aligned across server config, share links, and subscription profiles (transport, TLS or REALITY, ALPN, Snell `mode`, Hysteria2 obfs, TUIC UDP mode).
4. **Validate with real cores.** Prefer `xray run -test`, `sing-box check`, and `hysteria server check` over JSON shape assertions alone.
5. **Protect secrets.** Never log, commit, or embed UUIDs, passwords, PSKs, REALITY private keys, TLS private keys, or subscription URLs in public artifacts. Export only public keys and public certificate chains to clients.
6. **Never downgrade security silently.** Do not disable certificate verification (`insecure=1`, `skip-cert-verify`), encryption, or authentication to make a client connect. Pin the leaf or CA certificate when self-signed.

## Official sources

- Xray-core: https://xtls.github.io/en/config/transport.html and https://github.com/XTLS/REALITY/blob/main/README.en.md
- sing-box: https://sing-box.sagernet.org/en/docs/configuration/
- Hysteria 2: https://hysteria.network/docs/developers/Protocol and https://hy2.io/docs/developers/URI-Scheme
- TUIC v5: https://github.com/tuic-protocol/tuic/blob/master/SPEC.md
- AnyTLS: https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
- Shadowsocks SIP022: https://shadowsocks.org/doc/sip022.html
- ShadowTLS v3: https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-v3-en.md
- NaiveProxy: https://github.com/klzgrad/naiveproxy
- Snell v6: https://kb.nssurge.com/surge-knowledge-base/zh/guidelines/snell
