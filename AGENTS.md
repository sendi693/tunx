# AGENTS.md

Guidance for AI coding agents working in this repository.

This repository deploys and manages multi-protocol proxy nodes and exports client
subscriptions for those nodes. The protocol notes below are compiled from the
**official specifications and official core documentation** listed at the bottom
of this file. They are intentionally independent of the repository's existing
config templates and generated files: treat generated configs as outputs of the
implementation, not as protocol definitions. When implementing, changing, or
reviewing protocol behavior, follow the official descriptions summarized here
and re-check the linked official documentation when version-specific behavior
matters.

---

## 1. Agent Rules for Protocol Work

1. **Official docs are the source of truth.** Before changing any protocol field,
   transport, default, or credential format, verify it against the official
   specification or the official core documentation for that protocol.
2. **Do not infer semantics from local configs.** Existing files in this repo
   (or in `~/.tunx`) may reflect compatibility workarounds or older core
   versions. Never treat them as the protocol reference.
3. **Keep layers distinct.** A proxy protocol (VLESS, Trojan, VMess, Shadowsocks,
   etc.), a transport (`raw`/TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP), and
   transport security (`none`, TLS, REALITY) are separate layers. Only combine
   them when the official compatibility matrix allows it.
4. **Match both ends.** Every negotiated setting (transport, TLS/REALITY,
   ALPN, Snell `mode`, Hysteria2 obfuscation, TUIC UDP mode, etc.) must match
   between server and client.
5. **Validate with the real core.** Where possible, validate generated
   configurations with the actual core binary (`xray run -test`, `sing-box check`,
   `hysteria server check`, etc.) rather than only unit tests or JSON structure
   assertions.
6. **Treat credentials and key material as secrets.** UUIDs, passwords, PSKs,
   REALITY private keys, TLS private keys, short IDs where appropriate, and
   subscription URLs must not be logged, committed, or embedded in public
   artifacts. Only publish the public halves (e.g. REALITY public key, certificate
   chain) to clients.
7. **No silent downgrade.** Do not disable certificate verification, encryption,
   or authentication to make a client work. Prefer teaching the client the trust
   anchor (CA/leaf certificate pin) and documenting the limitation of formats
   that cannot carry pins.

---

## 2. Protocol Reference (Official Descriptions)

### 2.1 VLESS (Xray-core)

- **Design:** Stateless, lightweight transport protocol. Contrast with VMess:
  VLESS does not depend on system clock time. Authentication uses a UUID (or a
  custom string mapped to UUIDv5; the id can be any string under 30 bytes in
  Xray).
- **Security requirement:** VLESS MUST be used with an outer transport-security
  layer (TLS or REALITY) unless the peer is a private address on a trusted link,
  or **VLESS Encryption** is enabled. With `streamSettings.security: "none"`,
  VLESS (without VLESS Encryption) and Trojan are restricted to private network
  addresses.
- **Encryption field:** `encryption` must not be empty; to disable, explicitly
  set `"none"`. VLESS Encryption is optional and off by default.
- **VLESS Encryption (Xray):** Post-quantum hybrid handshake
  `mlkem768x25519plus`. Dot-separated blocks:
  - handshake method: `mlkem768x25519plus` (must match both ends);
  - traffic appearance: `native`, `xorpub`, or `random` (must match);
  - client: `0rtt` (follow server, try session resumption) or `1rtt` (force full
    handshake); server: session-ticket lifetime such as `600s` or `100-500s`;
  - padding/delay blocks in `probability-min-max` format;
  - final block authenticates server/client (generated with `xray x25519` or
    `xray mlkem768`); recommended to generate the field with `xray vlessenc`
    instead of hand-writing it.
  - VLESS Encryption protects the VLESS payload even with `security: "none"`,
    but does not provide the normal HTTPS appearance of TLS/REALITY.
- **XTLS Vision flow:**
  - Inbound flow values: empty (standard TLS proxy) or `xtls-rprx-vision`
    (XTLS mode with inner-handshake random padding).
  - Outbound additionally supports `xtls-rprx-vision-udp443` (same as
    `xtls-rprx-vision` but does not intercept UDP/443 QUIC).
  - XTLS is available with TCP + TLS/REALITY (splice of encrypted TLS 1.3 data
    at the kernel level on Linux when possible) and with VLESS Encryption
    (transport-independent; splice attempted on TCP).
- **Fallbacks:** VLESS inbound supports `fallbacks` (only for TCP + TLS). If the
  first packet after TLS decryption is shorter than 18 bytes, has an invalid
  protocol version, or fails authentication, traffic is forwarded to `dest`.
  `fallbacks` matching supports `name` (SNI), `alpn` (negotiated ALPN), `path`
  (HTTP path, must start with `/`), `dest`, and `xver` (PROXY protocol).
  When fallback entries exist, inbound TLS must set `"alpn":["http/1.1"]`.
  For non-TCP+TLS transports, remove `fallbacks` entirely.

#### Transports (Xray-core)

Transport is configured by `streamSettings.method` (default `raw`) and
`streamSettings.security` (`none` | `tls` | `reality`).

- **RAW (TCP):** default method. Works with `none`, `tls`, `reality`.
- **WebSocket (`websocket`, `wsSettings`):** standard WebSocket transport; can
  be reverse-proxied by Nginx or routed by a VLESS fallback path. Official docs
  recommend migrating to XHTTP to avoid the `ALPN is http/1.1` fingerprint.
  Supports `none` / `tls`, **not** `reality`.
- **gRPC (`grpc`, `grpcSettings`):** HTTP/2-based; requires HTTP/2-capable
  reverse proxy and `h2` first in TLS ALPN. Normal mode path is
  `/${serviceName}/Tun`; Multi mode is `/${serviceName}/TunMulti`. gRPC cannot
  specify `Host` separately (use proxy address domain or `serverName`), does not
  support fallback, and is at risk of active probing. Supports `none` / `tls` /
  `reality`.
- **HTTPUpgrade (`httpupgrade`, `httpupgradeSettings`):** HTTP/1.1 upgrade
  similar to WebSocket but simpler; intended to be used with a security layer
  such as TLS. Official docs recommend XHTTP over HTTPUpgrade. Supports
  `none` / `tls`, **not** `reality`.
- **XHTTP (`xhttp`, `xhttpSettings`):** current recommended HTTP-based
  transport for VLESS; works with `none`, `tls`, and `reality`. Modes include
  `auto`, `packet-up`, `stream-up`, `stream-one` (when using
  `downloadSettings` for a separate downstream, `stream-one` cannot be used;
  use `stream-up`). Official examples show XHTTP/3 (HTTP/3) and XHTTP over
  HTTP/2 reverse proxies such as Nginx.
- **mKCP:** supported with `none` / `tls`, not `reality`. UDP-native.
- **Hysteria transport in Xray:** requires TLS, not available with `none` or
  `reality`.
- **MASQUE transport in Xray:** requires TLS, not available with `none` or
  `reality`.

Compatibility summary (from official Xray transport table):

| Transport | `none` | `tls` | `reality` |
| --- | --- | --- | --- |
| `raw` | yes | yes | yes |
| `xhttp` | yes | yes | yes |
| `grpc` | yes | yes | yes |
| `websocket` | yes | yes | no |
| `httpupgrade` | yes | yes | no |
| `mkcp` | yes | yes | no |
| `hysteria` | no | required | no |
| `masque` | no | required | no |

### 2.2 REALITY (XTLS/REALITY)

- **What it is:** A modified form of TLS that borrows the appearance and
  handshake characteristics of a target site (e.g. a real HTTPS site) as
  camouflage. It only modifies TLS and is intended to be broadly compatible with
  TLS combinations; it is **not** a standalone proxy protocol.
- **Transport restriction:** REALITY can only be combined with `raw`, `xhttp`,
  and `grpc`. It cannot be used with `websocket`, `httpupgrade`, or `mkcp`.
  Official guidance: enable REALITY together with a suitable XTLS Vision flow
  for performance and traffic-shape compatibility.
- **Unauthenticated traffic:** In Xray, non-REALITY / failed-authentication
  traffic is transparently forwarded to the target. If the target is behind a
  CDN such as Cloudflare, this can make the server act as a port-forwarder.
  Consider filtering SNI in front, or configuring rate limits
  (`limitFallbackUpload` / `limitFallbackDownload`).
- **Server-side fields (Xray `realitySettings`):**
  - `target` (alias `dest`; required): target site address, same format as
    VLESS fallback `dest`. Presence of this field distinguishes server config
    from client config — never set it on the client.
  - `serverNames` (required): list of accepted SNI values; no `*` wildcards.
    May contain `""` to accept no-SNI ClientHello.
  - `privateKey` (required): X25519 private key generated by `xray x25519`.
  - `shortIds` (required): list of accepted short IDs; empty string allows empty
    client `shortId`.
  - Optional: `xver`, `minClientVer`, `maxClientVer`, `maxTimeDiff` (ms),
    `limitFallbackUpload` / `limitFallbackDownload`.
  - `mldsa65Seed` (server only, optional): ML-DSA-65 private key generated by
    `xray mldsa65` for an extra post-quantum signature on the temporary
    certificate. When enabled, the target certificate must be larger than
    3500 bytes, and the target should support X25519MLKEM768 for full
    post-quantum security.
- **Client-side fields (Xray `realitySettings`):**
  - `serverName` (required): one of server `serverNames`. If set to an IP
    address, Xray sends a ClientHello with no SNI extension (server
    `serverNames` must include `""`).
  - `fingerprint` (required): uTLS fingerprint. Must support MLKEM; only
    `chrome`, `firefox`, and `safari` are guaranteed.
  - `password` (required; legacy name `publicKey`): the public key
    corresponding to the server private key, generated by
    `xray x25519 -i "<server-privateKey>"`. Treated as a client-side secret.
  - `shortId`: one of server `shortIds`; hex string, up to 16 chars, must have
    even length (short values are right-padded with zeros, e.g. `aa1234` ->
    `aa12340000000000`).
  - `mldsa65Verify` (optional): public key for verifying `mldsa65Seed`
    signatures (1952-byte decoded value).
  - `spiderX` (optional, default `/`): initial crawler path/params; recommended
    to differ per client.
- **sing-box REALITY:** Configured under `tls.reality`:
  - Server: `enabled: true`, `handshake.server` + `handshake.server_port`
    (required), `private_key` (required; generated by
    `sing-box generate reality-keypair`), `short_id` array (hex, 0–8 bytes /
    up to 16 hex chars; `""` allowed), optional `max_time_difference`.
  - Client: `enabled: true`, `public_key` (required), `short_id` (required),
    with TLS `server_name` set to the camouflage hostname and typically
    `utls.enabled: true` with a fingerprint.
- **Client compatibility notes:** Mihomo supports REALITY for VMess, VLESS, and
  Trojan, and officially does **not** support AnyTLS+REALITY. sing-box supports
  REALITY on AnyTLS because REALITY is part of its TLS layer, which is the basis
  of the Any-Reality combination; clients that do not support that combination
  will reject or fail such profiles.

### 2.3 Trojan

- **Official protocol:** A real TLS handshake first; after success all traffic
  is protected by TLS, otherwise the server behaves like an ordinary HTTPS
  server. The client then sends:
  `hex(SHA224(password)) + CRLF + Trojan Request + CRLF + Payload`.
- **Trojan Request:** SOCKS5-like header: `CMD` (`CONNECT 0x01` or
  `UDP ASSOCIATE 0x03`), `ATYP` (`IPv4 0x01`, domain `0x03`, IPv6 `0x04`),
  `DST.ADDR`, `DST.PORT`.
- **UDP:** Each UDP packet is `ATYP + DST.ADDR + DST.PORT + Length + CRLF +
  Payload`.
- **Fallback / anti-detection:** Invalid credentials or non-Trojan traffic are
  forwarded to a preset endpoint (default `127.0.0.1:80`). In Xray, Trojan
  fallback triggers when the first packet is shorter than 58 bytes, the 57th
  byte is not `\r`, or authentication fails.
- **Security:** Must be used with TLS (or REALITY in Xray) except on trusted
  private links. Trojan has authentication only; confidentiality comes from TLS.
- **Xray config:** Inbound `clients` (`password`, `email`, `level`) and
  `fallbacks`. Outbound flat settings: `address`, `port`, `password`, optional
  `email`, `level`. Xray warns that plain Trojan without flow/features is
  deprecated in favor of VLESS with Flow & Seed, but remains supported.

### 2.4 VMess (Xray-core)

- **Design:** Encrypted transport protocol bridging Xray clients and servers;
  current version 1. Stateless; client and server exchange asynchronous
  (different) request/response formats. **Depends on system time:** auth uses
  UTC time within ±30 seconds.
- **Authentication:** 16-byte `HMAC-MD5(UUID, time)` authentication info;
  command portion encrypted with AES-128-CFB using
  `MD5(UUID + "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
- **Data encryption options:** `AES-128-CFB`, no encryption, `AES-128-GCM`,
  `ChaCha20-Poly1305`. Modern clients use AEAD (`alterId: 0`).
- **Configuration (sing-box/Mihomo/Xray compatibility):**
  - Required: server, server port, `uuid`.
  - `alter_id` / `alterId`: `0` selects AEAD; `1` selects legacy protocol;
    values > 1 are treated as 1.
  - Security/cipher values seen across official docs: `auto`, `none`, `zero`,
    `aes-128-gcm`, `chacha20-poly1305` (legacy `aes-128-ctr`).
  - `packet_encoding`: empty (disabled), `packetaddr` (v2ray 5+), `xudp`
    (Xray).
  - `global_padding` and `authenticated_length` are protocol parameters.
  - Transport (`network`): TCP, WebSocket (`ws`), HTTP/2 (`http`/`h2`), gRPC,
    mKCP, etc.; TLS and REALITY supported for VMess in Xray/Mihomo.
- **VMess share link:** Common format is `vmess://` followed by Base64 of a JSON
  object (`add`, `port`, `id`, `ps`, `scy`, `aid`, `net`, `tls`, `sni`, `fp`,
  `path`, `host`, `type`, `alpn`). XTLS/libXray also supports a URI-style
  `vmess://id@host:port?...` form; when generating links, declare which form is
  produced and keep parameters consistent with the target client.

### 2.5 Shadowsocks 2022 (SIP022)

- **Specification:** Official Shadowsocks SIP022 defines AEAD-2022 ciphers.
  Required methods:
  - `2022-blake3-aes-128-gcm`: 16-byte key, 16-byte salt.
  - `2022-blake3-aes-256-gcm`: 32-byte key, 32-byte salt.
  - sing-box additionally supports `2022-blake3-chacha20-poly1305` (32-byte key).
- **Key format:** PSK is base64-encoded of exactly the key length (sing-box:
  `sing-box generate rand --base64 <Key Length>`).
- **Cryptography:** Subkey derivation uses BLAKE3 key-derivation mode:
  `session_subkey = blake3::derive_key("shadowsocks 2022 session subkey", key + salt)`.
  Replaces the obsolete HKDF-SHA1 of earlier editions. Stream chunks use AEAD
  with a 12-byte little-endian counter nonce; max payload chunk 0xFFFF bytes.
- **Headers and replay protection:** TCP request/response streams start with
  random salt and standalone header chunks (fixed/variable-length headers with
  timestamp, padding up to 900 bytes, address) to resist replay attacks.
  UDP uses a separate header with 8-byte session ID + 8-byte big-endian packet
  ID, and AEAD-encrypted body; servers must not reuse client session IDs.
- **Recommendation (sing-box):** Only AEAD 2022 ciphers over TCP **with
  multiplexing** are recommended; multiplexing is strongly advised because
  sending UDP separately is vulnerable to passive detection.
- **Share link:** SIP002 `ss://` URI with method/password and host:port;
  legacy format is Base64 of `method:password@host:port`. Password in the plain
  form is not URL-encoded per the legacy spec, while SIP002 uses standard URI
  encoding plus (optionally) plugin parameters.
- **Multi-user / relay:** sing-box supports multi-user mode (`users[]` with
  user passwords) and relay mode (`destinations[]`) in Shadowsocks 2022.

### 2.6 ShadowTLS v3

- **Design:** A TCP flow proxy that wraps proxy traffic inside a genuine TLS
  handshake with a real handshake server and then switches to a custom
  authenticated framing layer. Goals: resist traffic-signature detection, active
  probing, and traffic hijacking; be weakly aware of TLS internals; remain a
  simple TCP flow proxy.
- **Handshake:** Client performs TLS with the handshake server using a custom
  SessionID derived from authentication material; after handshake, data is
  framed with HMACs derived from `ServerRandom` and the pre-shared key
  (`HMAC_ServerRandomC` client->server, `HMAC_ServerRandomS` server->client).
  Unauthenticated traffic fails validation and is handled as bad record MAC or
  falls back to the real site depending on mode.
- **Strict mode and TLS version:** V3 protocol supports only TLS 1.3 handshake
  servers in strict mode. Non-strict mode permits TLS 1.2 for compatibility.
- **sing-box fields:** Inbound: `version: 3`, `users[]` (`name`, `password`),
  `handshake` (`server`, `server_port`), optional
  `handshake_for_server_name`, `strict_mode`, `wildcard_sni`
  (`off` | `authed` | `all`). Outbound: `server`, `server_port`, `version: 3`,
  `password` (v2 only), `tls`.
- **Common deployment:** ShadowTLS v3 is commonly paired with Shadowsocks 2022
  (or another proxy protocol inside the ShadowTLS tunnel), since ShadowTLS
  itself only provides transport disguise and TCP flow framing, not proxy
  authentication/routing for arbitrary traffic beyond the tunneled proxy.

### 2.7 Hysteria 2

- **Official protocol:** A TCP & UDP proxy based on QUIC (RFC 9000) with the
  Unreliable Datagram Extension (RFC 9221). All multibyte numbers are big
  endian; varints follow QUIC.
- **HTTP/3 masquerading:** The server MUST implement an HTTP/3 server (RFC 9114)
  so unauthenticated third parties and active probers see normal HTTP/3
  behavior. A real client sends an HTTP/3 request:
  `:method: POST`, `:path: /auth`, `:host: hysteria`, `Hysteria-Auth`,
  `Hysteria-CC-RX`, and `Hysteria-Padding`. Servers should host real content or
  reverse-proxy a site to avoid prober detection patterns.
- **Proxy requests:** Each TCP connection uses a new QUIC bidirectional stream
  carrying a `TCPRequest` message (`0x401`, address length, address string,
  padding length, random padding). UDP uses the QUIC datagram path.
- **Congestion control:** Supports client-declared tx/rx rates via
  `Hysteria-CC-RX` and Hysteria's "Brutal" congestion control; if 0 is sent,
  the server uses a congestion algorithm such as BBR/CUBIC; `auto` lets the
  client use its own congestion algorithm. Official config supports
  `congestion.type: bbr` with `bbrProfile` (`standard` / `conservative` /
  `aggressive` in implementations such as sing-box/Mihomo).
- **Obfuscation:**
  - **Salamander:** Each QUIC packet is `[8-byte random salt][payload]`; hash is
    `BLAKE2b-256(key + salt)` (32 bytes), XORed over the payload.
  - **Gecko** (experimental, added in Hysteria 2.9.2): builds on Salamander and
    fragments QUIC handshake packets into randomly sized/padded chunks
    (defaults 512–1200 bytes, max 2048).
  - Enabling obfuscation makes the server incompatible with standard QUIC and
    it no longer works as a valid HTTP/3 server.
- **Port hopping:** Client multi-port address formats:
  `host:1234,5678,9012`, `host:20000-50000`, or combinations. Server listens on
  a range (`listen: :20000-50000`) or uses iptables/nftables REDIRECT. Client
  hop control: fixed `hopInterval` (default 30s, minimum 5s) or random
  `minHopInterval` / `maxHopInterval`; cannot use both.
- **TLS:** Required. Client options include `sni`, `insecure`, `pinSHA256`
  (certificate pin), custom CA, client certificates (mTLS), and ECH. Never
  distribute private keys. Self-signed certificates require configuring
  `tls.ca` with a trusted copy of the public certificate and/or the pin.
- **URI scheme:** `hysteria2://[auth@]hostname[:port]/?[key=value]...#name`
  (scheme `hysteria2` or `hy2`). Auth in userinfo (percent-encoded; `username:password`
  for userpass auth). Query params: `obfs` (`salamander`/`gecko`),
  `obfs-password`, `sni`, `insecure` (`1`/`0`), `pinSHA256`, `ech`. Fragment
  is display name only. Port supports multi-port syntax.
- **Official core config (YAML):** server `listen`, `tls`, `auth`
  (`password` / `userpass` / `http` / `command`), `obfs`, `bandwidth`,
  `quic` windows (`initStreamReceiveWindow`, `maxStreamReceiveWindow`,
  `initConnReceiveWindow`, `maxConnReceiveWindow`), `congestion`. Client
  `server` can be `host:port` or a `hysteria2://` URI; `transport.udp.hopInterval`.

### 2.8 TUIC v5

- **Official specification (`tuic-protocol/tuic` SPEC.md):** Current protocol
  version `0x05`. Designed mainly for QUIC; multiplexed TLS-encrypted stream.
  All fields big endian unless noted.
- **Commands:** `Authenticate (0x00)`, `Connect (0x01)`, `Packet (0x02)` UDP,
  `Dissociate (0x03)`, `Heartbeat (0x04)`. Header is
  `VER (1) | TYPE (1) | OPT (variable)`.
- **Authentication:** Client UUID (16 bytes) + 32-byte TOKEN derived using TLS
  Keying Material Exporter (RFC 5705) with `label = client UUID` and
  `context = raw password`. Password is not sent directly.
- **Address:** `TYPE` (`0xff` none, `0x00` domain, `0x01` IPv4, `0x02` IPv6),
  address bytes, 2-byte port. UDP `Packet` adds `ASSOC_ID` (2), `PKT_ID` (2),
  `FRAG_TOTAL` (1), `FRAG_ID` (1), `SIZE` (2) and supports fragmentation.
- **UDP modes:** `native` (QUIC datagrams, preserves UDP lossy semantics) and
  `quic` (lossless UDP relay over QUIC streams, extra overhead). sing-box also
  offers `udp_over_stream` (UDP-over-TCP protocol extension; requires matching
  server; conflicts with `udp_relay_mode`).
- **TLS/QUIC:** TLS is required; congestion control `cubic` (default),
  `new_reno`, or `bbr`; heartbeat 10s default; `zero_rtt_handshake` is
  discouraged because of replay attacks; `disable_sni`, `alpn` (commonly `h3`),
  `skip-cert-verify`, certificate pinning (`fingerprint` / `pinSHA256` in some
  clients).
- **Versions:** Different protocol versions are not guaranteed compatible. v5
  uses `uuid` + `password`; v4 used `token` (Mihomo docs).
- **sing-box config:** `type: "tuic"`, required `server`, `server_port`, `uuid`,
  `password`, `tls`; optional `congestion_control`, `udp_relay_mode`,
  `zero_rtt_handshake`, `heartbeat`, `network`, QUIC fields.
- **Share link:** `tuic://` URI format exists for clients; fields commonly
  include UUID in userinfo, password, and query params such as `congestion_control`,
  `udp_relay_mode`, `alpn`, `sni`, `allow_insecure`, `disable_sni`,
  `udp_over_stream`, `zero_rtt_handshake`, `heartbeat`. Keep generated links
  consistent with the official/reference client parser.

### 2.9 AnyTLS / Any-Reality

- **Official design (anytls/anytls-go):** A proxy protocol intended to mitigate
  the "TLS in TLS" nested-handshake fingerprint. Features: flexible packet
  splitting and padding scheme, session reuse to reduce latency, and simple
  configuration. `anytls-go` is the reference implementation, not a
  feature-complete production client.
- **Protocol flow:**
  - TLS first; after TLS handshake the client sends
    `sha256(password) (32 bytes) + padding0 length (big-endian uint16) +
    padding0`.
  - On auth success the server enters a session loop; on failure it closes the
    connection or falls back to an HTTP service.
  - Session frame:
    `command (uint8) + streamId (big-endian uint32) + data length (big-endian
    uint16) + data`.
  - Commands: `cmdWaste=0`, `cmdSYN=1`, `cmdPSH=2`, `cmdFIN=3`, `cmdSettings=4`,
    `cmdAlert=5`, `cmdUpdatePaddingScheme=6`; v2 adds `cmdSYNACK=7`,
    `cmdHeartRequest=8`, `cmdHeartResponse=9`, `cmdServerSettings=10`.
  - Client must send `cmdSettings` immediately on each new session; server must
    reject a session if `cmdSYN` arrives before `cmdSettings`.
  - Reuse rules: prefer the highest-`Seq` idle session; create a new session
    only when none is idle; sessions are multiplexed as
    `TCP Proxy -> Stream -> Session -> TLS -> TCP`. Periodically close idle
    sessions (reference defaults: check every ~30s, close after ~60s idle).
  - Padding scheme: `stop=8`, `0=30-30`, `1=100-400`,
    `2=400-500,c,500-1000,c,...`, etc. Server can update the scheme via
    `cmdUpdatePaddingScheme`; `c` means stop padding if no user data remains.
  - Proxy: TCP streams start with a SOCKS5-style address (RFC 1928 section 5);
    UDP uses sing-box **UDP-over-TCP v2**, proxied to
    `sp.v2.udp-over-tcp.arpa`.
  - Protocol version 2 (reference v0.0.8+): `cmdSYNACK` reports outbound
    connection status, active heartbeat commands detect and recover stuck
    tunnels; only enabled when both sides support v2.
- **sing-box fields:** Inbound: `users[]` (`name`, `password`),
  `padding_scheme[]` (default `["stop=8","0=30-30","1=100-400","2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000","3=9-9,500-1000","4=500-1000","5=500-1000","6=500-1000","7=500-1000"]`),
  `tls`. Outbound: `server`, `server_port`, `password`,
  `idle_session_check_interval` (30s), `idle_session_timeout` (30s),
  `min_idle_session` (0), `client_metadata`, `tls`.
- **URI:** `anytls://[auth@]hostname[:port]/?params#fragment`. Auth is
  percent-encoded password in userinfo; default port 443; query params `sni`
  and `insecure` (`1`/`0`); fragment is URL-encoded display name. When `sni` is
  an IP address, client must not send SNI. Extra params are implementation
  extensions and should not be assumed portable.
- **Any-Reality:** AnyTLS can be combined with REALITY when the TLS
  implementation supports it (sing-box configures REALITY under `tls.reality`
  with `handshake.server/server_port`, `private_key`, `short_id`,
  `max_time_difference` on the server, and `public_key`, `short_id` on the
  client). Mihomo officially does not support AnyTLS+REALITY and states it will
  not support it in the future; recommend ECH, ShadowTLS, ResTLS, or JLS for SNI
  hiding in Mihomo instead.

### 2.10 NaiveProxy (klzgrad/naiveproxy + Caddy forwardproxy)

- **Official design:** NaiveProxy uses Chromium's network stack to make proxy
  traffic look like regular Chrome browser traffic to a standard frontend
  server. Frontend can be any reverse proxy that routes HTTP/2 traffic by HTTP
  authorization headers to prevent active probing (Caddy with forwardproxy, or
  HAProxy). Naive proxy works as a forward proxy plus a packet-length padding
  layer. Caddy's Naive fork (`klzgrad/forwardproxy`) adds the Naive padding
  layer.
- **Traffic camouflage:** Built on standard HTTPS (HTTP/2 CONNECT, optionally
  HTTP/3/QUIC) with Chrome-like TLS and HTTP/2 behavior; padding/fragmentation
  mitigates length-based traffic analysis. Users should keep the Naive client
  version current so signatures match Chrome. Self-signed certificates change
  traffic behavior significantly and should not be used in production.
- **Server (Caddy forwardproxy Naive fork):**
  - Build with
    `xcaddy build --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@naive`
    or use the official prebuilt release containing the `http.forwardproxy`
    module.
  - Official Caddyfile layout: global option
    `order forward_proxy before file_server`; site address must start with
    `:443` (e.g. `:443, example.com`) for proxy requests of all origins; use
    `tls` for certificate configuration.
  - Example:
    ```caddyfile
    {
      order forward_proxy before file_server
    }
    :443, example.com {
      tls me@example.com
      encode
      forward_proxy {
        basic_auth user pass
        hide_ip
        hide_via
        probe_resistance
      }
      file_server {
        root /var/www/html
      }
    }
    ```
  - `basic_auth` protects the proxy; `hide_ip`, `hide_via`, and
    `probe_resistance` reduce proxy-detectability. `probe_resistance` makes the
    proxy mimic a generic web server instead of returning proxy auth errors.
    `file_server` can serve a decoy/cover site.
- **Client:** `naive` config JSON:
  ```json
  {
    "listen": "socks://127.0.0.1:1080",
    "proxy": "https://user:pass@example.com"
  }
  ```
  `--listen` supports `socks`, `http`, `redir`; `--proxy` supports HTTP, HTTPS,
  and QUIC proxy chains.
- **sing-box Naive outbound:** `type: "naive"`, required `server`, `server_port`,
  `tls`; `username`, `password`, `quic` (use QUIC instead of HTTP/2),
  `udp_over_tcp`, `extra_headers`, `insecure_concurrency`,
  `stream_receive_window`, `quic_congestion_control`. Outbound is only
  available on Apple platforms, Android, Windows, and certain Linux builds; on
  Linux it requires `libcronet.so`, on Windows `libcronet.dll` in the
  binary/`PATH` directory. Only `server_name`, `certificate`,
  `certificate_path`, and `ech` TLS fields are supported.
- **Share formats:** `naive+https://` links (v2rayN) and Shadowrocket
  `http2://` links (with `peer` and `uot=1`). These links do not embed a CA; for
  self-signed deployments clients must be configured to trust or pin the public
  certificate. Clash/Mihomo profiles commonly omit Naive.

### 2.11 Snell v6 (Surge)

- **Official description:** Snell is a lean encrypted proxy protocol developed
  by Surge, emphasizing extreme performance, UDP-over-TCP relay, a single
  dependency-free binary, a setup wizard, and accurate remote error reporting.
- **Snell v6 highlights (official release notes / Surge blog):**
  - **PSK-derived deployment-level protocol diversity:** Generates a unique
    protocol profile per deployment from the PSK (42 characteristic parameters
    and 13 categories of padding/traffic-shaping strategies). Clients and
    servers automatically derive the profile from the PSK; different PSKs
    produce different traffic characteristics, reducing reliance on a single
    protocol fingerprint. No manual tuning or negotiation; no version byte on
    the wire.
  - **QUIC Proxy Mode removed** in v6.
  - **Network stack controls:** New `dns-ip-preference` with values `default`,
    `prefer-ipv4`, `prefer-ipv6`, `ipv4-only`, `ipv6-only`. `listen` supports
    multiple comma-separated addresses (e.g. `0.0.0.0:7177,[::]:7177`).
  - **Transport modes (`mode`):** must match between client and server:
    - `default`: PSK-derived traffic shaping + AES-128-GCM encryption.
    - `unshaped`: AES-128-GCM only, no shaping (~10% higher throughput; similar
      to Snell v3, looks like plain AEAD).
    - `unsafe-raw`: no encryption and no obfuscation, cleartext forwarding;
      use only on trusted intranets or inside another encrypted tunnel.
  - **PSK length:** sing-box documents a Snell v6 PSK requirement of 12–255
    bytes; OpenSnell documents 16–255 bytes. Always follow the official
    `snell-server` binary's validation and keep it consistent with the client.
  - **Obfuscation removed:** v6 ignores legacy `obfs`/`obfs-host` settings
    (v1–v3: `http` or `tls`; v4/v5: `http` only).
  - **Protocol stack:** TCP plus UDP-over-TCP (v3+); v1/v2 have no UDP. Snell v4
    and v5 share the same TCP wire protocol; v6 adds the PSK-derived outer
    layer while retaining the same inner request/response semantics and crypto
    (Argon2id-derived key, AES-128-GCM, same framing/address encoding).
- **sing-box Snell:** `type: "snell"`, `version: 6`, required `server`,
  `server_port`, `psk`; optional `userkey` (multi-user), `reuse` (v4+ CONNECT
  reuse), `network` (`tcp`/`udp`), `mode` (v6 only). Inbound supports `users[]`
  (`name`, `userkey`) for multi-user mode. sing-box intentionally does not
  implement Snell v5 QUIC proxy mode.
- **Mihomo/Clash:** proxy type `snell` with `psk`, optional `version`, `obfs`.
  Version 6 support depends on core version; keep `mode` consistent with the
  server.
- **No standard share link:** Snell is typically delivered as client config
  fields (`snell`, server, port, `psk=...`, `version=6`, `mode=...`) rather
  than a URI; sing-box and Surge profiles carry it directly.

### 2.12 SOCKS5, HTTP, and Mixed Proxies

- **SOCKS5 (RFC 1928):**
  - Version identification / method negotiation: client sends methods
    (`0x00` no auth, `0x02` username/password per RFC 1929, etc.); server picks
    one or replies `0xFF`.
  - Request format: `VER (0x05) | CMD | RSV (0x00) | ATYP | DST.ADDR | DST.PORT`.
    `CMD`: `CONNECT 0x01`, `BIND 0x02`, `UDP ASSOCIATE 0x03`. `ATYP`: IPv4
    `0x01`, domain `0x03`, IPv6 `0x04`.
  - UDP ASSOCIATE establishes a relay; SOCKS UDP headers use the same address
    types.
  - Non-authenticated SOCKS should only listen on loopback/private interfaces;
    never expose an open proxy directly to the internet.
- **HTTP proxy (RFC 9110):** `CONNECT host:port HTTP/1.1` requests a TCP tunnel;
  any 2xx response switches to tunnel mode and blindly relays bytes. HTTP proxy
  authentication uses `Proxy-Authorization: Basic ...` (or other schemes).
  HTTPS proxies wrap the proxy connection itself in TLS. Plain HTTP requests
  (non-CONNECT) are forwarded by the proxy with absolute-form request targets.
  Proxies supporting CONNECT should restrict allowed ports/targets to avoid
  abuse (e.g. SMTP relay).
- **Mixed inbound:** sing-box and Mihomo expose a `mixed` inbound/port that
  auto-detects SOCKS5 and HTTP on the same listener. In sing-box:
  `type: "mixed"`, optional `users[]` (`username`, `password`), `udp` behavior
  depending on fields. Never expose unauthenticated mixed/HTTP/SOCKS inbounds to
  the public internet; Mihomo docs explicitly warn against doing so.

---

## 3. Core Implementations and Their Roles

- **Xray-core:** VLESS (including XTLS Vision and VLESS Encryption), REALITY,
  Trojan, VMess, Shadowsocks, transports (RAW, XHTTP, WebSocket, gRPC,
  HTTPUpgrade, mKCP), SOCKS/HTTP inbounds. Config style: JSON with
  `inbounds`/`outbounds`/`streamSettings`; test with `xray run -test -c <config>`.
- **sing-box:** Unified JSON config (`log`, `dns`, `inbounds`, `outbounds`,
  `route`, `experimental`). Supports VLESS, VMess, Trojan, Shadowsocks (incl.
  2022), Hysteria2, TUIC, AnyTLS, Snell, ShadowTLS, Naive outbound, SOCKS/HTTP/
  Mixed, TUN. Test with `sing-box check -c <config>`; key generation via
  `sing-box generate reality-keypair`, `sing-box generate uuid`,
  `sing-box generate rand --base64 <len>`. Schema:
  `https://sing-box.sagernet.org/schema.json`.
- **Official Hysteria 2 (`HyNetworks/hysteria`):** YAML config; `hysteria server`
  / client; supports QUIC flow-control windows, BBR/Brutal congestion, Salamander
  and Gecko obfuscation, port hopping, ECH, userpass/http/command auth.
- **Snell (`snell-server`, official Surge binary):** INI-style
  `snell-server.conf` under `[snell-server]` with `listen`, `psk`, v6 `mode`,
  `dns-ip-preference`, optional UDP/DNS/egress settings. Client configuration is
  carried directly in clients (Surge, sing-box, Mihomo) rather than share links.
- **Caddy + Naive forwardproxy (`klzgrad/forwardproxy`):** Caddy binary built
  with the Naive `http.forwardproxy` module; `forward_proxy` handler with
  `basic_auth`, `hide_ip`, `hide_via`, `probe_resistance`, optional cover
  `file_server`. Required for production NaiveProxy deployments.
- **Cloudflare `cloudflared`:** Lightweight daemon creating outbound-only
  post-quantum-encrypted tunnels to Cloudflare's global network; maps public
  hostnames to local services without opening inbound ports or exposing a public
  origin IP. Each tunnel maintains four long-lived connections to two Cloudflare
  data centers; tunnel is identified by a UUID; supports HTTP/HTTPS, TCP, SSH,
  RDP, etc. Commonly used to expose a local proxy transport (e.g. WebSocket/
  XHTTP listener on loopback) behind a CDN edge over port 443.
- **Cloudflare WARP:** Client that encrypts device traffic to Cloudflare using
  WireGuard or MASQUE. Modes include DNS only, Traffic and DNS, Traffic only,
  and Local proxy (HTTPS/SOCKS5). In proxy nodes, WARP is used as an upstream
  egress policy (e.g. WireGuard outbound or a local SOCKS bridge) rather than as
  a server protocol.

---

## 4. Subscription and Share-Link Formats (Official Semantics)

- **Raw share links:** newline-separated URI schemes:
  - `vless://uuid@host:port?security=tls|reality|none&type=tcp|ws|grpc|httpupgrade|xhttp&...#name`
    (plus `sni`, `fp`, `pbk`, `sid`, `flow`, `path`, `host`, `serviceName`,
    `alpn`, `encryption`, etc.).
  - `trojan://password@host:port?...#name` (security defaults to TLS).
  - `vmess://` Base64 JSON (see §2.4) or URI-style links depending on client.
  - `ss://` SIP002 (Base64 `method:password` userinfo or percent-encoded).
  - `hysteria2://` / `hy2://` (see §2.7).
  - `tuic://` (UUID userinfo, password in query or userinfo depending on client;
    follow the client's parser; common fields `congestion_control`,
    `udp_relay_mode`, `alpn`, `sni`).
  - `anytls://` (see §2.9).
  - Naive: `naive+https://` (v2rayN) or `http2://` (Shadowrocket, with
    `peer`/`uot=1`); links do not carry CA/trust anchors.
  - Snell and some ShadowTLS combinations are usually config-only in many
    clients; do not invent share-link fields not defined by the client.
- **Base64 subscription:** a Base64-encoded newline-separated list of share
  links. Base64 is encoding, not a protocol; do not mix it with complete config
  formats.
- **Clash/Mihomo YAML:** Top-level `proxies`, `proxy-groups`, `rules`, `dns`,
  `mode`, ports (`mixed-port`, `port`, `socks-port`, `allow-lan`). Proxy types
  include `ss`, `vmess`, `vless`, `trojan`, `hysteria2`, `tuic`, `anytls`,
  `snell`, `socks5`, `http`, `wireguard`, etc. Common fields: `name`
  (unique), `type`, `server`, `port`, `udp`, `sni`/`servername`, `tls`,
  `client-fingerprint`, `skip-cert-verify`, `dialer-proxy`, `smux`. Group types:
  `select`, `url-test`, `fallback`, etc. Rules are evaluated top to bottom;
  `MATCH` final rule. Mihomo rule-providers support `.mrs` binary sets; DNS
  `nameserver-policy` etc. Keep certificate verification on; do not set
  `skip-cert-verify: true` by default.
- **sing-box JSON:** Complete config with `inbounds`, `outbounds`, `route`,
  `dns`, `experimental`. Outbound types and fields are version-sensitive
  (e.g. 1.12+ for AnyTLS, 1.14+ for Snell v6, 1.14+ fields such as
  `hop_interval_max`, `bbr_profile`, `disable_chrome_parrot`, `naive`).
  `route.final` selects the fallback outbound; TUN inbound fields include
  `address`, `auto_route`, `strict_route` (desktop needs tunnel privileges).
  Validate with `sing-box check`.
- **Cross-format conversion rules:** Do not mechanically copy fields between
  Mihomo and sing-box. Field names differ (`port` -> `server_port`, `proxies`
  -> `outbounds`, `select` -> `selector`, `url-test` -> `urltest`,
  `rules` -> `route.rules`), TLS/REALITY/transport nesting differs, and protocol
  support differs by core/version (e.g. Xray lacks TUIC/AnyTLS/Naive; Mihomo
  rejects AnyTLS+REALITY; Naive requires a Cronet-enabled sing-box build; VLESS
  Encryption is not supported by many clients). Omit or clearly warn about
  nodes a target format cannot represent.

---

## 5. Security and Compatibility Checklist for Changes

- [ ] Transport and security combination is valid per the official matrix.
- [ ] REALITY is only combined with `raw`, `xhttp`, or `grpc`; `target`/`dest`
      is only on the server; `serverNames` contains the client SNI (or `""` for
      no-SNI); `shortId` hex length is even and ≤ 16 chars; keys are generated
      with the official tool.
- [ ] VLESS has TLS/REALITY, or VLESS Encryption, or is explicitly limited to
      trusted private peers. `encryption` field is `"none"` (not empty) when
      disabled.
- [ ] Trojan relies on real TLS (or REALITY where supported) and fallback
      behavior does not expose proxy detection.
- [ ] VMess clients have correct system time; AEAD (`alterId: 0`) is used for
      modern clients; legacy options are only enabled deliberately.
- [ ] Shadowsocks 2022 uses a 2022 cipher with exactly base64-encoded key length
      (16 bytes for AES-128-GCM, 32 for AES-256-GCM) and multiplexing where
      supported.
- [ ] ShadowTLS v3 handshake server supports TLS 1.3 when strict mode is on;
      inner proxy protocol is configured inside the ShadowTLS outbound/inbound
      pair.
- [ ] Hysteria2 obfuscation passwords match; port-hopping range is open in the
      firewall/NAT; certificate trust/pin is configured; `insecure=1` is not the
      default.
- [ ] TUIC v5 uses UUID+password (not v4 token), TLS is configured, 0-RTT is
      disabled unless explicitly required, UDP relay mode matches.
- [ ] AnyTLS password and TLS settings match; padding scheme is the official
      default unless intentionally customized; Any-Reality is only exported to
      clients that support it (Mihomo does not).
- [ ] NaiveProxy uses a publicly trusted or explicitly trusted certificate, a
      Caddy build with `http.forwardproxy`, `:443` first in the site address,
      `order forward_proxy before file_server`, `hide_ip`/`hide_via`/
      `probe_resistance`, and an explicit client trust configuration when
      self-signed.
- [ ] Snell v6 client and server `mode` match; PSK length satisfies the official
      server requirement; QUIC proxy mode is not assumed in v6; DNS IP
      preference and multiple listen addresses are formatted per official docs.
- [ ] SOCKS5/HTTP/Mixed inbounds have authentication or loopback-only binding
      and are not exposed as open proxies.
- [ ] Generated subscriptions do not embed private keys or disable certificate
      verification; rotation of certificates/keys is reflected in subscriptions.

---

## 6. Official Sources

- Xray-core documentation (transport, VLESS, VMess, Trojan, REALITY, fallback):
  - https://xtls.github.io/en/config/transport.html
  - https://xtls.github.io/en/config/transports/reality.html
  - https://xtls.github.io/en/config/inbounds/vless.html
  - https://xtls.github.io/en/config/outbounds/vless.html
  - https://xtls.github.io/en/config/inbounds/trojan.html
  - https://xtls.github.io/en/config/features/fallback.html
  - https://xtls.github.io/en/development/protocols/vmess.html
  - https://github.com/XTLS/REALITY/blob/main/README.en.md
  - https://github.com/XTLS/Xray-core/pull/5067 (VLESS Encryption)
- Xray transport details:
  - https://xtls.github.io/en/config/transports/websocket
  - https://xtls.github.io/en/config/transports/grpc.html
  - https://xtls.github.io/en/config/transports/httpupgrade.html
  - https://xtls.github.io/config/transports/xhttp.html
- Trojan protocol:
  - https://trojan-gfw.github.io/trojan/protocol
- Shadowsocks:
  - https://shadowsocks.org/doc/sip022.html
  - https://shadowsocks.org/doc/sip002.html
  - https://shadowsocks.org/doc/configs.html
- ShadowTLS v3:
  - https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-v3-en.md
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/shadowtls
  - https://sing-box.sagernet.org/en/docs/configuration/outbound/shadowtls
- Hysteria 2:
  - https://hysteria.network/docs/developers/Protocol
  - https://hysteria.network/docs/advanced/Full-Server-Config
  - https://hysteria.network/docs/advanced/Full-Client-Config
  - https://hy2.io/docs/developers/URI-Scheme
  - https://hysteria.network/docs/advanced/Port-Hopping
  - https://github.com/HyNetworks/hysteria/blob/master/PROTOCOL.md
- TUIC:
  - https://github.com/tuic-protocol/tuic/blob/master/SPEC.md
  - https://sing-box.sagernet.org/en/docs/configuration/outbound/tuic/
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/tuic
  - https://wiki.metacubex.one/en/config/proxies/tuic
- AnyTLS:
  - https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
  - https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md
  - https://sing-box.sagernet.org/en/docs/configuration/outbound/anytls
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/anytls
  - https://wiki.metacubex.one/en/config/proxies/anytls
- NaiveProxy / Caddy forwardproxy:
  - https://github.com/klzgrad/naiveproxy
  - https://github.com/klzgrad/naiveproxy/blob/master/USAGE.txt
  - https://github.com/caddyserver/forwardproxy
  - https://sing-box.sagernet.org/en/docs/configuration/outbound/naive/
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/naive/
- Snell:
  - https://kb.nssurge.com/surge-knowledge-base/release-notes/snell
  - https://nssurge.com/blog/snell-v6/
  - https://manual.nssurge.com/policies/snell.html
  - https://sing-box.sagernet.org/en/docs/configuration/outbound/snell
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/snell
  - https://opensnell.com/docs/server-config
  - https://opensnell.com/docs/snell-v6
- SOCKS5 / HTTP:
  - https://www.rfc-editor.org/rfc/rfc1928.html
  - https://www.rfc-editor.org/rfc/rfc1929
  - https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/CONNECT
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/socks/
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/http
- sing-box configuration and schema:
  - https://sing-box.sagernet.org/en/docs/configuration/
  - https://sing-box.sagernet.org/en/docs/configuration/outbound/
  - https://sing-box.sagernet.org/en/docs/configuration/inbound/
  - https://sing-box.sagernet.org/en/docs/configuration/shared/tls/
- Mihomo / Clash configuration:
  - https://wiki.metacubex.one/en/config/proxies/
  - https://wiki.metacubex.one/en/config/proxies/hysteria2
  - https://wiki.metacubex.one/en/config/proxies/vmess
  - https://wiki.metacubex.one/en/config/proxies/tuic
  - https://wiki.metacubex.one/en/config/proxies/anytls
  - https://wiki.metacubex.one/en/config/inbound
- Cloudflare:
  - https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
  - https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/warp
  - https://developers.cloudflare.com/warp-client/warp-modes
