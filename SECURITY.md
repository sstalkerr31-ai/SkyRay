# Security notes

## Design summary

- One pre-shared key (PSK, 256 random bits recommended) authenticates the tunnel.
- Handshake v2: the client's first frame is HMAC-signed and timestamped; the server
  stays silent for anything invalid or replayed, then proves itself with its own HMAC.
- Session keys: `HKDF-SHA256(psk, salt = clientNonce || serverNonce, info = "skyray/v2/keys")`
  split into two direction keys.
- Frames: AES-256-GCM, unique nonce per frame (4-byte key-derived prefix + 64-bit
  counter), AAD `"skyray/v2"`. Counter is checked on receive and advanced only
  after successful authentication, which rejects replays, reordering, and
  cross-session frames.
- Destinations on the server's loopback / LAN are blocked by default (`--allow-private`).
- Unauthenticated and total sessions are capped (64 each). PSK >= 16 bytes.

Full wire format: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Known limitations

- **No forward secrecy.** Session keys are derived from the static PSK and the
  handshake nonces. Anyone who learns the PSK can decrypt recorded sessions.
- **Traffic analysis.** The tunnel looks like an ordinary WebSocket-over-TLS
  connection to your domain. Volume and timing of a heavy download are still
  visible to an observer; there is no padding or shaping layer yet.
- **Not a tool against whitelist-only shutdowns.** When a network only allows a
  short list of services, an unlisted domain cannot be reached regardless of the
  protocol.
- **PSK management is manual.** There is one shared key per server; rotate it by
  editing `/etc/skyray.env` (or `skyray_psk` in the panel config) and
  restarting, then update clients.
- **Server replay cache is in memory**; HELLOs older than the process are refused.
- **Pending-connection cap is global**: a flood of idle connections can delay logins.
- **Keys are stored in plain text** by the GUI config and the Android app settings.
- **On Android any installed app can use the local proxy** (no password).
- **SOCKS5 front-end has no authentication and listens on 127.0.0.1 by default.**
  Keep it on localhost; do not expose it to a LAN you do not trust.

## Reporting a vulnerability

Please do not open a public issue for security bugs. Report privately to the
repository owner (GitHub Security Advisories or the contact in the repository
profile) with steps to reproduce.
