# Security notes

## Design summary

- One pre-shared key (PSK, 256 random bits recommended) authenticates the tunnel.
- Handshake: `HELLO` -> `CHALLENGE` -> `AUTH_OK`; HMAC-SHA256 proofs in both
  directions bind fresh 16-byte client and server nonces, so captured handshakes
  cannot be replayed.
- Session keys: `HKDF-SHA256(psk, salt = clientNonce || serverNonce, info = "sky-tunnel/v1/keys")`
  split into two direction keys.
- Frames: AES-256-GCM, unique nonce per frame (4-byte key-derived prefix + 64-bit
  counter), AAD `"sky-tunnel/v1"`. Counter is checked on receive and advanced only
  after successful authentication, which rejects replays, reordering, and
  cross-session frames.
- Unauthenticated connections get no usable response: invalid `HELLO`/`AUTH_OK`
  drops the connection, silence is dropped after `handshakeTimeoutMs` (5 s).
- The server opens TCP connections only to targets requested over an
  authenticated session; it does not expose any other control interface.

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
  editing `/etc/sky-tunnel.env` (or `tunnel_psk` in the panel config) and
  restarting, then update clients.
- **SOCKS5 front-end has no authentication and listens on 127.0.0.1 by default.**
  Keep it on localhost; do not expose it to a LAN you do not trust.

## Reporting a vulnerability

Please do not open a public issue for security bugs. Report privately to the
repository owner (GitHub Security Advisories or the contact in the repository
profile) with steps to reproduce.
