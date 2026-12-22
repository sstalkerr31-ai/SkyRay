# SkyRay protocol v1

Transport: WebSocket (binary frames only), default path `/account/ws`, no subprotocol,
no `permessage-deflate`. With TLS the client connects to `wss://HOST/account/ws`.

All integers are big-endian unless stated otherwise.

## 1. Handshake (plaintext WebSocket binary frames)

The client speaks first. A server that does not receive a valid `HELLO` within
5 seconds silently closes the connection (probes get nothing useful).

```
C -> S  HELLO      [0x01][ver=1][clientNonce 16]                                (18 bytes)
S -> C  CHALLENGE  [0x02][ver=1][serverNonce 16][mac 32]                        (50 bytes)
C -> S  AUTH_OK    [0x03][ver=1][mac 32]                                        (34 bytes)
```

- `clientNonce`, `serverNonce` — 16 random bytes each end.
- `CHALLENGE.mac = HMAC-SHA256(psk, "skyray/challenge/v1" || clientNonce || serverNonce)`
  — lets the client authenticate the server before sending anything else.
- `AUTH_OK.mac  = HMAC-SHA256(psk, "skyray/auth/v1" || clientNonce || serverNonce)`
  — lets the server authenticate the client. Wrong MAC: connection is dropped.

`psk` is the raw bytes of the pre-shared key. On the command line / env it may be
`hex:<hex>`, `base64:<b64>` or a plain string (UTF-8 bytes).

## 2. Key schedule

```
okm  = HKDF-SHA256(ikm = psk, salt = clientNonce || serverNonce, info = "skyray/v1/keys", len = 64)
c2s  = okm[0..32)     client -> server key
s2c  = okm[32..64)    server -> client key
```

Session keys are fresh for every connection (because the nonces are fresh), but
there is no forward secrecy: a leaked PSK decrypts recorded sessions.

## 3. Encrypted frames

After `AUTH_OK` every WebSocket binary message is:

```
[nonce 12][ciphertext ...][tag 16]
```

- Cipher: AES-256-GCM, AAD = ASCII `"skyray/v1"`.
- Nonce: `prefix 4 || counter 8` (u64, starts at 0, increments by 1 per frame).
  - `prefix = HMAC-SHA256(directionKey, "skyray/v1/nonce-prefix")[0..4)`
    — both ends derive the same prefix from the direction key.
  - Each direction has its own key and its own nonce state (`createNonceState`).
  - The receiver requires `counter == expected`; replays, reordering and frames
    from another session/key are rejected and the connection is terminated.
  - The counter is advanced only after successful authentication.
- Plaintext of a frame:

```
[type u8][streamId u32][payload ...]
```

`streamId` is chosen by the client (odd numbers, wrapping u32); `0` is not used.

## 4. Inner messages

| type | name       | payload |
|-----:|------------|---------|
| 1 | `OPEN`     | `[hostLen u8][host UTF-8][port u16]` |
| 2 | `OPEN_OK`  | empty — target TCP connection established |
| 3 | `OPEN_ERR` | `[code u8][message UTF-8, <=200 bytes]` |
| 4 | `DATA`     | raw bytes, <= 32 KiB per frame |
| 5 | `FIN`      | empty — half-close: sender will send no more data on this stream |
| 6 | `CLOSE`    | empty — full close / abort (also closes a UDP session id) |
| 7 | `DGRAM`    | UDP datagram: `[hostLen u8][host UTF-8][port u16][data]`; same format in both directions. Client→server: send to target, server→client: datagram from sender address. Server keeps one UDP socket per `streamId` (60 s idle timeout). |

Unknown types are ignored. `DATA` for an unknown or not-yet-open stream is ignored.
A second `OPEN` with a stream id that already exists terminates the connection.

### OPEN_ERR codes

| code | meaning |
|-----:|---------|
| 1 | general failure |
| 2 | connection refused (`ECONNREFUSED`) |
| 3 | connect timeout (10 s) |
| 4 | host unreachable / DNS failure |
| 5 | network unreachable |
| 6 | not allowed |
| 7 | too many streams |

## 5. Stream lifecycle

```
client                                   server                          target
  OPEN(id, host, port)  ----------------->  net.connect(host, port)
                        <-----------------  OPEN_OK(id)                 connected
  DATA(id, bytes)       ----------------->  socket.write(bytes)
                        <-----------------  DATA(id, bytes)              socket.on('data')
  FIN(id)               ----------------->  socket.end()                 half-close
                        <-----------------  FIN(id)                      socket.on('end')
  CLOSE(id)             ----------------->  socket.destroy()             done
```

- `CLOSE` is idempotent; streams are removed from both maps on close.
- If the TCP connection fails before it is established, the server sends
  `OPEN_ERR` and removes the stream.
- In `that-sky-server-fixed` integration streams are additionally capped by
  `maxStreams` (default 256 per session).

## 6. Keepalive, limits, backpressure

- WebSocket `ping` every 25 s from both ends; if no `pong` arrives before the next
  ping, the connection is terminated and the client reconnects with exponential
  backoff (0.5 s -> 15 s).
- Handshake timeout: 5 s. Connect timeout: 10 s.
- Max WebSocket message: 256 KiB (standalone) / 1 MiB (game-server patch).
  `DATA` frames are capped at 32 KiB by the sender.
- Backpressure:
  - server -> client: if `ws.bufferedAmount` exceeds 1 MiB, target sockets are
    paused and resumed once it drains below 256 KiB; if a target socket's
    `write()` returns `false`, the WebSocket is paused until `drain`.
  - client -> app: if the local socket's `write()` returns `false`, the WebSocket
    read side is paused until `drain`.

## 7. Security notes

- The PSK is the only secret. Use 32 random bytes (`skyray-client --gen-psk`).
- Handshake proves knowledge of the PSK in both directions and binds fresh nonces.
- Unauthenticated connections receive no data: a silent probe is dropped after 5 s,
  a bad `AUTH_OK` is dropped immediately.
- No forward secrecy (static PSK). No traffic-analysis resistance beyond looking
  like an ordinary WebSocket session over TLS — see README limitations.
