# SkyRay

**A tunnel that rides on a WebSocket endpoint.** A local SOCKS5 proxy on your PC
multiplexes TCP connections into a single authenticated WebSocket session to your
server (`/account/ws`, the same endpoint a Sky: Children of the Light server uses),
optionally wrapped in TLS. Built for networks where VPN protocols are blocked by DPI
and ordinary HTTPS/WebSocket traffic is not.

```
apps ──SOCKS5──▶ skyray client ══ ws(s)://HOST/account/ws ══▶ tunnel server ──TCP──▶ internet
                 (PSK handshake, AES-256-GCM, multiplexed streams, auto-reconnect)
```

[Русская версия](README.ru.md) · [Protocol spec](docs/PROTOCOL.md) · [Deployment guide](docs/DEPLOY.md) · [Security notes](SECURITY.md)

## Features

- **PSK authentication** - the first client frame is signed; unsigned or replayed
  probes get no response. No open proxy. Server localhost/LAN is blocked by default.
- **AES-256-GCM** framing with unique per-frame nonces (key-derived prefix + 64-bit
  counter); replays, reordering and cross-session frames are rejected.
- **Multiplexed TCP streams** over one WebSocket (OPEN / DATA / FIN / CLOSE), proper
  half-close, backpressure in both directions.
- **Pool of parallel sessions** (`--conns 1..8`) to avoid single-TCP head-of-line limits.
- **Auto-reconnect** with exponential backoff and keepalive ping/pong.
- **Zero extra dependencies on the client** besides `ws` — Node.js 18+.
- **Deploy kit**: one-shot VPS installer, systemd unit, nginx TLS config with a decoy
  website, Dockerfile, docker-compose.
- **Game-server integration**: the same module plugs into
  [`that-sky-server-fixed`](https://github.com/that-sky-project) on `/account/ws`,
  so the tunnel shares the game's HTTP port and looks like game traffic.
- **Tests** (protocol unit tests + end-to-end) running on Linux and Windows in CI.

## Quick start (local, 3 commands)

```bash
npm ci
node client/cli.js --gen-psk                                  # prints hex:...  -> this is your PSK
node server/standalone.js --port 9100 --psk 'hex:...'         # terminal 1
node client/cli.js --server ws://127.0.0.1:9100/account/ws --psk 'hex:...'   # terminal 2
curl --socks5-hostname 127.0.0.1:1080 http://example.com
```

## Deploy on a VPS

```bash
git clone <your-repo-url> skyray && cd skyray
sudo bash deploy/install-vps.sh sky.example.com     # HTTPS + wss:// via Let's Encrypt
# or without a domain (plain ws:// on port 80):
sudo bash deploy/install-vps.sh
```

The script installs Node.js 20+, nginx, a systemd service, generates the PSK into
`/etc/skyray.env` and prints the client command. Docker users:

```bash
cd deploy && cp .env.example .env    # put SKYRAY_PSK into .env
docker compose up -d --build
```

Manual systemd/nginx steps, firewall notes and troubleshooting: [docs/DEPLOY.md](docs/DEPLOY.md).

## Client

```bash
node client/cli.js --server wss://sky.example.com/account/ws --psk 'hex:...' \
     --listen 127.0.0.1:1080 --conns 2
# or with a JSON config file (see client-config.example.json):
node client/cli.js --config client-config.json
```

| Flag | Default | Meaning |
|---|---|---|
| `--server URL` | `ws://127.0.0.1:9000/account/ws` | tunnel endpoint (`ws://` or `wss://`) |
| `--psk SECRET` | env `SKYRAY_PSK` | pre-shared key (`hex:...`, `base64:...` or raw) |
| `--listen ADDR` | `127.0.0.1:1080` | local SOCKS5 + HTTP proxy listen address (one port, auto-detected) |
| `--conns N` | `1` | parallel WebSocket sessions (1–8) |
| `--connect-ip IP` | — | dial this IP instead of resolving the `--server` hostname (TLS SNI / certificate checks still use the hostname; needed when DNS is unavailable, e.g. while TUN is up) |
| `--config FILE` | — | JSON config file |
| `--insecure` | off | skip TLS verification (self-signed test certs only) |
| `--gen-psk` | — | print a fresh random PSK and exit |

Point apps at `socks5h://127.0.0.1:1080` (SOCKS5 with remote DNS). Firefox, Chrome,
curl, Telegram settings are listed in [docs/DEPLOY.md](docs/DEPLOY.md#5-client-on-your-machine).

## Integrating with `that-sky-server-fixed`

The tunnel can use the Sky private server's own `/account/ws` endpoint on its HTTP
port instead of a standalone server:

```bash
SRV="/path/to/that-sky-server-fixed"
cp lib/protocol.js "$SRV/src/tunnel/protocol.js"
sed "s#require('../lib/protocol.js')#require('./protocol.js')#" \
    server/tunnel.js > "$SRV/src/tunnel/tunnel.js"
```

Then attach it in `src/requests/skyNetworkTcp.js` inside `init()` (only when
`SKYRAY_PSK` is set) and start the server with `SKYRAY_PSK=hex:...`; in
`sky-server-panel` set `"skyray_psk": "hex:..."` in `config.json`. Full snippet:
[docs/DEPLOY.md](docs/DEPLOY.md#6-integrating-into-that-sky-server-fixed-sky-private-server).

## GUI client (Windows)

`Запустить SkyRay.bat` in the repository root (or `python gui\skyray_gui.py`) opens a small tkinter window with no extra dependencies:

- server / PSK / optional server IP / SOCKS5 port / connection count fields (saved to `gui/skyray_gui_config.json`; the IP field dials `wss://domain` without DNS, which matters while TUN is up);
- "Copy log" button (and Ctrl+C) to grab the log for diagnostics;
- Start / Stop, colored status and connection log;
- "Check IP via tunnel" button (api.ipify.org through the local SOCKS5);
- "Windows system proxy" checkbox: sets the HTTP proxy `127.0.0.1:PORT` in WinINET settings when connected (Chrome/Edge pick it up immediately; Chromium ignores `socks=` entries in the registry proxy string, so the same local port also speaks HTTP proxy) and restores the previous values on Stop or window close.

If v2RayTun is running in TUN mode, disconnect it while testing: it captures all traffic and the SkyRay SOCKS5 stays out of the path.

## WSS (TLS) and TUN mode

**WSS.** The client speaks `wss://` out of the box: set `wss://HOST:PORT/account/ws` in the GUI; for a self-signed certificate add `"insecure": true` to `gui/skyray_gui_config.json` (CLI: `--insecure`). Trusted Let's Encrypt certificate: `deploy/nginx-skyray.conf` (443) or `deploy/nginx-skyray-altport.conf` (alternative port when 443 is already taken, e.g. by Xray/3x-ui). Without your own domain, `<IP>.sslip.io` resolves to your IP: `certbot certonly --standalone -d <IP>.sslip.io --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx"` (hooks let auto-renewal free port 80).

**TUN (all system traffic).** SkyRay exposes a plain local SOCKS5/HTTP proxy, so any standard TUN-capable client can use it as an outbound:

- **sing-box**: `integrations/sing-box/config.json` — TUN inbound (`auto_route`) -> SOCKS outbound to `127.0.0.1:1080`, DNS through the tunnel (DoT 1.1.1.1); traffic to your server IP (`ip_cidr`) goes direct to avoid a routing loop. If you change the server, update the IP in `route.rules`. Put `sing-box.exe` (SagerNet/sing-box, windows-amd64) next to it and run `integrations/sing-box/Запустить TUN.bat` (asks for administrator rights). Start the SkyRay GUI first (green status).
- **v2rayN / Nekoray / Clash (Mihomo) / Hiddify**: add a SOCKS5 server `127.0.0.1:1080` (no auth) and enable their TUN or system proxy. v2RayTun cannot add a local SOCKS server — switch between it and SkyRay instead.

## Android app

`android/SkyRay-1.0-debug.apk` — test build (native Java, no dependencies): its own TLS WebSocket client, the SkyRay protocol and a local SOCKS5 + HTTP CONNECT proxy on `127.0.0.1:1080`, with a small UI (server / IP / PSK / port, log, copy-log). Details: `android/README.md`. For system-wide VPN on Android use the sing-box app with the same TUN->SOCKS `127.0.0.1:1080` config.

## What it does and does not bypass

- **Works against DPI blocking of VPN protocols**: the traffic on the wire is an
  ordinary WebSocket session (with TLS: an ordinary HTTPS connection to your domain
  with a real certificate). There is no OpenVPN/WireGuard/Shadowsocks handshake or
  signature to match.
- **Works against SNI/IP blocklists** only as long as your domain/IP is not blocked —
  keep the domain unremarkable and do not publish it, rotate a new one if needed.
- **Does NOT bypass whitelist-only shutdowns** (mobile internet blackouts where only
  listed services are reachable): an unlisted domain simply cannot be reached. No
  protocol can fix that.
- Heavy usage gets attention: there is no traffic shaping yet (see roadmap).

Use it lawfully and at your own risk; you are responsible for how you use it and for
complying with the laws of your jurisdiction.

## Tests

```bash
npm test          # protocol unit tests + e2e: HTTP, 2 MiB echo, half-close,
                  # refused target, wrong PSK, probes, pool, auto-reconnect
```

CI runs the suite on Ubuntu and Windows with Node 20, 22 and 24.

## Project layout

```
lib/protocol.js         handshake, HKDF keys, AES-256-GCM frames, message codecs
server/tunnel.js        attachTunnel(wsServer, opts): streams, backpressure, keepalive
server/standalone.js    HTTP + WS server with decoy page
client/tunnel-client.js single WS session, handshake, reconnect
client/pool.js          N parallel sessions, least-loaded stream placement
client/socks5.js        local SOCKS5 (TCP CONNECT, half-open safe)
client/cli.js           CLI entry point
test/                   protocol.test.js, e2e.js
deploy/                 Dockerfile, docker-compose, systemd unit, nginx configs, VPS installer
docs/                   PROTOCOL.md, DEPLOY.md
```

## Roadmap

- [ ] Traffic shaping / padding to mimic game WebSocket profile
- [ ] TUN mode (system-wide VPN instead of SOCKS5)
- [x] SOCKS5 UDP ASSOCIATE (UDP over the tunnel, `DGRAM` message type; supported by the Android app too)
- [ ] Multiple PSK users and per-user revocation
- [ ] Optional Noise-style forward secrecy

## Legal notice

- This is an independent project, **not affiliated with thatgamecompany**. "Sky: Children of the Light" is a trademark of its owner and is used only descriptively to state compatibility.
- The repository contains **no TGC code, assets or servers**; the client does not connect to TGC servers and does not emulate their protocol. The SkyRay v2 protocol is original (PSK handshake + AES-256-GCM); `/account/ws` is merely the default WebSocket path in the configuration.
- The optional integration targets the GPL-3.0 community server `that-sky-server-fixed` (upstream link in the README); its code is not included here, and this project is MIT-licensed, which is compatible with GPL-3.0 (the combined work is then GPL-3.0).
- You are responsible for how you use this software, including compliance with the laws of your jurisdiction and the terms of services you rely on. This is not legal advice.

## License

MIT (see [LICENSE](LICENSE)). The optional `that-sky-server-fixed` integration targets the
GPL-3.0 community server of the same name: MIT code can be combined with GPL-3.0 code (the
combined work is distributed under GPL-3.0). Not affiliated with thatgamecompany.
