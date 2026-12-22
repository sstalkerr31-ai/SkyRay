# Deployment guide

The tunnel server must run on a machine **outside the censored network** (a VPS).
It needs Node.js 20+ and, for `wss://`, a domain + TLS certificate.

## 1. One-shot VPS install (Ubuntu 22.04/24.04, Debian 12)

```bash
git clone <your-repo-url> sky-tunnel   # or copy the folder to the VPS
cd sky-tunnel
sudo bash deploy/install-vps.sh sky.example.com   # HTTPS + wss:// (Let's Encrypt)
# or, without a domain (plain ws:// on port 80):
sudo bash deploy/install-vps.sh
```

The script installs Node.js 20+, nginx, a `skytunnel` system user, copies
`lib/` and `server/` to `/opt/sky-tunnel`, runs `npm ci --omit=dev`, generates a
PSK into `/etc/sky-tunnel.env` (mode 600), installs `sky-tunnel.service` and the
nginx site, starts everything and prints the client command with the PSK.

Useful commands afterwards:

```bash
systemctl status sky-tunnel
journalctl -u sky-tunnel -f
cat /etc/sky-tunnel.env          # the PSK lives here
```

## 2. Manual install (systemd + nginx)

```bash
# Node.js 20+ and nginx
sudo apt-get update && sudo apt-get install -y nginx curl
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo bash -
sudo apt-get install -y nodejs

# Files + dependencies
sudo mkdir -p /opt/sky-tunnel && sudo cp -r lib server package.json package-lock.json /opt/sky-tunnel/
cd /opt/sky-tunnel && sudo npm ci --omit=dev --no-audit --no-fund

# PSK + env
sudo cp deploy/sky-tunnel.env.example /etc/sky-tunnel.env   # edit the PSK!
sudo chmod 600 /etc/sky-tunnel.env

# systemd
sudo cp deploy/sky-tunnel.service /etc/systemd/system/
sudo useradd --system --home-dir /opt/sky-tunnel --shell /usr/sbin/nologin skytunnel
sudo systemctl daemon-reload && sudo systemctl enable --now sky-tunnel

# TLS with Let's Encrypt + nginx
sudo certbot certonly --standalone -d sky.example.com       # stop nginx if it holds port 80
sudo sed 's/sky\.example\.com/YOUR_DOMAIN/g' deploy/nginx-sky-tunnel.conf \
  | sudo tee /etc/nginx/sites-available/sky-tunnel
sudo ln -sf /etc/nginx/sites-available/sky-tunnel /etc/nginx/sites-enabled/
sudo mkdir -p /var/www/sky-tunnel && sudo cp deploy/www/index.html /var/www/sky-tunnel/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx
```

Firewall: allow 22/tcp, 80/tcp, 443/tcp. Port 9000 stays on `127.0.0.1` behind nginx.

## 3. Docker Compose

```bash
cd deploy
cp .env.example .env      # put your SKY_TUNNEL_PSK into .env
docker compose up -d --build
docker compose logs -f
```

The container publishes `127.0.0.1:9000` only (put nginx + TLS in front, same
nginx config as above). For a plain `ws://` endpoint change the port mapping in
`docker-compose.yml` to `"9000:9000"`.

## 4. Running the server standalone (no Docker, no nginx)

```bash
node client/cli.js --gen-psk                         # copy the hex:... value
SKY_TUNNEL_PSK='hex:...' HOST=0.0.0.0 PORT=9000 node server/standalone.js
```

Useful flags: `--port`, `--host`, `--path`, `--psk`, `--psk-file`, `--max-streams`.
`GET /` serves a small decoy page, everything except `/account/ws` is a JSON 404.

## 5. Client on your machine

Requirements: Node.js 18+ and `npm install` once in the repository folder.

```bash
npm ci
node client/cli.js --gen-psk        # if you do not have a PSK yet
node client/cli.js --server wss://sky.example.com/account/ws --psk 'hex:...' \
     --listen 127.0.0.1:1080 --conns 2
```

Or with a config file (see `client-config.example.json`):

```bash
node client/cli.js --config client-config.json
```

Set `"insecure": true` only for a self-signed `wss://` certificate during testing.

Check it works:

```bash
curl --socks5-hostname 127.0.0.1:1080 http://example.com
curl --socks5-hostname 127.0.0.1:1080 https://api.ipify.org     # should show the VPS IP
```

Point applications at `socks5h://127.0.0.1:1080` (SOCKS5 with remote DNS):

- **Firefox**: Settings -> Network Settings -> Manual proxy -> SOCKS Host `127.0.0.1`,
  Port `1080`, SOCKS v5, check "Proxy DNS when using SOCKS v5".
- **Chrome/Edge**: launch with `--proxy-server="socks5://127.0.0.1:1080"`
  (add a separate `--user-data-dir` if needed).
- **curl**: `--socks5-hostname 127.0.0.1:1080`.
- **Telegram Desktop**: Settings -> Advanced -> Connection type -> Use custom proxy
  -> SOCKS5, host `127.0.0.1`, port `1080` (enable "Use proxy for calls" only if UDP works).

## 6. Integrating into `that-sky-server-fixed` (Sky private server)

The tunnel can ride on the game server's own WebSocket endpoint `/account/ws`
(the same port as the game HTTP API), which makes it look like game traffic.

1. Copy the module into the game server:

   ```bash
   SRV="/path/to/that-sky-server-fixed"
   cp lib/protocol.js "$SRV/src/tunnel/protocol.js"
   sed "s#require('../lib/protocol.js')#require('./protocol.js')#" \
       server/tunnel.js > "$SRV/src/tunnel/tunnel.js"
   ```

2. In `src/requests/skyNetworkTcp.js`, inside `init()` after the `ws.Server` on
   `/account/ws` is created (a backup copy is recommended):

   ```js
   this.tunnel = null;
   if (process.env.SKY_TUNNEL_PSK) {
     const { attachTunnel } = require("../tunnel/tunnel.js");
     this.tunnel = attachTunnel(this.websocket, { psk: process.env.SKY_TUNNEL_PSK });
   }
   ```

3. Start the game server with `SKY_TUNNEL_PSK=hex:...`. Clients connect to
   `ws://GAME_SERVER:9000/account/ws` (or `wss://` through nginx).
4. `sky-server-panel`: put `"tunnel_psk": "hex:..."` into `config.json` — the panel
   passes it as `SKY_TUNNEL_PSK` and includes it in the `.env` export.

The upstream `that-sky-server-fixed` server is GPL-3.0, same as this project.

## 7. Updating

```bash
git pull
npm ci
sudo systemctl restart sky-tunnel          # on the VPS (manual/systemd install)
docker compose up -d --build               # or with compose
```

If you changed `lib/protocol.js` or `server/tunnel.js`, re-run the copy step from
section 6 to update the game-server integration.
