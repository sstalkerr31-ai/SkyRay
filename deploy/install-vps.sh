#!/usr/bin/env bash
# Sky Tunnel — VPS installer for Ubuntu 22.04/24.04 and Debian 12.
#
# Usage (from a clone of the repository):
#   sudo bash deploy/install-vps.sh                      # plain ws:// on port 80 (no domain)
#   sudo bash deploy/install-vps.sh sky.example.com      # HTTPS + wss:// via Let's Encrypt
#
# What it does: installs Node.js 20+/nginx, creates the `skytunnel` user, copies
# lib/ + server/ to /opt/sky-tunnel, installs dependencies, generates a PSK into
# /etc/sky-tunnel.env (chmod 600), installs the systemd unit and nginx site, starts both.
# At the end it prints the PSK and the client command to run on your PC.

set -euo pipefail

DOMAIN="${1:-}"
APP_DIR=/opt/sky-tunnel
ENV_FILE=/etc/sky-tunnel.env
SERVICE_USER=skytunnel
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(dirname "$SCRIPT_DIR")"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash deploy/install-vps.sh [domain]" >&2
  exit 1
fi

echo "[1/6] packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl ca-certificates gnupg nginx

if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/^v//' | cut -d. -f1)" -lt 20 ]]; then
  echo "[1/6] installing Node.js 20"
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi

echo "[2/6] service user"
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${APP_DIR}" --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

echo "[3/6] files -> ${APP_DIR}"
mkdir -p "${APP_DIR}"
cp -r "${SRC_DIR}/lib" "${SRC_DIR}/server" "${SRC_DIR}/package.json" "${SRC_DIR}/package-lock.json" "${APP_DIR}/"
chown -R root:root "${APP_DIR}"
(cd "${APP_DIR}" && npm ci --omit=dev --no-audit --no-fund)

echo "[4/6] PSK + ${ENV_FILE}"
FRESH_PSK=0
if [[ ! -f "${ENV_FILE}" ]]; then
  PSK="hex:$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  {
    echo "SKY_TUNNEL_PSK=${PSK}"
    echo "HOST=127.0.0.1"
    echo "PORT=9000"
  } > "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"
  FRESH_PSK=1
fi

echo "[5/6] systemd"
cp "${SCRIPT_DIR}/sky-tunnel.service" /etc/systemd/system/sky-tunnel.service
systemctl daemon-reload
systemctl enable sky-tunnel
systemctl restart sky-tunnel

echo "[6/6] nginx"
mkdir -p /var/www/sky-tunnel
cp "${SCRIPT_DIR}/www/index.html" /var/www/sky-tunnel/index.html

if [[ -n "${DOMAIN}" ]]; then
  apt-get install -y certbot
  systemctl stop nginx || true
  certbot certonly --standalone -d "${DOMAIN}" --non-interactive --agree-tos \
    --register-unsafely-without-email
  sed "s/sky\.example\.com/${DOMAIN}/g" "${SCRIPT_DIR}/nginx-sky-tunnel.conf" \
    > /etc/nginx/sites-available/sky-tunnel
  URL="wss://${DOMAIN}/account/ws"
else
  cp "${SCRIPT_DIR}/nginx-sky-tunnel-http.conf" /etc/nginx/sites-available/sky-tunnel
  URL="ws://$(hostname -I 2>/dev/null | awk '{print $1}'):80/account/ws"
fi

ln -sf /etc/nginx/sites-available/sky-tunnel /etc/nginx/sites-enabled/sky-tunnel
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl restart nginx

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 22/tcp >/dev/null || true
  if [[ -n "${DOMAIN}" ]]; then
    ufw allow 80/tcp >/dev/null || true
    ufw allow 443/tcp >/dev/null || true
  else
    ufw allow 80/tcp >/dev/null || true
  fi
fi

PSK_SHOW="$(grep '^SKY_TUNNEL_PSK=' "${ENV_FILE}" | cut -d= -f2- || true)"
echo
echo "=============================================================="
echo " Sky Tunnel is up."
echo "   service : systemctl status sky-tunnel"
echo "   logs    : journalctl -u sky-tunnel -f"
echo "   env     : ${ENV_FILE}"
if [[ "${FRESH_PSK}" == "1" ]]; then
  echo "   PSK     : ${PSK_SHOW}"
else
  echo "   PSK     : (unchanged, see ${ENV_FILE})"
fi
echo
echo " On your PC:"
echo "   node client/cli.js --server ${URL} --psk '${PSK_SHOW}' --listen 127.0.0.1:1080"
echo "   curl --socks5-hostname 127.0.0.1:1080 https://example.com"
echo "=============================================================="
