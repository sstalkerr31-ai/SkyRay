#!/usr/bin/env node
'use strict';

/**
 * Standalone SkyRay server: HTTP + WebSocket on /account/ws.
 * Serves a small decoy page on "/" so the port looks like an ordinary website.
 *
 * Usage:
 *   node server/standalone.js --port 9000 --psk <secret> [--host 0.0.0.0] [--path /account/ws]
 *   node server/standalone.js --port 9000 --psk-file /etc/skyray.psk
 *
 * Env: SKYRAY_PSK, SKYRAY_PSK_FILE, PORT, HOST, SKYRAY_PATH, SKYRAY_MAX_STREAMS
 */

const fs = require('node:fs');
const http = require('node:http');
const { WebSocketServer } = require('ws');
const { attachTunnel } = require('./tunnel.js');
const proto = require('../lib/protocol.js');

function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

if (process.argv.includes('--help') || process.argv.includes('-h')) {
  console.log(`SkyRay standalone server

Usage: node server/standalone.js [options]
  --port N          Listen port (default: 9000, env PORT)
  --host ADDR       Listen address (default: 0.0.0.0, env HOST)
  --path PATH       WebSocket path (default: /account/ws, env SKYRAY_PATH)
  --psk SECRET      Pre-shared key ("hex:..." / "base64:..." / raw). Env SKYRAY_PSK
  --psk-file FILE   Read the pre-shared key from FILE. Env SKYRAY_PSK_FILE
  --max-streams N   Concurrent streams per session (default: 256)
  --allow-private   Let clients reach localhost / LAN of the server (off by default)`);
  process.exit(0);
}

const port = parseInt(arg('port', process.env.PORT || '9000'), 10);
const host = arg('host', process.env.HOST || '0.0.0.0');
const wsPath = arg('path', process.env.SKYRAY_PATH || '/account/ws');
const maxStreams = parseInt(arg('max-streams', process.env.SKYRAY_MAX_STREAMS || '256'), 10) || 256;
const pskFile = arg('psk-file', process.env.SKYRAY_PSK_FILE || '');

let psk = arg('psk', process.env.SKYRAY_PSK || '');
if (!psk && pskFile) {
  try {
    psk = fs.readFileSync(pskFile, 'utf8').trim();
  } catch (e) {
    console.error(`error: cannot read PSK file ${pskFile}: ${e.message}`);
    process.exit(1);
  }
}
if (!psk) {
  console.error('error: set --psk <secret>, --psk-file <file> or SKYRAY_PSK');
  process.exit(1);
}

const DECOY_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sky Community</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#222;line-height:1.5">
<h1>Sky Community</h1>
<p>A small fan page for <em>Sky: Children of the Light</em> players. Coming soon.</p>
</body>
</html>
`;

const NOT_FOUND_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>404 Not Found</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#222;line-height:1.5">
<h1>404</h1>
<p>Sorry, the page you are looking for was not found.</p>
<p><a href="/" style="color:#2563eb">Back to the home page</a></p>
</body>
</html>
`;

const server = http.createServer((req, res) => {
  if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(DECOY_HTML);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(NOT_FOUND_HTML);
});

const wss = new WebSocketServer({ server, path: wsPath, maxPayload: 256 * 1024 });
if (proto.parsePsk(psk).length < proto.MIN_PSK_LEN) {
  console.error('error: PSK is too short, generate one: node client/cli.js --gen-psk');
  process.exit(1);
}
attachTunnel(wss, {
  psk,
  maxStreams,
  allowPrivate: process.argv.includes('--allow-private'),
  log: (m) => console.log('[tunnel] ' + m),
});

server.on('error', (e) => {
  console.error('[skyray] server error: ' + e.message);
  process.exit(1);
});

server.listen(port, host, () => {
  console.log(`[skyray] standalone server listening: ws://${host}:${port}${wsPath}`);
});

const shutdown = () => {
  console.log('\n[skyray] shutting down');
  try { wss.close(); } catch (e) {}
  try { server.close(() => process.exit(0)); } catch (e) { process.exit(0); }
  setTimeout(() => process.exit(0), 500).unref();
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
