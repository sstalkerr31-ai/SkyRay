#!/usr/bin/env node
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const { TunnelPool } = require('./pool.js');
const { Socks5Server } = require('./socks5.js');

function usage() {
  console.log(`SkyRay client (local SOCKS5 -> WebSocket tunnel) v${require('../package.json').version}

Usage:
  node client/cli.js --server ws://HOST:9000/account/ws --psk SECRET [--listen 127.0.0.1:1080]
  node client/cli.js --config client-config.json
  node client/cli.js --gen-psk

Options:
  --server URL   Tunnel endpoint (ws:// or wss://). Default: ws://127.0.0.1:9000/account/ws
  --psk SECRET   Pre-shared key ("hex:..." / "base64:..." supported). Env: SKYRAY_PSK
  --listen ADDR  Local SOCKS5 + HTTP proxy listen address (same port, auto-detected). Default: 127.0.0.1:1080
  --conns N      Parallel WebSocket sessions (1-8). Default: 1
  --connect-ip IP  Dial this IP instead of resolving the --server hostname (TLS SNI and
                   certificate checks still use the hostname, like curl --resolve).
  --config FILE  JSON config file: { "server", "psk", "listen", "conns", "insecure", "connect_ip" }
  --insecure     Do not verify TLS certificates (self-signed wss://).
  --gen-psk      Print a fresh random PSK (hex) and exit.
  --verbose      Log every destination host (off by default).
  --version      Print version and exit.
  --help         Show this help.

Then point apps at socks5h://127.0.0.1:1080 (e.g. curl --socks5-hostname 127.0.0.1:1080 https://example.com).
`);
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--insecure' || a === '--gen-psk' || a === '--help' || a === '-h' || a === '--version' || a === '--verbose') {
      out[a.replace(/^-+/, '')] = true;
    } else if (a.startsWith('--')) {
      out[a.slice(2)] = argv[++i];
    } else {
      out._.push(a);
    }
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args.h) { usage(); return; }
  if (args.version) { console.log(require('../package.json').version); return; }
  if (args['gen-psk']) {
    console.log('hex:' + crypto.randomBytes(32).toString('hex'));
    return;
  }

  let cfg = {};
  const configPath = args.config || process.env.SKYRAY_CONFIG;
  if (configPath) {
    try {
      cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch (e) {
      console.error(`error: cannot read config ${configPath}: ${e.message}`);
      process.exit(2);
    }
  }

  const server = args.server || cfg.server || process.env.SKYRAY_URL || 'ws://127.0.0.1:9000/account/ws';
  const psk = args.psk || cfg.psk || process.env.SKYRAY_PSK || '';
  if (!psk) {
    console.error('error: --psk SECRET (or "psk" in --config, or SKYRAY_PSK) is required — see --help');
    process.exit(2);
  }
  const insecure = !!args.insecure || !!cfg.insecure;
  const conns = parseInt(args.conns || cfg.conns || '1', 10) || 1;
  const connectIp = args['connect-ip'] || cfg.connect_ip || '';

  const listenRaw = args.listen || cfg.listen || '127.0.0.1:1080';
  const idx = listenRaw.lastIndexOf(':');
  const listenHost = idx > 0 ? listenRaw.slice(0, idx) : '127.0.0.1';
  const listenPort = parseInt(idx > 0 ? listenRaw.slice(idx + 1) : listenRaw, 10) || 1080;

  if (/^ws:\/\/(?!(127\.0\.0\.1|localhost|\[::1\])[:\/])/i.test(server)) {
    console.log('[skyray] WARNING: ws:// without TLS is easy to fingerprint, use wss://');
  }
  const pool = new TunnelPool({ url: server, psk, insecure, conns, connectIp });
  pool.on('state', (s) => console.log(`[tunnel] ${s}`));
  pool.on('conn-state', (i, s) => console.log(`[tunnel] conn#${i + 1} ${s}`));
  pool.on('conn-error', (i, e) => console.log(`[tunnel] conn#${i + 1} error: ${e.message}`));

  const socks = new Socks5Server({
    client: pool,
    host: listenHost,
    port: listenPort,
    // visited hosts stay out of the log unless asked for
    log: args.verbose ? (m) => console.log(`[socks] ${m}`) : () => {},
  });
  const addr = await socks.listen();
  console.log(`[socks] SOCKS5/HTTP proxy listening on ${addr.host}:${addr.port}`);
  console.log(`[tunnel] connecting to ${server} (${pool.size} conn${pool.size > 1 ? 's' : ''}) ...`);
  pool.start();

  let stopping = false;
  const shutdown = async () => {
    if (stopping) return;
    stopping = true;
    console.log('\n[skyray] shutting down');
    try { await socks.close(); } catch (e) {}
    pool.stop();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((e) => { console.error(e); process.exit(1); });
