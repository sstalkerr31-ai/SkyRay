'use strict';

/**
 * End-to-end test: target servers <- tunnel server <- WS <- tunnel client <- SOCKS5 <- test.
 * Run: node test/e2e.js
 */

const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const assert = require('node:assert');
const WebSocket = require('ws');
const { WebSocketServer } = require('ws');

const { attachTunnel } = require('../server/tunnel.js');
const { TunnelClient } = require('../client/tunnel-client.js');
const { TunnelPool } = require('../client/pool.js');
const { Socks5Server } = require('../client/socks5.js');
const proto = require('../lib/protocol.js');

const PSK = 'hex:' + crypto.randomBytes(32).toString('hex');
const WS_PATH = '/account/ws';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function listen(server, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => resolve(server.address().port));
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    if (!server) return resolve();
    let done = false;
    const fin = () => { if (!done) { done = true; resolve(); } };
    try { server.close(fin); } catch (e) { fin(); }
    setTimeout(fin, 500).unref();
  });
}

function socksConnect(proxyPort, host, port) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, '127.0.0.1');
    let state = 'greet';
    let buf = Buffer.alloc(0);
    const fail = (e) => { sock.destroy(); reject(e); };
    sock.on('error', fail);
    sock.on('connect', () => sock.write(Buffer.from([5, 1, 0])));
    const onData = (d) => {
      buf = Buffer.concat([buf, d]);
      if (state === 'greet') {
        if (buf.length < 2) return;
        if (buf[0] !== 5 || buf[1] !== 0) return fail(new Error('bad greeting reply'));
        buf = buf.subarray(2);
        state = 'reply';
        const hb = Buffer.from(host, 'utf8');
        const req = Buffer.concat([Buffer.from([5, 1, 0, 3, hb.length]), hb, Buffer.from([port >> 8, port & 0xff])]);
        sock.write(req);
      }
      if (state === 'reply') {
        if (buf.length < 4) return;
        const rep = buf[1];
        const atyp = buf[3];
        const need = atyp === 1 ? 10 : atyp === 4 ? 22 : 7 + buf[4];
        if (buf.length < need) return;
        state = 'done';
        sock.removeListener('data', onData);
        sock.removeListener('error', fail);
        sock.on('error', () => {});
        resolve({ socket: sock, rep, leftover: buf.subarray(need) });
      }
    };
    sock.on('data', onData);
    sock.on('close', () => { if (state !== 'done') reject(new Error('closed before socks reply')); });
  });
}

function readAll(socket) {
  return new Promise((resolve) => {
    const chunks = [];
    let done = false;
    const finish = () => { if (done) return; done = true; resolve(Buffer.concat(chunks)); };
    socket.on('data', (d) => chunks.push(d));
    socket.on('end', finish);
    socket.on('close', finish);
    socket.on('error', finish);
    socket.resume();
  });
}

async function main() {
  // ---------------- target servers
  const httpTarget = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'close' });
    res.end('OK ' + req.url);
  });
  const httpPort = await listen(httpTarget);

  const echoTarget = net.createServer((s) => {
    s.on('error', () => {});
    s.on('data', (d) => s.write(d));
    s.on('end', () => s.end());
  });
  const echoPort = await listen(echoTarget);

  const closerTarget = net.createServer((s) => {
    let len = 0;
    s.on('error', () => {});
    s.on('data', (d) => { len += d.length; });
    s.on('end', () => { s.end('GOT:' + len); });
  });
  const closerPort = await listen(closerTarget);

  // ---------------- tunnel server
  const httpServer = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  const wss = new WebSocketServer({ server: httpServer, path: WS_PATH, maxPayload: 256 * 1024 });
  attachTunnel(wss, { psk: PSK, allowPrivate: true, handshakeTimeoutMs: 300, log: () => {} });
  const serverPort = await listen(httpServer);
  const wsUrl = `ws://127.0.0.1:${serverPort}${WS_PATH}`;

  // ---------------- client + SOCKS5
  const client = new TunnelClient({ url: wsUrl, psk: PSK, pingIntervalMs: 1000 });
  client.on('error', () => {});
  const ready = new Promise((resolve) => client.on('state', (s) => { if (s === 'ready') resolve(); }));
  client.start();
  await Promise.race([
    ready,
    sleep(3000).then(() => { throw new Error('client did not become ready'); }),
  ]);
  const socks = new Socks5Server({ client, host: '127.0.0.1', port: 0 });
  const socksPort = (await socks.listen()).port;

  // 1) HTTP through the tunnel
  {
    const c = await socksConnect(socksPort, '127.0.0.1', httpPort);
    assert.equal(c.rep, 0, 'socks connect to http target failed');
    const respP = readAll(c.socket);
    c.socket.write('GET /hello HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n');
    const resp = (await respP).toString('utf8');
    assert.match(resp, /^HTTP\/1\.1 200/);
    assert.ok(resp.includes('OK /hello') && resp.trimEnd().endsWith('0'), 'unexpected http body: ' + JSON.stringify(resp.slice(-60)));
    console.log('PASS 1: HTTP request through tunnel');
  }

  // 2) 2 MiB echo integrity + half-close
  {
    const c = await socksConnect(socksPort, '127.0.0.1', echoPort);
    assert.equal(c.rep, 0, 'socks connect to echo target failed');
    const payload = crypto.randomBytes(2 * 1024 * 1024);
    const rxP = readAll(c.socket);
    for (let off = 0; off < payload.length; off += 65536) c.socket.write(payload.subarray(off, off + 65536));
    c.socket.end();
    const rx = await rxP;
    assert.equal(rx.length, payload.length, 'echo length mismatch');
    const h1 = crypto.createHash('sha256').update(rx).digest();
    const h2 = crypto.createHash('sha256').update(payload).digest();
    assert.ok(h1.equals(h2), 'echo hash mismatch');
    console.log('PASS 2: 2 MiB echo integrity + half-close');
  }

  // 3) half-close: target answers only after FIN
  {
    const c = await socksConnect(socksPort, '127.0.0.1', closerPort);
    assert.equal(c.rep, 0);
    const rxP = readAll(c.socket);
    c.socket.write(Buffer.alloc(100000, 0x61));
    c.socket.end();
    const rx = (await rxP).toString();
    assert.equal(rx, 'GOT:100000');
    console.log('PASS 3: half-close response');
  }

  // 4) refused target -> SOCKS reply 5
  {
    const tmp = net.createServer();
    const deadPort = await listen(tmp);
    await closeServer(tmp);
    const c = await socksConnect(socksPort, '127.0.0.1', deadPort);
    assert.equal(c.rep, 5, 'expected SOCKS reply 5 (refused), got ' + c.rep);
    c.socket.destroy();
    console.log('PASS 4: refused target mapped to SOCKS reply 5');
  }

  // 5) wrong PSK rejected, good tunnel keeps working
  {
    const badClient = new TunnelClient({ url: wsUrl, psk: 'wrong-psk-wrong-psk', reconnectMinMs: 200, reconnectMaxMs: 400 });
    badClient.on('error', () => {});
    badClient.start();
    const badSocks = new Socks5Server({ client: badClient, host: '127.0.0.1', port: 0 });
    const badPort = (await badSocks.listen()).port;
    const c = await socksConnect(badPort, '127.0.0.1', httpPort);
    assert.notEqual(c.rep, 0, 'wrong PSK must not open a stream');
    c.socket.destroy();
    badClient.stop();
    await badSocks.close();

    await sleep(300);
    const c2 = await socksConnect(socksPort, '127.0.0.1', httpPort);
    assert.equal(c2.rep, 0);
    const rxP = readAll(c2.socket);
    c2.socket.write('GET /after HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n');
    const rx = (await rxP).toString('utf8');
    assert.ok(rx.includes('OK /after'), 'unexpected body: ' + JSON.stringify(rx.slice(-60)));
    console.log('PASS 5: wrong PSK rejected, good tunnel still works');
  }

  // 6) unauthenticated probes get nothing and are dropped
  {
    // 6a: silent probe
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      let gotMessage = false;
      const t = setTimeout(() => { try { ws.terminate(); } catch (e) {} reject(new Error('silent probe not dropped')); }, 2000);
      ws.on('message', () => { gotMessage = true; });
      ws.on('error', () => {});
      ws.on('close', () => {
        clearTimeout(t);
        if (gotMessage) reject(new Error('server sent data to a silent probe'));
        else resolve();
      });
    });

    // 6b: nothing without the PSK gets an answer, a replayed HELLO neither
    const answers = (frame) => new Promise((resolve) => {
      const ws = new WebSocket(wsUrl);
      let n = 0;
      ws.on('open', () => ws.send(frame));
      ws.on('message', () => { n++; });
      ws.on('error', () => {});
      ws.on('close', () => resolve(n));
    });
    const key = proto.parsePsk(PSK);
    const other = crypto.randomBytes(32);
    const now = Math.floor(Date.now() / 1000);
    assert.equal(await answers(Buffer.concat([Buffer.from([1, 1]), crypto.randomBytes(16)])), 0, 'v1 probe answered');
    assert.equal(await answers(crypto.randomBytes(58)), 0, 'garbage answered');
    assert.equal(await answers(proto.buildHello(other, crypto.randomBytes(16))), 0, 'wrong key answered');
    assert.equal(await answers(proto.buildHello(key, crypto.randomBytes(16), now - 3600)), 0, 'stale HELLO answered');
    const hello = proto.buildHello(key, crypto.randomBytes(16));
    const first = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
      first.on('open', () => first.send(hello));
      first.once('message', res);
      first.on('error', rej);
    });
    first.terminate();
    assert.equal(await answers(hello), 0, 'replayed HELLO answered');
    console.log('PASS 6: probes, wrong keys, stale and replayed HELLOs get nothing');
  }

  // 6c) default policy: the server's own localhost / LAN is unreachable
  {
    const hs = http.createServer();
    const w = new WebSocketServer({ server: hs, path: WS_PATH });
    const srv = attachTunnel(w, { psk: PSK });
    const port = await listen(hs);
    const c = new TunnelClient({ url: `ws://127.0.0.1:${port}${WS_PATH}`, psk: PSK, reconnect: false });
    c.on('error', () => {});
    await new Promise((resolve) => { c.on('state', (s) => { if (s === 'ready') resolve(); }); c.start(); });
    for (const host of ['127.0.0.1', 'localhost', '127.1', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1',
      '10.0.0.1', '169.254.169.254', '0.0.0.0', 'fd00::1']) {
      await assert.rejects(c.openStream(host, httpPort), (e) => e.tunnelCode === proto.ERR.NOT_ALLOWED, host);
    }
    for (const ip of ['93.184.216.34', '2606:4700::1111']) assert.ok(srv._isAllowed(ip), ip + ' must stay reachable');
    let hits = 0;
    const dgram = require('node:dgram');
    const sink = dgram.createSocket('udp4');
    await new Promise((res) => sink.bind(0, '127.0.0.1', res));
    sink.on('message', () => { hits++; });
    const u = c.openUdp();
    u.send('127.0.0.1', sink.address().port, Buffer.from('x'));
    u.send('localhost', sink.address().port, Buffer.from('x'));
    await sleep(300);
    assert.equal(hits, 0, 'UDP reached localhost');
    sink.close();
    c.stop();
    w.close();
    await closeServer(hs);
    assert.throws(() => new TunnelClient({ url: wsUrl, psk: 'short' }), /too short/);
    console.log('PASS 6c: private destinations blocked, weak PSK refused');
  }

  // 7) pool: 2 WS sessions, 8 parallel streams, integrity on each
  {
    const pool = new TunnelPool({ url: wsUrl, psk: PSK, conns: 2, pingIntervalMs: 2000 });
    pool.on('conn-error', () => {});
    const poolReady = new Promise((resolve) => pool.on('state', (s) => { if (s === 'ready') resolve(); }));
    pool.start();
    await Promise.race([
      poolReady,
      sleep(3000).then(() => { throw new Error('pool did not become ready'); }),
    ]);
    // wait until both sessions are ready, otherwise all streams land on one conn
    await Promise.race([
      (async () => { while (pool.clients.filter((c) => c.state === 'ready').length < 2) await sleep(20); })(),
      sleep(3000).then(() => { throw new Error('second pool conn did not become ready'); }),
    ]);
    const psocks = new Socks5Server({ client: pool, host: '127.0.0.1', port: 0 });
    const pport = (await psocks.listen()).port;

    const usedClients = new Set();
    for (const c of pool.clients) {
      const orig = c.openStream.bind(c);
      c.openStream = (h, p) => { usedClients.add(c); return orig(h, p); };
    }

    const jobs = [];
    for (let i = 0; i < 8; i++) {
      const payload = crypto.randomBytes(512 * 1024);
      jobs.push((async () => {
        const c = await socksConnect(pport, '127.0.0.1', echoPort);
        assert.equal(c.rep, 0, 'pool socks connect failed');
        const rxP = readAll(c.socket);
        for (let off = 0; off < payload.length; off += 65536) c.socket.write(payload.subarray(off, off + 65536));
        c.socket.end();
        const rx = await rxP;
        assert.equal(rx.length, payload.length, 'pool echo length mismatch');
        const h1 = crypto.createHash('sha256').update(rx).digest();
        const h2 = crypto.createHash('sha256').update(payload).digest();
        assert.ok(h1.equals(h2), 'pool echo hash mismatch');
      })());
    }
    await Promise.all(jobs);
    // with 2 sessions and 8 simultaneous streams both sessions must have carried some
    assert.equal(usedClients.size, 2, 'streams were not spread across pool connections');
    for (const c of pool.clients) assert.ok(c.streams.size === 0, 'streams leaked on pool conn');
    pool.stop();
    await psocks.close();
    console.log('PASS 7: pool (2 conns) 8 parallel streams integrity');
  }

  // 8) auto-reconnect after the server drops the WS connection
  {
    assert.equal(client.state, 'ready');
    const oldWs = client.ws;
    for (const ws of wss.clients) ws.terminate();
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => { client.removeListener('state', check); reject(new Error('client did not reconnect')); }, 5000);
      const check = () => {
        if (client.ws && client.ws !== oldWs && client.state === 'ready') {
          clearTimeout(t);
          client.removeListener('state', check);
          resolve();
        }
      };
      client.on('state', check);
      check();
    });
    const c = await socksConnect(socksPort, '127.0.0.1', httpPort);
    assert.equal(c.rep, 0, 'connect after reconnect failed');
    const rxP = readAll(c.socket);
    c.socket.write('GET /reconnected HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n');
    const rx = (await rxP).toString('utf8');
    assert.ok(rx.includes('OK /reconnected'), 'unexpected body after reconnect: ' + JSON.stringify(rx.slice(-60)));
    console.log('PASS 8: auto-reconnect after server drop');
  }

  // 9) the same port also speaks HTTP proxy: CONNECT
  {
    const s = net.connect(socksPort, '127.0.0.1');
    await new Promise((res, rej) => { s.once('connect', res); s.once('error', rej); });
    s.write(`CONNECT 127.0.0.1:${httpPort} HTTP/1.1\r\nHost: 127.0.0.1:${httpPort}\r\n\r\n`);
    let buf = Buffer.alloc(0);
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('CONNECT timeout')), 3000);
      const onData = (d) => {
        buf = Buffer.concat([buf, d]);
        if (buf.includes('\r\n\r\n')) { clearTimeout(t); s.removeListener('data', onData); resolve(); }
      };
      s.on('data', onData);
      s.once('error', (e) => { clearTimeout(t); reject(e); });
    });
    assert.match(buf.toString('latin1'), /^HTTP\/1\.1 200/);
    const rxP = readAll(s);
    s.write('GET /via-connect HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n');
    const rx = (await rxP).toString('utf8');
    assert.ok(rx.includes('OK /via-connect'), 'unexpected body: ' + JSON.stringify(rx.slice(-60)));
    console.log('PASS 9: HTTP proxy CONNECT on the same port');
  }

  // 10) the same port also speaks plain HTTP proxy (absolute-form request)
  {
    const resp = await new Promise((resolve, reject) => {
      const s = net.connect(socksPort, '127.0.0.1', () => {
        s.write(`GET http://127.0.0.1:${httpPort}/via-http-proxy HTTP/1.1\r\nHost: 127.0.0.1:${httpPort}\r\nConnection: close\r\n\r\n`);
      });
      const chunks = [];
      let done = false;
      const fin = () => { if (!done) { done = true; resolve(Buffer.concat(chunks).toString('utf8')); } };
      s.on('data', (d) => chunks.push(d));
      s.on('end', fin);
      s.on('close', fin);
      s.on('error', reject);
    });
    assert.match(resp, /^HTTP\/1\.1 200/);
    assert.ok(resp.includes('OK /via-http-proxy'), 'unexpected body: ' + JSON.stringify(resp.slice(-80)));
    console.log('PASS 10: plain HTTP proxy request on the same port');
  }

  // 11) connect-ip: the server hostname is unresolvable, the client dials the given IP
  {
    const c = new TunnelClient({
      url: `ws://skyray-no-such-host.invalid:${serverPort}${WS_PATH}`,
      psk: PSK,
      connectIp: '127.0.0.1',
      reconnect: false,
      pingIntervalMs: 2000,
    });
    c.on('error', () => {});
    const ready = new Promise((resolve) => c.on('state', (s) => { if (s === 'ready') resolve(); }));
    c.start();
    await Promise.race([
      ready,
      sleep(3000).then(() => { throw new Error('connect-ip client did not become ready'); }),
    ]);
    const s2 = new Socks5Server({ client: c, host: '127.0.0.1', port: 0 });
    const port2 = (await s2.listen()).port;
    const x = await socksConnect(port2, '127.0.0.1', httpPort);
    assert.equal(x.rep, 0, 'connect-ip stream open failed');
    const rxP = readAll(x.socket);
    x.socket.write('GET /via-connect-ip HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n');
    const rx = (await rxP).toString('utf8');
    assert.ok(rx.includes('OK /via-connect-ip'), 'unexpected body: ' + JSON.stringify(rx.slice(-60)));
    c.stop();
    await s2.close();
    console.log('PASS 11: connect-ip bypasses DNS for the server hostname');
  }

  // 12) SOCKS5 UDP ASSOCIATE: datagram echo through the tunnel
  {
    const dgram = require('node:dgram');
    const udpEcho = dgram.createSocket('udp4');
    await new Promise((res) => udpEcho.bind(0, '127.0.0.1', res));
    const echoUdpPort = udpEcho.address().port;
    udpEcho.on('message', (msg, rinfo) => {
      udpEcho.send(Buffer.concat([Buffer.from('echo:'), msg]), rinfo.port, rinfo.address);
    });

    const ctrl = net.connect(socksPort, '127.0.0.1');
    await new Promise((res, rej) => { ctrl.once('connect', res); ctrl.once('error', rej); });
    let cbuf = Buffer.alloc(0);
    const want = (n) => new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('socks ctrl timeout')), 3000);
      const onD = (d) => { cbuf = Buffer.concat([cbuf, d]); check(); };
      const check = () => {
        if (cbuf.length >= n) {
          const out = cbuf.subarray(0, n);
          cbuf = cbuf.subarray(n);
          clearTimeout(t);
          ctrl.removeListener('data', onD);
          resolve(out);
        }
      };
      ctrl.on('data', onD);
      check();
    });
    ctrl.write(Buffer.from([5, 1, 0]));
    let r = await want(2);
    assert.deepEqual([...r], [5, 0], 'socks greeting');
    ctrl.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0])); // UDP ASSOCIATE
    r = await want(10);
    assert.deepEqual([...r.subarray(0, 4)], [5, 0, 0, 1], 'UDP ASSOCIATE reply: ' + r.toString('hex'));
    const relayPort = r.readUInt16BE(8);
    assert.ok(relayPort > 0, 'relay port');

    const app = dgram.createSocket('udp4');
    await new Promise((res) => app.bind(0, '127.0.0.1', res));
    const got = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('udp echo timeout')), 4000);
      app.on('message', (msg) => { clearTimeout(t); resolve(msg); });
    });
    const payload = Buffer.from('hello-udp-' + Date.now());
    const hdr = Buffer.from([0, 0, 0, 1, 127, 0, 0, 1, (echoUdpPort >> 8) & 0xff, echoUdpPort & 0xff]);
    app.send(Buffer.concat([hdr, payload]), relayPort, '127.0.0.1');
    const ans = await got;
    assert.equal(ans[3], 1, 'reply atyp ipv4');
    assert.equal(ans.readUInt16BE(8), echoUdpPort, 'reply source port');
    assert.equal(ans.subarray(10).toString(), 'echo:' + payload.toString(), 'udp payload');
    ctrl.destroy();
    app.close();
    udpEcho.close();
    console.log('PASS 12: SOCKS5 UDP ASSOCIATE echo through tunnel');
  }

  // ---------------- cleanup
  client.stop();
  await socks.close();
  try { wss.close(); } catch (e) {}
  await closeServer(httpServer);
  await closeServer(httpTarget);
  await closeServer(echoTarget);
  await closeServer(closerTarget);

  console.log('ALL TESTS PASSED');
}

main().then(() => process.exit(0)).catch((e) => {
  console.error('TEST FAILED:', e && e.stack || e);
  process.exit(1);
});
