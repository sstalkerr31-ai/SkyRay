'use strict';

/**
 * SkyRay server side.
 *
 * Attaches to an existing ws.WebSocketServer (in that-sky-server-fixed this is the
 * `/account/ws` endpoint created in src/requests/skyNetworkTcp.js). Every connection
 * must pass the PSK handshake; unauthenticated probes get no useful response and are
 * dropped after options.handshakeTimeoutMs.
 */

const net = require('node:net');
const dgram = require('node:dgram');
const dns = require('node:dns');
const os = require('node:os');
const crypto = require('node:crypto');
const proto = require('../lib/protocol.js');

const WS_OPEN = 1;

const DEFAULTS = {
  psk: null,
  maxStreams: 256,
  handshakeTimeoutMs: 5000,
  connectTimeoutMs: 10000,
  pingIntervalMs: 25000,
  udpIdleMs: 60000,
  maxUdp: 256,
  maxPending: 64,           // connections that have not authenticated yet
  maxSessions: 64,
  allowPrivate: false,      // true = clients may reach localhost / LAN of the server
  maxChunk: proto.MAX_DATA,
  highWater: 1024 * 1024, // pause reading from targets when ws send buffer grows past this
  lowWater: 256 * 1024,   // resume when it drains below this
  log: () => {},
};

// Destinations a tunnel client must not reach: the server itself, its LAN, cloud metadata.
function buildBlockList() {
  const list = new net.BlockList();
  for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
    ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]]) {
    list.addSubnet(a, p, 'ipv4');
  }
  for (const [a, p] of [['::', 96], ['64:ff9b::', 96], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]) {
    list.addSubnet(a, p, 'ipv6');
  }
  for (const ifaces of Object.values(os.networkInterfaces())) {
    for (const i of ifaces || []) {
      const addr = i.address.split('%')[0];
      if (net.isIP(addr)) list.addAddress(addr, net.isIP(addr) === 6 ? 'ipv6' : 'ipv4');
    }
  }
  return list;
}

function notAllowed() {
  return Object.assign(new Error('destination not allowed'), { code: 'ENOTALLOWED' });
}

class TunnelServer {
  constructor(options = {}) {
    this.opts = Object.assign({}, DEFAULTS, options);
    if (!this.opts.psk) throw new Error('tunnel: psk is required');
    this.psk = proto.requirePsk(this.opts.psk);
    this.connections = new Set();
    this.blockList = buildBlockList();
    this.seenNonces = new Map(); // clientNonce -> expiry (ms), replay protection
    this.startSec = Math.floor(Date.now() / 1000);
  }

  _isAllowed(ip) {
    if (this.opts.allowPrivate) return true;
    const family = net.isIP(ip);
    if (!family || ip.includes('%')) return false;
    return !this.blockList.check(ip, family === 6 ? 'ipv6' : 'ipv4');
  }

  /** dns.lookup that only returns permitted addresses (checked at connect time: no rebinding). */
  _lookup(hostname, options, cb) {
    if (typeof options === 'function') { cb = options; options = {}; }
    dns.lookup(hostname, { all: true, family: options.family || 0 }, (err, addrs) => {
      if (err) return cb(err);
      const ok = addrs.filter((a) => this._isAllowed(a.address));
      if (!ok.length) return cb(notAllowed());
      if (options.all) return cb(null, ok);
      return cb(null, ok[0].address, ok[0].family);
    });
  }

  /** A HELLO is fresh if it is recent, newer than this process and never seen before. */
  _isFresh({ timeSec, clientNonce }) {
    const now = Date.now();
    if (timeSec < this.startSec || Math.abs(now / 1000 - timeSec) > proto.MAX_CLOCK_SKEW_S) return false;
    for (const [n, exp] of this.seenNonces) {
      if (exp > now) break;
      this.seenNonces.delete(n);
    }
    const key = clientNonce.toString('hex');
    if (this.seenNonces.has(key)) return false;
    this.seenNonces.set(key, now + 2 * proto.MAX_CLOCK_SKEW_S * 1000 + 1000);
    return true;
  }

  /** Attach to an existing ws.WebSocketServer instance. */
  attach(wsServer) {
    wsServer.on('connection', (ws, req) => this._handleConnection(ws, req));
    return this;
  }

  _handleConnection(ws, req) {
    let pending = 0;
    for (const c of this.connections) if (c.state !== 'open') pending++;
    if (pending >= this.opts.maxPending) {
      ws.on('error', () => {});
      ws.terminate();
      return;
    }
    const conn = {
      ws,
      remote: (req && req.socket && req.socket.remoteAddress) || '?',
      state: 'hello', // hello -> open -> closed (or ignore)
      streams: new Map(),
      udp: new Map(),
      alive: true,
      pausedAll: false,
      transportPaused: 0,
      sendKey: null,
      recvKey: null,
      sendSeq: null,
      recvSeq: null,
      hsTimer: null,
      pingTimer: null,
    };
    this.connections.add(conn);

    conn.hsTimer = setTimeout(() => {
      if (conn.state !== 'open') this._drop(conn);
    }, this.opts.handshakeTimeoutMs);

    ws.on('pong', () => { conn.alive = true; });

    ws.on('message', (data, isBinary) => {
      if (conn.state === 'closed') return;
      try {
        // Unauthenticated garbage is ignored; the handshake timer closes the connection,
        // so a probe cannot tell a wrong guess from silence.
        if (conn.state === 'ignore') return;
        if (conn.state === 'hello') {
          conn.state = 'ignore';
          if (!isBinary) return;
          const hello = proto.parseHello(this.psk, Buffer.from(data));
          if (!this._isFresh(hello)) return;
          let sessions = 0;
          for (const c of this.connections) if (c.state === 'open') sessions++;
          if (sessions >= this.opts.maxSessions) return;
          const serverNonce = crypto.randomBytes(proto.NONCE_LEN);
          const keys = proto.deriveKeys(this.psk, hello.clientNonce, serverNonce);
          conn.sendKey = keys.s2c;
          conn.recvKey = keys.c2s;
          conn.sendSeq = proto.createNonceState(keys.s2c);
          conn.recvSeq = proto.createNonceState(keys.c2s);
          conn.state = 'open';
          clearTimeout(conn.hsTimer);
          conn.ws.send(proto.buildChallenge(this.psk, hello.clientNonce, serverNonce));
          this._startKeepalive(conn);
          this.opts.log(`tunnel session opened from ${conn.remote}`);
          return;
        }
        if (!isBinary) return this._drop(conn);
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);

        let inner;
        try {
          inner = proto.open(conn.recvKey, conn.recvSeq, buf);
        } catch (e) {
          return this._drop(conn);
        }
        this._onMsg(conn, proto.decodeMsg(inner));
      } catch (e) {
        if (conn.state !== 'ignore') this._drop(conn);
      }
    });

    ws.on('error', () => this._drop(conn));
    ws.on('close', () => this._cleanup(conn));
  }

  _startKeepalive(conn) {
    conn.pingTimer = setInterval(() => {
      if (conn.ws.readyState !== WS_OPEN) return;
      if (!conn.alive) return this._drop(conn);
      conn.alive = false;
      try { conn.ws.ping(); } catch (e) {}
    }, this.opts.pingIntervalMs);
  }

  _onMsg(conn, { type, streamId, payload }) {
    switch (type) {
      case proto.MSG.OPEN: return this._openStream(conn, streamId, payload);
      case proto.MSG.DATA: return this._onData(conn, streamId, payload);
      case proto.MSG.FIN: {
        const s = conn.streams.get(streamId);
        if (s && s.opened && !s.closed && s.socket && !s.socket.destroyed) s.socket.end();
        return;
      }
      case proto.MSG.DGRAM: return this._onDatagram(conn, streamId, payload);
      case proto.MSG.CLOSE: {
        const s = conn.streams.get(streamId);
        if (s) {
          this._closeStream(conn, s);
        } else {
          this._closeUdp(conn, streamId);
        }
        return;
      }
      default:
        return; // ignore unknown types
    }
  }

  _openStream(conn, streamId, payload) {
    if (conn.streams.has(streamId)) return this._drop(conn); // protocol violation
    if (conn.streams.size >= this.opts.maxStreams) {
      return this._sendMsg(conn, proto.MSG.OPEN_ERR, streamId,
        proto.encodeOpenErr(proto.ERR.TOO_MANY_STREAMS, 'too many streams'));
    }
    let target;
    try {
      target = proto.decodeOpen(payload);
    } catch (e) {
      return this._drop(conn);
    }

    const stream = {
      id: streamId,
      socket: null,
      opened: false,
      closed: false,
      finSent: false,
      wasPaused: false,
      pausedWrite: false,
      connectTimer: null,
    };
    conn.streams.set(streamId, stream);

    if (net.isIP(target.host) && !this._isAllowed(target.host)) {
      return this._failStream(conn, stream, proto.ERR.NOT_ALLOWED, 'destination not allowed');
    }
    const socket = net.connect({ host: target.host, port: target.port, lookup: this._lookup.bind(this) });
    stream.socket = socket;
    socket.setNoDelay(true);

    stream.connectTimer = setTimeout(() => {
      if (!stream.opened) this._failStream(conn, stream, proto.ERR.TIMEOUT, 'connect timeout');
    }, this.opts.connectTimeoutMs);

    socket.on('connect', () => {
      if (stream.closed) { socket.destroy(); return; }
      clearTimeout(stream.connectTimer);
      stream.opened = true;
      this._sendMsg(conn, proto.MSG.OPEN_OK, streamId, proto.EMPTY);
    });

    socket.on('data', (chunk) => {
      if (stream.closed) return;
      for (let off = 0; off < chunk.length; off += this.opts.maxChunk) {
        const part = chunk.subarray(off, Math.min(off + this.opts.maxChunk, chunk.length));
        this._sendMsg(conn, proto.MSG.DATA, streamId, part, () => this._maybeResume(conn));
      }
      if (conn.ws.bufferedAmount > this.opts.highWater) this._pauseAll(conn);
    });

    socket.on('end', () => {
      if (stream.closed || stream.finSent) return;
      stream.finSent = true;
      this._sendMsg(conn, proto.MSG.FIN, streamId, proto.EMPTY);
    });

    socket.on('error', (err) => {
      if (stream.closed || stream.opened) return; // opened streams are finalized by 'close'
      const code =
        err.code === 'ENOTALLOWED' ? proto.ERR.NOT_ALLOWED :
        err.code === 'ECONNREFUSED' ? proto.ERR.REFUSED :
        err.code === 'ENOTFOUND' || err.code === 'EHOSTUNREACH' || err.code === 'EAI_AGAIN' ? proto.ERR.HOST_UNREACHABLE :
        err.code === 'ENETUNREACH' ? proto.ERR.NET_UNREACHABLE :
        proto.ERR.GENERAL;
      this._failStream(conn, stream, code, err.code || err.message || 'connect failed');
    });

    socket.on('close', () => {
      clearTimeout(stream.connectTimer);
      if (stream.pausedWrite) {
        stream.pausedWrite = false;
        this._resumeTransport(conn);
      }
      if (stream.closed) return;
      stream.closed = true;
      conn.streams.delete(streamId);
      this._sendMsg(conn, proto.MSG.CLOSE, streamId, proto.EMPTY, () => this._maybeResume(conn));
    });
  }

  _onData(conn, streamId, payload) {
    const s = conn.streams.get(streamId);
    if (!s || s.closed || !s.opened || !s.socket || s.socket.destroyed) return;
    const ok = s.socket.write(payload);
    if (!ok && !s.pausedWrite) {
      s.pausedWrite = true;
      this._pauseTransport(conn);
      s.socket.once('drain', () => {
        if (!s.pausedWrite) return;
        s.pausedWrite = false;
        this._resumeTransport(conn);
      });
    }
  }

  _onDatagram(conn, sessionId, payload) {
    let d;
    try {
      d = proto.decodeDatagram(payload);
    } catch (e) {
      return;
    }
    if (!d.data.length) return;
    let u = conn.udp.get(sessionId);
    if (!u) {
      if (conn.udp.size >= this.opts.maxUdp) return;
      u = { sock: null, last: Date.now(), timer: null, closed: false };
      conn.udp.set(sessionId, u);
      u.timer = setInterval(() => {
        if (u.closed) return;
        if (Date.now() - u.last > this.opts.udpIdleMs) this._closeUdp(conn, sessionId);
      }, Math.max(5000, Math.floor(this.opts.udpIdleMs / 4)));
      if (u.timer.unref) u.timer.unref();
    }
    u.last = Date.now();
    if (net.isIP(d.host)) {
      if (this._isAllowed(d.host)) this._sendDatagram(conn, sessionId, u, d.host, d);
      return;
    }
    this._lookup(d.host, { family: u.sock ? u.family : 0 }, (err, address) => {
      if (!err && !u.closed) this._sendDatagram(conn, sessionId, u, address, d);
    });
  }

  _sendDatagram(conn, sessionId, u, address, d) {
    if (!u.sock) {
      u.family = net.isIP(address);
      try {
        u.sock = dgram.createSocket(u.family === 6 ? 'udp6' : 'udp4');
      } catch (e) {
        return;
      }
      u.sock.on('message', (msg, rinfo) => {
        // drop datagrams while the tunnel is congested instead of buffering without limit
        if (u.closed || conn.ws.bufferedAmount > this.opts.highWater) return;
        u.last = Date.now();
        try {
          this._sendMsg(conn, proto.MSG.DGRAM, sessionId, proto.encodeDatagram(rinfo.address, rinfo.port, msg));
        } catch (e) {}
      });
      u.sock.on('error', () => this._closeUdp(conn, sessionId));
    }
    try {
      u.sock.send(d.data, d.port, address, () => {});
    } catch (e) {}
  }

  _closeUdp(conn, sessionId) {
    const u = conn.udp.get(sessionId);
    if (!u) return;
    u.closed = true;
    if (u.timer) clearInterval(u.timer);
    try { u.sock.close(); } catch (e) {}
    conn.udp.delete(sessionId);
  }

  _failStream(conn, stream, code, message) {
    if (stream.closed) return;
    stream.closed = true;
    clearTimeout(stream.connectTimer);
    conn.streams.delete(stream.id);
    if (stream.socket && !stream.socket.destroyed) stream.socket.destroy();
    this.opts.log(`open ${stream.id} failed: ${message}`);
    this._sendMsg(conn, proto.MSG.OPEN_ERR, stream.id, proto.encodeOpenErr(code, message));
  }

  _closeStream(conn, stream) {
    if (stream.closed) return;
    stream.closed = true;
    clearTimeout(stream.connectTimer);
    conn.streams.delete(stream.id);
    if (stream.socket && !stream.socket.destroyed) stream.socket.destroy();
  }

  _sendMsg(conn, type, streamId, payload, cb) {
    if (conn.ws.readyState !== WS_OPEN || !conn.sendKey) return;
    const frame = proto.seal(conn.sendKey, conn.sendSeq, proto.encodeMsg(type, streamId, payload));
    conn.ws.send(frame, cb);
  }

  _pauseAll(conn) {
    if (conn.pausedAll) return;
    conn.pausedAll = true;
    for (const s of conn.streams.values()) {
      if (s.socket && !s.socket.destroyed && s.opened && !s.closed) {
        s.wasPaused = true;
        s.socket.pause();
      }
    }
  }

  _maybeResume(conn) {
    if (!conn.pausedAll) return;
    if (conn.ws.bufferedAmount > this.opts.lowWater) return;
    conn.pausedAll = false;
    for (const s of conn.streams.values()) {
      if (s.wasPaused && s.socket && !s.socket.destroyed) {
        s.wasPaused = false;
        s.socket.resume();
      }
    }
  }

  _pauseTransport(conn) {
    conn.transportPaused++;
    if (conn.transportPaused === 1 && typeof conn.ws.pause === 'function') {
      try { conn.ws.pause(); } catch (e) {}
    }
  }

  _resumeTransport(conn) {
    if (conn.transportPaused > 0) conn.transportPaused--;
    if (conn.transportPaused === 0 && typeof conn.ws.resume === 'function') {
      try { conn.ws.resume(); } catch (e) {}
    }
  }

  _drop(conn) {
    if (conn.state === 'closed') return;
    this._cleanup(conn);
    try { conn.ws.terminate(); } catch (e) {}
  }

  _cleanup(conn) {
    if (conn.state === 'closed') return;
    conn.state = 'closed';
    clearTimeout(conn.hsTimer);
    if (conn.pingTimer) { clearInterval(conn.pingTimer); conn.pingTimer = null; }
    for (const s of conn.streams.values()) {
      s.closed = true;
      clearTimeout(s.connectTimer);
      if (s.socket && !s.socket.destroyed) s.socket.destroy();
    }
    conn.streams.clear();
    for (const u of conn.udp.values()) {
      u.closed = true;
      if (u.timer) clearInterval(u.timer);
      try { u.sock.close(); } catch (e) {}
    }
    conn.udp.clear();
    this.connections.delete(conn);
  }
}

function attachTunnel(wsServer, options) {
  return new TunnelServer(options).attach(wsServer);
}

module.exports = { TunnelServer, attachTunnel };
