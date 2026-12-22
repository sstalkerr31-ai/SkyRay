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
  maxChunk: proto.MAX_DATA,
  highWater: 1024 * 1024, // pause reading from targets when ws send buffer grows past this
  lowWater: 256 * 1024,   // resume when it drains below this
  log: () => {},
};

class TunnelServer {
  constructor(options = {}) {
    this.opts = Object.assign({}, DEFAULTS, options);
    if (!this.opts.psk) throw new Error('tunnel: psk is required');
    this.psk = proto.parsePsk(this.opts.psk);
    this.connections = new Set();
  }

  /** Attach to an existing ws.WebSocketServer instance. */
  attach(wsServer) {
    wsServer.on('connection', (ws, req) => this._handleConnection(ws, req));
    return this;
  }

  _handleConnection(ws, req) {
    const conn = {
      ws,
      remote: (req && req.socket && req.socket.remoteAddress) || '?',
      state: 'hello', // hello -> auth -> open -> closed
      streams: new Map(),
      udp: new Map(),
      alive: true,
      pausedAll: false,
      transportPaused: 0,
      clientNonce: null,
      serverNonce: null,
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
        if (!isBinary) return this._drop(conn);
        const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);

        if (conn.state === 'hello') {
          const { clientNonce } = proto.parseHello(buf);
          conn.clientNonce = clientNonce;
          conn.serverNonce = crypto.randomBytes(proto.NONCE_LEN);
          conn.state = 'auth';
          conn.ws.send(proto.buildChallenge(this.psk, clientNonce, conn.serverNonce));
          return;
        }

        if (conn.state === 'auth') {
          const { mac } = proto.parseAuthOk(buf);
          const expect = proto.authMac(this.psk, conn.clientNonce, conn.serverNonce);
          if (!proto.safeEqual(expect, mac)) return this._drop(conn);
          const keys = proto.deriveKeys(this.psk, conn.clientNonce, conn.serverNonce);
          conn.sendKey = keys.s2c;
          conn.recvKey = keys.c2s;
          conn.sendSeq = proto.createNonceState(keys.s2c);
          conn.recvSeq = proto.createNonceState(keys.c2s);
          conn.state = 'open';
          clearTimeout(conn.hsTimer);
          this._startKeepalive(conn);
          this.opts.log(`tunnel session opened from ${conn.remote}`);
          return;
        }

        let inner;
        try {
          inner = proto.open(conn.recvKey, conn.recvSeq, buf);
        } catch (e) {
          return this._drop(conn);
        }
        this._onMsg(conn, proto.decodeMsg(inner));
      } catch (e) {
        this._drop(conn);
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

    const socket = net.connect({ host: target.host, port: target.port });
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
      let sock;
      try {
        sock = dgram.createSocket(net.isIP(d.host) === 6 ? 'udp6' : 'udp4');
      } catch (e) {
        return;
      }
      u = { sock, last: Date.now(), timer: null, closed: false };
      conn.udp.set(sessionId, u);
      sock.on('message', (msg, rinfo) => {
        if (u.closed) return;
        u.last = Date.now();
        try {
          this._sendMsg(conn, proto.MSG.DGRAM, sessionId, proto.encodeDatagram(rinfo.address, rinfo.port, msg));
        } catch (e) {}
      });
      sock.on('error', () => this._closeUdp(conn, sessionId));
      u.timer = setInterval(() => {
        if (u.closed) return;
        if (Date.now() - u.last > this.opts.udpIdleMs) this._closeUdp(conn, sessionId);
      }, Math.max(5000, Math.floor(this.opts.udpIdleMs / 4)));
      if (u.timer.unref) u.timer.unref();
    }
    u.last = Date.now();
    try {
      u.sock.send(d.data, d.port, d.host, () => {});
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
