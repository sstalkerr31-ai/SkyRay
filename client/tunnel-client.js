'use strict';

/**
 * SkyRay client: one WebSocket connection to the server, multiplexed streams
 * (SOCKS5 CONNECT requests are turned into streams by socks5.js).
 */

const crypto = require('node:crypto');
const net = require('node:net');
const EventEmitter = require('node:events');
const WebSocket = require('ws');
const proto = require('../lib/protocol.js');

const WS_OPEN = 1;
const MAX_STREAMS_PER_CONN = 512;

class TunnelStream extends EventEmitter {
  constructor(client, id) {
    super();
    this.client = client;
    this.id = id;
    this.closed = false;
    this.connecting = true;
    this._pending = null;
    this._readPaused = false;
  }

  write(chunk) {
    if (this.closed || this.connecting) return false;
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    for (let off = 0; off < buf.length; off += proto.MAX_DATA) {
      this.client._sendMsg(proto.MSG.DATA, this.id, buf.subarray(off, Math.min(off + proto.MAX_DATA, buf.length)));
    }
    return true;
  }

  end() {
    if (this.closed || this.connecting) return;
    this.client._sendMsg(proto.MSG.FIN, this.id, proto.EMPTY);
  }

  destroy() {
    if (this.closed) return;
    this._markClosed();
    this.client._sendMsg(proto.MSG.CLOSE, this.id, proto.EMPTY);
    this.client.streams.delete(this.id);
  }

  pauseRead() {
    if (this._readPaused || this.closed) return;
    this._readPaused = true;
    this.client._pauseTransport();
  }

  resumeRead() {
    if (!this._readPaused) return;
    this._readPaused = false;
    this.client._resumeTransport();
  }

  _markClosed() {
    if (this.closed) return;
    this.closed = true;
    if (this._readPaused) {
      this._readPaused = false;
      this.client._resumeTransport();
    }
  }

  _openOk() {
    if (this.closed) return;
    this.connecting = false;
    const p = this._pending;
    this._pending = null;
    if (p) p.resolve(this);
  }

  _openErr(code, message) {
    this.connecting = false;
    const err = new Error(message || 'open failed');
    err.tunnelCode = code;
    const p = this._pending;
    this._pending = null;
    this._markClosed();
    this.client.streams.delete(this.id);
    if (p) p.reject(err);
    else this.emit('error', err);
  }

  _onData(d) { this.emit('data', d); }
  _onFin() { this.emit('end'); }
  _onClose() {
    if (this.closed) return;
    this._markClosed();
    this.client.streams.delete(this.id);
    this.emit('close');
  }
}

class UdpSession extends EventEmitter {
  constructor(client, id) {
    super();
    this.client = client;
    this.id = id;
    this.closed = false;
  }

  send(host, port, data) {
    if (this.closed) return;
    let payload;
    try {
      payload = proto.encodeDatagram(host, port, data);
    } catch (e) {
      return;
    }
    this.client._sendMsg(proto.MSG.DGRAM, this.id, payload);
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.client._sendMsg(proto.MSG.CLOSE, this.id, proto.EMPTY);
    this.client.udpSessions.delete(this.id);
  }

  _onData(host, port, data) {
    if (!this.closed) this.emit('data', host, port, data);
  }

  _onClose() {
    if (this.closed) return;
    this.closed = true;
    this.client.udpSessions.delete(this.id);
    this.emit('close');
  }
}

class TunnelClient extends EventEmitter {
  constructor(options = {}) {
    super();
    if (!options.url) throw new Error('TunnelClient: url is required');
    this.url = options.url;
    this.psk = proto.requirePsk(options.psk);
    this.insecure = !!options.insecure;
    this.headers = options.headers || {};
    // connectIp: dial this IP instead of resolving the URL hostname. TLS SNI and
    // certificate verification still use the hostname (like curl --resolve).
    this.connectIp = options.connectIp || '';
    this.pingIntervalMs = options.pingIntervalMs || 25000;
    this.reconnect = options.reconnect !== false;
    this.reconnectMinMs = options.reconnectMinMs || 500;
    this.reconnectMaxMs = options.reconnectMaxMs || 15000;
    this.maxStreams = options.maxStreams || MAX_STREAMS_PER_CONN;

    this.ws = null;
    this.state = 'idle'; // idle | connecting | handshaking | ready | closed
    this.streams = new Map();
    this.udpSessions = new Map();
    this.nextStreamId = 1;
    this.sendKey = null;
    this.recvKey = null;
    this.sendSeq = null;
    this.recvSeq = null;

    this._handshake = null;
    this._pingTimer = null;
    this._reconnectTimer = null;
    this._backoff = this.reconnectMinMs;
    this._alive = true;
    this._transportPaused = 0;
    this._stopped = false;
  }

  start() {
    this._stopped = false;
    this._connect();
  }

  stop() {
    this._stopped = true;
    clearTimeout(this._reconnectTimer);
    this._reconnectTimer = null;
    this._clearPing();
    const ws = this.ws;
    this.ws = null;
    if (ws) { try { ws.close(); } catch (e) {} }
    this._failAllStreams(new Error('client stopped'));
    this._failAllUdp();
    this._setState('closed');
  }

  _setState(s) {
    if (this.state === s) return;
    this.state = s;
    this.emit('state', s);
  }

  _connect() {
    if (this._stopped) return;
    this._setState('connecting');
    this._handshake = { step: 'challenge' };
    let ws;
    try {
      const wsOpts = {
        rejectUnauthorized: !this.insecure,
        perMessageDeflate: false,
        maxPayload: 1024 * 1024,
        handshakeTimeout: 10000,
        headers: Object.assign({ 'User-Agent': 'Mozilla/5.0' }, this.headers),
      };
      if (this.connectIp) {
        const ip = this.connectIp;
        const fam = net.isIP(ip) || 4;
        wsOpts.lookup = (hostname, opts, cb) => {
          if (typeof opts === 'function') { cb = opts; opts = {}; }
          if (opts && opts.all) process.nextTick(cb, null, [{ address: ip, family: fam }]);
          else process.nextTick(cb, null, ip, fam);
        };
      }
      ws = new WebSocket(this.url, wsOpts);
    } catch (e) {
      this.emit('error', e);
      this._scheduleReconnect();
      return;
    }
    this.ws = ws;
    this._alive = true;

    ws.on('open', () => {
      if (this.ws !== ws) return;
      this._setState('handshaking');
      this._alive = true;
      try {
        const clientNonce = crypto.randomBytes(proto.NONCE_LEN);
        this._handshake = { step: 'challenge', clientNonce };
        ws.send(proto.buildHello(this.psk, clientNonce));
        clearTimeout(this._hsTimer);
        this._hsTimer = setTimeout(() => {
          if (this.ws === ws && this.state === 'handshaking') {
            this.emit('error', new Error('server did not answer: check PSK, clock and versions'));
            ws.terminate();
          }
        }, 10000);
        if (this._hsTimer.unref) this._hsTimer.unref();
      } catch (e) {
        try { ws.terminate(); } catch (e2) {}
      }
    });

    ws.on('message', (data, isBinary) => {
      if (this.ws !== ws) return;
      try {
        this._onMessage(ws, data, isBinary);
      } catch (e) {
        try { ws.terminate(); } catch (e2) {}
      }
    });

    ws.on('pong', () => { this._alive = true; });
    ws.on('error', (err) => { this.emit('error', err); });

    ws.on('close', () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this._clearPing();
      this.sendKey = null;
      this.recvKey = null;
      this.sendSeq = null;
      this.recvSeq = null;
      const hs = this._handshake;
      this._handshake = null;
      if (hs && hs.step !== 'ready') this.emit('error', new Error('handshake failed or connection closed'));
      this._failAllStreams(new Error('connection to tunnel server lost'));
      this._failAllUdp();
      if (!this._stopped && this.reconnect) this._scheduleReconnect();
      else if (this._stopped) this._setState('closed');
      else this._setState('idle');
    });
  }

  _scheduleReconnect() {
    if (this._stopped) return;
    const delay = this._backoff;
    this._backoff = Math.min(this._backoff * 2, this.reconnectMaxMs);
    this._setState('connecting');
    clearTimeout(this._reconnectTimer);
    this._reconnectTimer = setTimeout(() => this._connect(), delay);
    if (this._reconnectTimer.unref) this._reconnectTimer.unref();
  }

  _onMessage(ws, data, isBinary) {
    if (!isBinary) { ws.terminate(); return; }
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);

    if (this.state === 'handshaking') {
      const hs = this._handshake;
      if (!hs) { ws.terminate(); return; }
      if (hs.step === 'challenge') {
        const ch = proto.parseChallenge(buf);
        const expect = proto.challengeMac(this.psk, hs.clientNonce, ch.serverNonce);
        if (!proto.safeEqual(expect, ch.mac)) throw new Error('server failed authentication');
        const keys = proto.deriveKeys(this.psk, hs.clientNonce, ch.serverNonce);
        this.sendKey = keys.c2s;
        this.recvKey = keys.s2c;
        this.sendSeq = proto.createNonceState(keys.c2s);
        this.recvSeq = proto.createNonceState(keys.s2c);
        hs.step = 'ready';
        this._handshake = null;
        clearTimeout(this._hsTimer);
        this._backoff = this.reconnectMinMs;
        this._setState('ready');
        this._startPing();
        return;
      }
      ws.terminate();
      return;
    }

    if (this.state !== 'ready') return;

    let inner;
    try {
      inner = proto.open(this.recvKey, this.recvSeq, buf);
    } catch (e) {
      ws.terminate();
      return;
    }
    this._onTunnelMsg(proto.decodeMsg(inner));
  }

  _onTunnelMsg({ type, streamId, payload }) {
    if (type === proto.MSG.DGRAM) {
      const u = this.udpSessions.get(streamId);
      if (u) {
        try {
          const d = proto.decodeDatagram(payload);
          u._onData(d.host, d.port, d.data);
        } catch (e) {}
      }
      return;
    }
    const s = this.streams.get(streamId);
    if (!s) {
      if (type === proto.MSG.CLOSE) {
        const u = this.udpSessions.get(streamId);
        if (u) u._onClose();
      }
      return;
    }
    switch (type) {
      case proto.MSG.OPEN_OK:
        s._openOk();
        break;
      case proto.MSG.OPEN_ERR: {
        const e = proto.decodeOpenErr(payload);
        s._openErr(e.code, e.message);
        break;
      }
      case proto.MSG.DATA:
        if (!s.closed && !s.connecting) s._onData(payload);
        break;
      case proto.MSG.FIN:
        if (!s.closed) s._onFin();
        break;
      case proto.MSG.CLOSE:
        s._onClose();
        break;
      default:
        break;
    }
  }

  openStream(host, port) {
    if (this.state !== 'ready') {
      return Promise.reject(Object.assign(new Error('tunnel not connected'), { tunnelCode: proto.ERR.GENERAL }));
    }
    if (this.streams.size >= this.maxStreams) {
      return Promise.reject(Object.assign(new Error('too many streams'), { tunnelCode: proto.ERR.TOO_MANY_STREAMS }));
    }
    let id = this.nextStreamId;
    let guard = 0;
    while ((this.streams.has(id) || this.udpSessions.has(id)) && guard++ < 65536) id = (id + 2) >>> 0;
    if (id === 0) id = 1;
    this.nextStreamId = ((id + 2) >>> 0) || 1;

    let payload;
    try {
      payload = proto.encodeOpen(host, port);
    } catch (e) {
      return Promise.reject(Object.assign(e, { tunnelCode: proto.ERR.GENERAL }));
    }

    const stream = new TunnelStream(this, id);
    this.streams.set(id, stream);
    return new Promise((resolve, reject) => {
      stream._pending = { resolve, reject };
      try {
        this._sendMsg(proto.MSG.OPEN, id, payload);
      } catch (e) {
        this.streams.delete(id);
        reject(e);
      }
    });
  }

  openUdp() {
    if (this.state !== 'ready') {
      throw Object.assign(new Error('tunnel not connected'), { tunnelCode: proto.ERR.GENERAL });
    }
    let id = this.nextStreamId;
    let guard = 0;
    while ((this.streams.has(id) || this.udpSessions.has(id)) && guard++ < 65536) id = (id + 2) >>> 0;
    if (id === 0) id = 1;
    this.nextStreamId = ((id + 2) >>> 0) || 1;
    const session = new UdpSession(this, id);
    this.udpSessions.set(id, session);
    return session;
  }

  _sendMsg(type, streamId, payload) {
    if (!this.ws || this.ws.readyState !== WS_OPEN || !this.sendKey) return;
    const frame = proto.seal(this.sendKey, this.sendSeq, proto.encodeMsg(type, streamId, payload));
    this.ws.send(frame);
  }

  _failAllStreams(err) {
    for (const s of Array.from(this.streams.values())) {
      if (s.connecting) {
        s._openErr(err.tunnelCode || proto.ERR.GENERAL, err.message);
      } else {
        if (s.closed) continue;
        s._markClosed();
        this.streams.delete(s.id);
        s.emit('close');
      }
    }
    this.streams.clear();
  }

  _failAllUdp() {
    for (const u of Array.from(this.udpSessions.values())) {
      if (!u.closed) {
        u.closed = true;
        u.emit('close');
      }
    }
    this.udpSessions.clear();
  }

  _startPing() {
    this._clearPing();
    this._alive = true;
    this._pingTimer = setInterval(() => {
      if (!this.ws || this.ws.readyState !== WS_OPEN) return;
      if (!this._alive) { this.ws.terminate(); return; }
      this._alive = false;
      try { this.ws.ping(); } catch (e) {}
    }, this.pingIntervalMs);
  }

  _clearPing() {
    if (this._pingTimer) { clearInterval(this._pingTimer); this._pingTimer = null; }
  }

  _pauseTransport() {
    this._transportPaused++;
    if (this._transportPaused === 1 && this.ws && typeof this.ws.pause === 'function') {
      try { this.ws.pause(); } catch (e) {}
    }
  }

  _resumeTransport() {
    if (this._transportPaused > 0) this._transportPaused--;
    if (this._transportPaused === 0 && this.ws && typeof this.ws.resume === 'function') {
      try { this.ws.resume(); } catch (e) {}
    }
  }
}

module.exports = { TunnelClient, TunnelStream, UdpSession };
