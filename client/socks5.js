'use strict';

/**
 * Local SOCKS5 front-end. Turns SOCKS5 CONNECT requests into tunnel streams.
 * TCP CONNECT and UDP ASSOCIATE are supported.
 */

const net = require('node:net');
const proto = require('../lib/protocol.js');
const { attachPipe } = require('./pipe.js');
const { handleHttpProxy } = require('./http-proxy.js');

const SOCKS = Object.freeze({
  GENERAL: 1,
  NOT_ALLOWED: 2,
  NET_UNREACH: 3,
  HOST_UNREACH: 4,
  REFUSED: 5,
  TTL: 6,
  CMD_UNSUPPORTED: 7,
  ATYP_UNSUPPORTED: 8,
});

function socksReplyCode(tunnelCode) {
  switch (tunnelCode) {
    case proto.ERR.REFUSED: return SOCKS.REFUSED;
    case proto.ERR.TIMEOUT: return SOCKS.TTL;
    case proto.ERR.HOST_UNREACHABLE: return SOCKS.HOST_UNREACH;
    case proto.ERR.NET_UNREACHABLE: return SOCKS.NET_UNREACH;
    case proto.ERR.NOT_ALLOWED: return SOCKS.NOT_ALLOWED;
    default: return SOCKS.GENERAL;
  }
}

function formatIPv6(b) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(b.readUInt16BE(i).toString(16));
  return groups.join(':');
}

function parseIPv6Groups(host) {
  const idx = host.indexOf('::');
  const left = idx >= 0 ? host.slice(0, idx) : host;
  const right = idx >= 0 ? host.slice(idx + 2) : null;
  const l = left ? left.split(':') : [];
  const r = right !== null ? (right ? right.split(':') : []) : null;
  const groups = r === null ? l : [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r];
  if (groups.length !== 8) return null;
  const nums = [];
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

/** RFC 1928 UDP reply header: RSV(2) FRAG(1) ATYP ADDR PORT + data */
function udpReplyFrame(host, port, data) {
  let addr;
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) {
    addr = Buffer.from([1, ...host.split('.').map((x) => Number(x) & 0xff)]);
  } else if (host.includes(':')) {
    const g = parseIPv6Groups(host);
    if (!g) return null;
    addr = Buffer.alloc(17);
    addr[0] = 4;
    for (let i = 0; i < 8; i++) addr.writeUInt16BE(g[i], 1 + i * 2);
  } else {
    const hb = Buffer.from(host, 'utf8');
    if (hb.length > 255) return null;
    addr = Buffer.concat([Buffer.from([3, hb.length]), hb]);
  }
  const pb = Buffer.allocUnsafe(2);
  pb.writeUInt16BE(port, 0);
  return Buffer.concat([Buffer.from([0, 0, 0]), addr, pb, data]);
}

/** RFC 1928 UDP request header -> { host, port, data } or null */
function parseUdpRequest(msg) {
  if (msg.length < 4) return null;
  if (msg[0] !== 0 || msg[1] !== 0 || msg[2] !== 0) return null; // fragmentation not supported
  const atyp = msg[3];
  let off = 4;
  let host;
  if (atyp === 1) {
    if (msg.length < off + 4 + 2) return null;
    host = `${msg[off]}.${msg[off + 1]}.${msg[off + 2]}.${msg[off + 3]}`;
    off += 4;
  } else if (atyp === 4) {
    if (msg.length < off + 16 + 2) return null;
    host = formatIPv6(msg.subarray(off, off + 16));
    off += 16;
  } else if (atyp === 3) {
    const n = msg[off];
    if (msg.length < off + 1 + n + 2) return null;
    host = msg.subarray(off + 1, off + 1 + n).toString('utf8');
    off += 1 + n;
  } else {
    return null;
  }
  const port = msg.readUInt16BE(off);
  off += 2;
  const data = msg.subarray(off);
  if (!host || port < 1 || !data.length) return null;
  return { host, port, data };
}

class Socks5Server {
  constructor({ client, host = '127.0.0.1', port = 1080, allowRemote = false, log = () => {} } = {}) {
    if (!client) throw new Error('Socks5Server: client is required');
    this.client = client;
    this.host = host;
    this.port = port;
    this.allowRemote = !!allowRemote;
    this.log = log;
    this.server = null;
    this.sockets = new Set();
  }

  listen() {
    return new Promise((resolve, reject) => {
      // allowHalfOpen: a local FIN from the app must NOT close our writable side,
      // otherwise the response would be lost (half-close semantics).
      const server = net.createServer({ allowHalfOpen: true }, (sock) => this._handle(sock));
      this.server = server;
      server.on('error', reject);
      server.listen(this.port, this.host, () => {
        server.removeListener('error', reject);
        server.on('error', (e) => this.log('socks server error: ' + e.message));
        const a = server.address();
        resolve({ host: a.address, port: a.port });
      });
    });
  }

  close() {
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      for (const s of this.sockets) { try { s.destroy(); } catch (e) {} }
      this.sockets.clear();
      const server = this.server;
      this.server = null;
      server.close(() => resolve());
    });
  }

  _handle(socket) {
    const ra = socket.remoteAddress || '';
    if (!this.allowRemote && !(ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1')) {
      socket.destroy();
      return;
    }
    this.sockets.add(socket);
    socket.on('close', () => this.sockets.delete(socket));
    socket.on('error', () => {});

    let buf = Buffer.alloc(0);
    let stage = 'greeting';

    const reply = (code) => {
      if (socket.destroyed) return;
      try { socket.write(Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0])); } catch (e) {}
    };

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      // Not SOCKS5 (first byte 0x05)? Then it's an HTTP proxy client (CONNECT / absolute-form).
      if (stage === 'greeting' && buf.length >= 1 && buf[0] !== 5) {
        socket.removeListener('data', onData);
        stage = 'http';
        this.log('HTTP proxy');
        handleHttpProxy(socket, buf, this.client, this.log);
        return;
      }
      for (;;) {
        if (stage === 'greeting') {
          if (buf.length < 2) return;
          if (buf[0] !== 5) return socket.destroy();
          const n = buf[1];
          if (buf.length < 2 + n) return;
          const methods = buf.subarray(2, 2 + n);
          buf = buf.subarray(2 + n);
          if (!methods.includes(0)) {
            try { socket.end(Buffer.from([5, 0xff])); } catch (e) {}
            return;
          }
          socket.write(Buffer.from([5, 0]));
          stage = 'request';
          continue;
        }

        if (stage === 'request') {
          if (buf.length < 4) return;
          if (buf[0] !== 5) return socket.destroy();
          const cmd = buf[1];
          const atyp = buf[3];
          let addrLen;
          if (atyp === 1) addrLen = 4;
          else if (atyp === 4) addrLen = 16;
          else if (atyp === 3) {
            if (buf.length < 5) return;
            addrLen = 1 + buf[4];
          } else {
            reply(SOCKS.ATYP_UNSUPPORTED);
            return socket.end();
          }
          const total = 4 + addrLen + 2;
          if (buf.length < total) return;

          let host;
          if (atyp === 1) host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
          else if (atyp === 4) host = formatIPv6(buf.subarray(4, 20));
          else host = buf.subarray(5, 5 + buf[4]).toString('utf8');
          const port = buf.readUInt16BE(4 + addrLen);
          const leftover = buf.subarray(total);
          buf = Buffer.alloc(0);

          if (cmd === 3) {
            // UDP ASSOCIATE (RFC 1928): relay datagrams through the tunnel.
            socket.removeListener('data', onData);
            stage = 'udp';
            socket.on('data', () => {});
            this.log('UDP ASSOCIATE');
            this._startUdpAssociate(socket);
            return;
          }
          if (cmd !== 1) {
            reply(SOCKS.CMD_UNSUPPORTED);
            return socket.end();
          }

          socket.removeListener('data', onData);
          socket.pause();
          stage = 'tunnel';
          this.log(`CONNECT ${host}:${port}`);
          this._openTunnel(socket, host, port, leftover);
          return;
        }

        return;
      }
    };

    socket.on('data', onData);
  }

  _startUdpAssociate(control) {
    const dgram = require('node:dgram');
    let closed = false;
    let relay = null;
    let session = null;
    let appAddr = null;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      try { if (session) session.close(); } catch (e) {}
      try { if (relay) relay.close(); } catch (e) {}
      session = null;
      relay = null;
    };

    control.on('close', cleanup);
    control.on('end', cleanup);
    control.on('error', cleanup);

    relay = dgram.createSocket('udp4');
    relay.on('error', cleanup);
    relay.bind(0, '127.0.0.1', () => {
      if (closed) return;
      const port = relay.address().port;
      try {
        control.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, (port >> 8) & 0xff, port & 0xff]));
      } catch (e) {}
    });

    relay.on('message', (msg, rinfo) => {
      if (closed) return;
      if (appAddr && (appAddr.port !== rinfo.port || appAddr.address !== rinfo.address)) return;
      appAddr = rinfo;
      const d = parseUdpRequest(msg);
      if (!d) return;
      if (!session) {
        try {
          session = this.client.openUdp();
        } catch (e) {
          return;
        }
        session.on('data', (host, port, data) => {
          if (closed || !appAddr) return;
          const frame = udpReplyFrame(host, port, data);
          if (frame) {
            try { relay.send(frame, appAddr.port, appAddr.address); } catch (e) {}
          }
        });
        session.on('close', cleanup);
      }
      session.send(d.host, d.port, d.data);
    });
  }

  _openTunnel(socket, host, port, leftover) {
    const reply = (code) => {
      if (socket.destroyed) return;
      try { socket.write(Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0])); } catch (e) {}
    };

    this.client.openStream(host, port).then((stream) => {
      if (socket.destroyed) { stream.destroy(); return; }
      reply(0);
      socket.setNoDelay(true);
      attachPipe(socket, stream, leftover);
    }).catch((err) => {
      reply(socksReplyCode(err && err.tunnelCode));
      try { socket.end(); } catch (e) {}
    });
  }
}

module.exports = { Socks5Server, socksReplyCode, SOCKS };
