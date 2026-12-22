'use strict';

/**
 * Local SOCKS5 front-end. Turns SOCKS5 CONNECT requests into tunnel streams.
 * Only TCP CONNECT is supported (UDP ASSOCIATE returns command-not-supported).
 */

const net = require('node:net');
const proto = require('../lib/protocol.js');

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

  _openTunnel(socket, host, port, leftover) {
    const reply = (code) => {
      if (socket.destroyed) return;
      try { socket.write(Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0])); } catch (e) {}
    };

    this.client.openStream(host, port).then((stream) => {
      if (socket.destroyed) { stream.destroy(); return; }
      reply(0);
      socket.setNoDelay(true);

      socket.on('data', (d) => stream.write(d));
      socket.on('end', () => stream.end());
      socket.on('close', () => stream.destroy());
      socket.on('error', () => {});

      stream.on('data', (d) => {
        if (socket.destroyed) return;
        const ok = socket.write(d);
        if (!ok) {
          stream.pauseRead();
          socket.once('drain', () => stream.resumeRead());
        }
      });
      stream.on('end', () => { if (!socket.destroyed) { try { socket.end(); } catch (e) {} } });
      stream.on('close', () => { if (!socket.destroyed) socket.destroy(); });
      stream.on('error', () => { if (!socket.destroyed) socket.destroy(); });

      if (leftover && leftover.length) stream.write(leftover);
      socket.resume();
    }).catch((err) => {
      reply(socksReplyCode(err && err.tunnelCode));
      try { socket.end(); } catch (e) {}
    });
  }
}

module.exports = { Socks5Server, socksReplyCode, SOCKS };
