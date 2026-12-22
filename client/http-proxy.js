'use strict';

/**
 * HTTP proxy on the same local port as SOCKS5 (multiplexed by the first byte:
 * 0x05 -> SOCKS5, anything else -> HTTP). Supports:
 *   - CONNECT host:port  (HTTPS through browsers / Windows system proxy)
 *   - plain HTTP proxy requests:  GET http://host/path HTTP/1.1  (rewritten to origin-form)
 */

const proto = require('../lib/protocol.js');
const { attachPipe } = require('./pipe.js');

const MAX_HEADER = 64 * 1024;

function parseHostPort(s) {
  if (!s) return null;
  if (s.startsWith('[')) {
    const i = s.indexOf(']');
    if (i < 0 || s[i + 1] !== ':') return null;
    const host = s.slice(1, i);
    const port = parseInt(s.slice(i + 2), 10);
    return host && port >= 1 && port <= 65535 ? { host, port } : null;
  }
  const i = s.lastIndexOf(':');
  if (i <= 0) return null;
  const host = s.slice(0, i);
  const port = parseInt(s.slice(i + 1), 10);
  return host && port >= 1 && port <= 65535 ? { host, port } : null;
}

function sendError(socket, code, reason) {
  if (socket.destroyed) return;
  const body = `${code} ${reason}\n`;
  try {
    socket.end(
      `HTTP/1.1 ${code} ${reason}\r\n` +
        'Content-Type: text/plain; charset=utf-8\r\n' +
        `Content-Length: ${Buffer.byteLength(body)}\r\n` +
        'Connection: close\r\n\r\n' +
        body
    );
  } catch (e) {}
}

function errorStatus(err) {
  return err && err.tunnelCode === proto.ERR.TIMEOUT ? [504, 'Gateway Timeout'] : [502, 'Bad Gateway'];
}

function handleHttpProxy(socket, firstChunk, client, log = () => {}) {
  let buf = firstChunk || Buffer.alloc(0);
  let finished = false;

  const cleanup = () => {
    finished = true;
    socket.removeListener('data', onData);
    socket.removeListener('end', onEnd);
    socket.removeListener('error', onError);
  };

  const onEnd = () => {
    if (finished) return;
    cleanup();
    try { socket.destroy(); } catch (e) {}
  };
  const onError = () => {
    if (finished) return;
    cleanup();
  };

  const onData = (chunk) => {
    if (finished) return;
    if (chunk && chunk.length) buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_HEADER) {
      cleanup();
      sendError(socket, 431, 'Request Header Fields Too Large');
      return;
    }
    const idx = buf.indexOf('\r\n\r\n');
    if (idx < 0) return;
    const head = buf.subarray(0, idx).toString('latin1');
    const leftover = buf.subarray(idx + 4);
    cleanup();
    socket.pause(); // keep any further bytes; attachPipe() resumes the socket
    handleRequest(head, leftover);
  };

  socket.on('data', onData);
  socket.on('end', onEnd);
  socket.on('error', onError);
  if (buf.length) onData(Buffer.alloc(0));

  function handleRequest(head, leftover) {
    const lines = head.split('\r\n');
    const parts = (lines[0] || '').split(' ');
    const method = parts[0] || '';
    const target = parts[1] || '';
    const version = parts[2] || 'HTTP/1.1';
    if (!method || !target) {
      sendError(socket, 400, 'Bad Request');
      return;
    }

    if (method.toUpperCase() === 'CONNECT') {
      const hp = parseHostPort(target);
      if (!hp) {
        sendError(socket, 400, 'Bad Request');
        return;
      }
      socket.setNoDelay(true);
      log(`HTTP CONNECT ${hp.host}:${hp.port}`);
      client.openStream(hp.host, hp.port).then((stream) => {
        if (socket.destroyed) { stream.destroy(); return; }
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        attachPipe(socket, stream, leftover);
      }).catch((err) => {
        const [code, reason] = errorStatus(err);
        sendError(socket, code, reason);
      });
      return;
    }

    // Plain HTTP proxy request: absolute-form URI -> origin-form, one request per connection.
    let url;
    try {
      url = new URL(target);
    } catch (e) {
      sendError(socket, 400, 'Bad Request');
      return;
    }
    if (url.protocol !== 'http:') {
      sendError(socket, 400, 'Bad Request');
      return;
    }
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const port = url.port ? parseInt(url.port, 10) : 80;
    const pathPart = (url.pathname || '/') + (url.search || '');

    const out = [`${method} ${pathPart} ${version}`];
    for (const line of lines.slice(1)) {
      if (!line) continue;
      const name = line.split(':', 1)[0].trim().toLowerCase();
      if (name === 'proxy-connection' || name === 'proxy-authorization' || name === 'connection') continue;
      out.push(line);
    }
    out.push('Connection: close');
    const payload = Buffer.from(out.join('\r\n') + '\r\n\r\n', 'latin1');

    log(`HTTP ${method} ${url.host}`);
    client.openStream(host, port).then((stream) => {
      if (socket.destroyed) { stream.destroy(); return; }
      socket.setNoDelay(true);
      stream.write(payload);
      attachPipe(socket, stream, leftover);
    }).catch((err) => {
      const [code, reason] = errorStatus(err);
      sendError(socket, code, reason);
    });
  }
}

module.exports = { handleHttpProxy };
