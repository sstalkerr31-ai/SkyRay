'use strict';

/**
 * SkyRay wire protocol, version 1.
 *
 * Handshake (plaintext WebSocket binary frames, client speaks first):
 *   1. C -> S  HELLO      [0x01][ver=1][clientNonce 16]
 *   2. S -> C  CHALLENGE  [0x02][ver=1][serverNonce 16][mac 32]
 *        mac = HMAC-SHA256(psk, "skyray/challenge/v1" | clientNonce | serverNonce)
 *   3. C -> S  AUTH_OK    [0x03][ver=1][mac 32]
 *        mac = HMAC-SHA256(psk, "skyray/auth/v1" | clientNonce | serverNonce)
 *
 * Session keys:
 *   HKDF-SHA256(psk, salt = clientNonce | serverNonce, info = "skyray/v1/keys") -> 64 bytes
 *   c2s = [0..32), s2c = [32..64)
 *
 * After AUTH_OK every frame is:
 *   AES-256-GCM(key, nonce = 4-byte prefix || 8-byte counter, aad = "skyray/v1")
 *   plaintext = [type u8][streamId u32 BE][payload...]
 *
 * Each direction has its own key and its own nonce state (random 4-byte prefix +
 * monotonically increasing 64-bit counter), so nonces are never reused and
 * replayed or reordered frames are rejected.
 */

const crypto = require('node:crypto');

const PROTO_VERSION = 1;

// Handshake frame types (plaintext, before session keys exist)
const HS = Object.freeze({
  HELLO: 0x01,
  CHALLENGE: 0x02,
  AUTH_OK: 0x03,
  ERROR: 0x7f,
});

// Inner (encrypted) message types
const MSG = Object.freeze({
  OPEN: 1,     // payload: encodeOpen(host, port)
  OPEN_OK: 2,  // payload: empty
  OPEN_ERR: 3, // payload: encodeOpenErr(code, message)
  DATA: 4,     // payload: raw bytes (<= MAX_DATA per frame)
  FIN: 5,      // half-close: sender will not send more data on this stream
  CLOSE: 6,    // full close / abort (also closes a UDP session)
  DGRAM: 7,    // UDP datagram in both directions: encodeDatagram(host, port, data)
});

// OPEN_ERR codes
const ERR = Object.freeze({
  GENERAL: 1,
  REFUSED: 2,
  TIMEOUT: 3,
  HOST_UNREACHABLE: 4,
  NET_UNREACHABLE: 5,
  NOT_ALLOWED: 6,
  TOO_MANY_STREAMS: 7,
});

const NONCE_LEN = 16;
const KEY_LEN = 32;
const MAC_LEN = 32;
const GCM_NONCE_LEN = 12;
const TAG_LEN = 16;
const MAX_DATA = 32 * 1024;
const AAD = Buffer.from('skyray/v1', 'ascii');
const EMPTY = Buffer.alloc(0);

function parsePsk(input) {
  if (Buffer.isBuffer(input)) {
    if (!input.length) throw new Error('PSK is empty');
    return input;
  }
  if (typeof input !== 'string' || input.length === 0) throw new Error('PSK is required');
  if (input.startsWith('hex:')) {
    const b = Buffer.from(input.slice(4), 'hex');
    if (!b.length) throw new Error('PSK hex is empty or invalid');
    return b;
  }
  if (input.startsWith('base64:')) {
    const b = Buffer.from(input.slice(7), 'base64');
    if (!b.length) throw new Error('PSK base64 is empty or invalid');
    return b;
  }
  return Buffer.from(input, 'utf8');
}

// ---------------------------------------------------------------- handshake

function buildHello(clientNonce) {
  if (!Buffer.isBuffer(clientNonce) || clientNonce.length !== NONCE_LEN) throw new Error('bad nonce length');
  const b = Buffer.allocUnsafe(2 + NONCE_LEN);
  b[0] = HS.HELLO;
  b[1] = PROTO_VERSION;
  clientNonce.copy(b, 2);
  return b;
}

function parseHello(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== 2 + NONCE_LEN || buf[0] !== HS.HELLO) throw new Error('bad HELLO');
  if (buf[1] !== PROTO_VERSION) throw new Error('unsupported protocol version ' + buf[1]);
  return { clientNonce: Buffer.from(buf.subarray(2)) };
}

function challengeMac(psk, clientNonce, serverNonce) {
  return crypto.createHmac('sha256', psk)
    .update('skyray/challenge/v1')
    .update(clientNonce)
    .update(serverNonce)
    .digest();
}

function authMac(psk, clientNonce, serverNonce) {
  return crypto.createHmac('sha256', psk)
    .update('skyray/auth/v1')
    .update(clientNonce)
    .update(serverNonce)
    .digest();
}

function buildChallenge(psk, clientNonce, serverNonce) {
  const b = Buffer.allocUnsafe(2 + NONCE_LEN + MAC_LEN);
  b[0] = HS.CHALLENGE;
  b[1] = PROTO_VERSION;
  serverNonce.copy(b, 2);
  challengeMac(psk, clientNonce, serverNonce).copy(b, 2 + NONCE_LEN);
  return b;
}

function parseChallenge(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== 2 + NONCE_LEN + MAC_LEN || buf[0] !== HS.CHALLENGE) {
    throw new Error('bad CHALLENGE');
  }
  if (buf[1] !== PROTO_VERSION) throw new Error('unsupported protocol version ' + buf[1]);
  return {
    serverNonce: Buffer.from(buf.subarray(2, 2 + NONCE_LEN)),
    mac: Buffer.from(buf.subarray(2 + NONCE_LEN)),
  };
}

function buildAuthOk(psk, clientNonce, serverNonce) {
  const b = Buffer.allocUnsafe(2 + MAC_LEN);
  b[0] = HS.AUTH_OK;
  b[1] = PROTO_VERSION;
  authMac(psk, clientNonce, serverNonce).copy(b, 2);
  return b;
}

function parseAuthOk(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== 2 + MAC_LEN || buf[0] !== HS.AUTH_OK) {
    throw new Error('bad AUTH_OK');
  }
  if (buf[1] !== PROTO_VERSION) throw new Error('unsupported protocol version ' + buf[1]);
  return { mac: Buffer.from(buf.subarray(2)) };
}

function deriveKeys(psk, clientNonce, serverNonce) {
  const salt = Buffer.concat([clientNonce, serverNonce]);
  const okm = Buffer.from(crypto.hkdfSync('sha256', psk, salt, 'skyray/v1/keys', KEY_LEN * 2));
  return { c2s: okm.subarray(0, KEY_LEN), s2c: okm.subarray(KEY_LEN) };
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------- AEAD

/**
 * Per-direction nonce state: 4-byte prefix (derived from the direction key, so
 * both ends compute the same value) + 64-bit counter. One state per (key,
 * direction); never share or reuse.
 */
function createNonceState(key) {
  const prefix = crypto.createHmac('sha256', key).update('skyray/v1/nonce-prefix').digest().subarray(0, 4);
  return { prefix: Buffer.from(prefix), counter: 0n };
}

function seal(key, seq, plaintext) {
  const nonce = Buffer.allocUnsafe(GCM_NONCE_LEN);
  seq.prefix.copy(nonce, 0);
  nonce.writeBigUInt64BE(seq.counter, 4);
  seq.counter += 1n;
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(AAD);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, ct, tag]);
}

function open(key, seq, frame) {
  if (!Buffer.isBuffer(frame) || frame.length < GCM_NONCE_LEN + TAG_LEN) throw new Error('frame too short');
  const nonce = frame.subarray(0, GCM_NONCE_LEN);
  if (!nonce.subarray(0, 4).equals(seq.prefix)) throw new Error('unexpected nonce prefix');
  if (nonce.readBigUInt64BE(4) !== seq.counter) throw new Error('unexpected frame counter');
  const tag = frame.subarray(frame.length - TAG_LEN);
  const ct = frame.subarray(GCM_NONCE_LEN, frame.length - TAG_LEN);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(AAD);
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  seq.counter += 1n; // advance only after successful authentication
  return pt;
}

// ---------------------------------------------------------------- inner messages

function encodeMsg(type, streamId, payload) {
  const p = payload && payload.length ? payload : EMPTY;
  const b = Buffer.allocUnsafe(5 + p.length);
  b[0] = type & 0xff;
  b.writeUInt32BE(streamId >>> 0, 1);
  p.copy(b, 5);
  return b;
}

function decodeMsg(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 5) throw new Error('inner message too short');
  return {
    type: buf[0],
    streamId: buf.readUInt32BE(1),
    payload: buf.subarray(5),
  };
}

function encodeOpen(host, port) {
  if (typeof host !== 'string' || host.length === 0) throw new Error('empty host');
  const h = Buffer.from(host, 'utf8');
  if (h.length > 255) throw new Error('host too long');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('bad port');
  const b = Buffer.allocUnsafe(1 + h.length + 2);
  b[0] = h.length;
  h.copy(b, 1);
  b.writeUInt16BE(port, 1 + h.length);
  return b;
}

function decodeOpen(payload) {
  if (!payload.length) throw new Error('empty OPEN payload');
  const hl = payload[0];
  if (payload.length < 1 + hl + 2) throw new Error('truncated OPEN payload');
  const host = payload.subarray(1, 1 + hl).toString('utf8');
  const port = payload.readUInt16BE(1 + hl);
  if (!host) throw new Error('empty host');
  if (port < 1 || port > 65535) throw new Error('bad port');
  return { host, port };
}

function encodeDatagram(host, port, data) {
  if (typeof host !== 'string' || host.length === 0) throw new Error('empty host');
  const h = Buffer.from(host, 'utf8');
  if (h.length > 255) throw new Error('host too long');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('bad port');
  const d = data && data.length ? data : EMPTY;
  const b = Buffer.allocUnsafe(1 + h.length + 2 + d.length);
  b[0] = h.length;
  h.copy(b, 1);
  b.writeUInt16BE(port, 1 + h.length);
  d.copy(b, 3 + h.length);
  return b;
}

function decodeDatagram(payload) {
  if (!payload || payload.length < 4) throw new Error('truncated datagram');
  const hl = payload[0];
  if (payload.length < 1 + hl + 2) throw new Error('truncated datagram');
  const host = payload.subarray(1, 1 + hl).toString('utf8');
  const port = payload.readUInt16BE(1 + hl);
  if (!host) throw new Error('empty host');
  if (port < 1 || port > 65535) throw new Error('bad port');
  return { host, port, data: payload.subarray(3 + hl) };
}

function encodeOpenErr(code, message) {
  const m = Buffer.from(String(message || ''), 'utf8').subarray(0, 200);
  const b = Buffer.allocUnsafe(1 + m.length);
  b[0] = code & 0xff;
  m.copy(b, 1);
  return b;
}

function decodeOpenErr(payload) {
  if (!payload.length) return { code: ERR.GENERAL, message: '' };
  return { code: payload[0], message: payload.subarray(1).toString('utf8') };
}

module.exports = {
  PROTO_VERSION,
  HS,
  MSG,
  ERR,
  EMPTY,
  MAX_DATA,
  NONCE_LEN,
  parsePsk,
  buildHello,
  parseHello,
  challengeMac,
  authMac,
  buildChallenge,
  parseChallenge,
  buildAuthOk,
  parseAuthOk,
  deriveKeys,
  safeEqual,
  createNonceState,
  seal,
  open,
  encodeMsg,
  decodeMsg,
  encodeOpen,
  decodeOpen,
  encodeDatagram,
  decodeDatagram,
  encodeOpenErr,
  decodeOpenErr,
};
