'use strict';

/**
 * Protocol unit tests: PSK parsing, handshake MACs, key derivation, AEAD with
 * counter nonces (replay / reorder / tamper / wrong-key rejection), message codecs.
 * Run: node test/protocol.test.js
 */

const assert = require('node:assert');
const crypto = require('node:crypto');
const proto = require('../lib/protocol.js');

const psk = proto.parsePsk('hex:' + 'ab'.repeat(32));
const otherPsk = proto.parsePsk('hex:' + 'cd'.repeat(32));

// ---- parsePsk
assert.deepEqual(proto.parsePsk('hex:00ff'), Buffer.from([0, 255]));
assert.deepEqual(proto.parsePsk('base64:AAE='), Buffer.from([0, 1]));
assert.deepEqual(proto.parsePsk('secret'), Buffer.from('secret', 'utf8'));
assert.throws(() => proto.parsePsk(''));
assert.throws(() => proto.parsePsk('hex:zz'));
assert.throws(() => proto.parsePsk(null));
console.log('ok parsePsk');

// ---- handshake
const cn = crypto.randomBytes(proto.NONCE_LEN);
const sn = crypto.randomBytes(proto.NONCE_LEN);

const hello = proto.buildHello(cn);
assert.equal(hello.length, 18);
assert.equal(hello[0], proto.HS.HELLO);
assert.equal(hello[1], proto.PROTO_VERSION);
assert.ok(proto.parseHello(hello).clientNonce.equals(cn));
{
  const badVer = Buffer.from(hello);
  badVer[1] = 99;
  assert.throws(() => proto.parseHello(badVer));
  assert.throws(() => proto.parseHello(hello.subarray(0, 10)));
  assert.throws(() => proto.parseHello(Buffer.concat([hello, Buffer.from([0])])));
}

const ch = proto.buildChallenge(psk, cn, sn);
assert.equal(ch.length, 50);
const pch = proto.parseChallenge(ch);
assert.ok(pch.serverNonce.equals(sn));
assert.ok(proto.safeEqual(pch.mac, proto.challengeMac(psk, cn, sn)));
assert.ok(!proto.safeEqual(pch.mac, proto.challengeMac(otherPsk, cn, sn)));
{
  // a tampered server nonce no longer matches the MAC
  const tampered = Buffer.from(ch);
  tampered[3] ^= 0x01;
  const t = proto.parseChallenge(tampered);
  assert.ok(!proto.safeEqual(t.mac, proto.challengeMac(psk, cn, t.serverNonce)));
}

const aok = proto.buildAuthOk(psk, cn, sn);
assert.equal(aok.length, 34);
assert.ok(proto.safeEqual(proto.parseAuthOk(aok).mac, proto.authMac(psk, cn, sn)));
assert.ok(!proto.safeEqual(proto.parseAuthOk(aok).mac, proto.authMac(otherPsk, cn, sn)));
{
  const badVer = Buffer.from(aok);
  badVer[1] = 2;
  assert.throws(() => proto.parseAuthOk(badVer));
  assert.throws(() => proto.parseAuthOk(Buffer.alloc(10)));
}
console.log('ok handshake');

// ---- key derivation
const keys = proto.deriveKeys(psk, cn, sn);
assert.equal(keys.c2s.length, 32);
assert.equal(keys.s2c.length, 32);
assert.ok(!keys.c2s.equals(keys.s2c));
const keys2 = proto.deriveKeys(psk, cn, sn);
assert.ok(keys.c2s.equals(keys2.c2s) && keys.s2c.equals(keys2.s2c));
const keys3 = proto.deriveKeys(psk, cn, crypto.randomBytes(proto.NONCE_LEN));
assert.ok(!keys.c2s.equals(keys3.c2s));
console.log('ok deriveKeys');

// ---- AEAD + counter nonces
{
  const tx = proto.createNonceState(keys.c2s);
  const rx = proto.createNonceState(keys.c2s);
  const f1 = proto.seal(keys.c2s, tx, Buffer.from('hello'));
  assert.equal(f1.length, 12 + 16 + 5);
  assert.ok(proto.open(keys.c2s, rx, f1).equals(Buffer.from('hello')));

  // replay of an already-accepted frame is rejected
  assert.throws(() => proto.open(keys.c2s, rx, f1), /counter/);

  // tampered ciphertext/tag is rejected and does not advance the receive state
  const f2 = proto.seal(keys.c2s, tx, Buffer.from('second message'));
  const tampered = Buffer.from(f2);
  tampered[tampered.length - 1] ^= 0x01;
  assert.throws(() => proto.open(keys.c2s, rx, tampered));
  assert.ok(proto.open(keys.c2s, rx, f2).equals(Buffer.from('second message')));

  // reorder: frame N+1 cannot be opened before frame N
  const tx2 = proto.createNonceState(keys.c2s);
  const rx2 = proto.createNonceState(keys.c2s);
  const g1 = proto.seal(keys.c2s, tx2, Buffer.from('first'));
  const g2 = proto.seal(keys.c2s, tx2, Buffer.from('second'));
  assert.throws(() => proto.open(keys.c2s, rx2, g2), /counter/);
  assert.ok(proto.open(keys.c2s, rx2, g1).equals(Buffer.from('first')));
  assert.ok(proto.open(keys.c2s, rx2, g2).equals(Buffer.from('second')));

  // wrong key (and a state for a different direction key -> different prefix)
  const rx3 = proto.createNonceState(keys.s2c);
  const f5 = proto.seal(keys.c2s, tx, Buffer.from('x'));
  assert.throws(() => proto.open(keys.s2c, rx3, f5));

  // wrong nonce prefix: frame sealed with the other direction's key/prefix
  const otherTx = proto.createNonceState(keys.s2c);
  const f6 = proto.seal(keys.s2c, otherTx, Buffer.from('y'));
  assert.throws(() => proto.open(keys.c2s, proto.createNonceState(keys.c2s), f6), /prefix/);

  // short frames
  assert.throws(() => proto.open(keys.c2s, rx3, Buffer.alloc(10)));
  assert.throws(() => proto.open(keys.c2s, rx3, Buffer.alloc(28)));
}
console.log('ok AEAD counter nonces');

// ---- message codecs
{
  const data = proto.decodeMsg(proto.encodeMsg(proto.MSG.DATA, 0xdeadbeef, Buffer.from('zz')));
  assert.equal(data.type, proto.MSG.DATA);
  assert.equal(data.streamId, 0xdeadbeef);
  assert.equal(data.payload.toString(), 'zz');

  const empty = proto.decodeMsg(proto.encodeMsg(proto.MSG.FIN, 1, null));
  assert.equal(empty.payload.length, 0);

  assert.throws(() => proto.decodeMsg(Buffer.alloc(3)));

  const op = proto.decodeOpen(proto.encodeOpen('example.com', 443));
  assert.deepEqual(op, { host: 'example.com', port: 443 });
  assert.throws(() => proto.encodeOpen('', 1));
  assert.throws(() => proto.encodeOpen('h', 0));
  assert.throws(() => proto.encodeOpen('h', 70000));
  assert.throws(() => proto.encodeOpen('x'.repeat(300), 80));
  assert.throws(() => proto.decodeOpen(Buffer.from([10, 65])));
  assert.throws(() => proto.decodeOpen(Buffer.alloc(0)));

  const oe = proto.decodeOpenErr(proto.encodeOpenErr(proto.ERR.REFUSED, 'nope'));
  assert.deepEqual(oe, { code: proto.ERR.REFUSED, message: 'nope' });
  assert.deepEqual(proto.decodeOpenErr(Buffer.alloc(0)), { code: proto.ERR.GENERAL, message: '' });

  // oversized error message is truncated to 200 bytes
  const longErr = proto.decodeOpenErr(proto.encodeOpenErr(proto.ERR.GENERAL, 'e'.repeat(500)));
  assert.equal(longErr.message.length, 200);
}
console.log('ok message codecs');

console.log('ALL PROTOCOL TESTS PASSED');
