'use strict';

/**
 * TunnelPool: N parallel WebSocket sessions to the same endpoint (for throughput:
 * one TCP connection is head-of-line limited). New streams go to the ready session
 * with the fewest active streams, round-robin on ties.
 */

const EventEmitter = require('node:events');
const proto = require('../lib/protocol.js');
const { TunnelClient } = require('./tunnel-client.js');

class TunnelPool extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = options;
    this.size = Math.max(1, Math.min(8, parseInt(options.conns, 10) || 1));
    this.clients = [];
    this.state = 'idle';
    this._rr = 0;
  }

  start() {
    if (this.clients.length) return;
    proto.requirePsk(this.options.psk);
    const opts = Object.assign({}, this.options);
    delete opts.conns;
    for (let i = 0; i < this.size; i++) {
      const c = new TunnelClient(opts);
      c.on('state', (s) => {
        this.emit('conn-state', i, s);
        this._updateState();
      });
      c.on('error', (e) => this.emit('conn-error', i, e));
      this.clients.push(c);
      c.start();
    }
  }

  _updateState() {
    const states = this.clients.map((c) => c.state);
    let s;
    if (states.includes('ready')) s = 'ready';
    else if (states.length && states.every((x) => x === 'closed' || x === 'idle')) s = 'closed';
    else if (states.includes('handshaking')) s = 'handshaking';
    else s = 'connecting';
    if (s !== this.state) {
      this.state = s;
      this.emit('state', s);
    }
  }

  openStream(host, port) {
    const ready = this.clients.filter((c) => c.state === 'ready');
    if (!ready.length) {
      return Promise.reject(Object.assign(new Error('tunnel not connected'), { tunnelCode: proto.ERR.GENERAL }));
    }
    let best = null;
    for (let k = 0; k < ready.length; k++) {
      const c = ready[(this._rr + k) % ready.length];
      if (!best || c.streams.size < best.streams.size) best = c;
    }
    this._rr = (this._rr + 1) % ready.length;
    return best.openStream(host, port);
  }

  openUdp() {
    const ready = this.clients.filter((c) => c.state === 'ready');
    if (!ready.length) {
      throw Object.assign(new Error('tunnel not connected'), { tunnelCode: proto.ERR.GENERAL });
    }
    let best = null;
    let bestLoad = Infinity;
    for (let k = 0; k < ready.length; k++) {
      const c = ready[(this._rr + k) % ready.length];
      const load = c.streams.size + c.udpSessions.size;
      if (load < bestLoad) {
        best = c;
        bestLoad = load;
      }
    }
    this._rr = (this._rr + 1) % ready.length;
    return best.openUdp();
  }

  stop() {
    for (const c of this.clients) c.stop();
    this.clients = [];
  }
}

module.exports = { TunnelPool };
