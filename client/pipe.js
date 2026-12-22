'use strict';

/**
 * Pipes a local TCP socket (app side) to a tunnel stream (both directions).
 * `leftover` — bytes already read from the socket that must go to the stream first.
 */

function attachPipe(socket, stream, leftover) {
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
}

module.exports = { attachPipe };
