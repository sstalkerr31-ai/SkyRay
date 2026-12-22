'use strict';

/**
 * Pipes a local TCP socket (app side) to a tunnel stream (both directions).
 * `leftover` — bytes already read from the socket that must go to the stream first.
 *
 * Close semantics: when the peer sends CLOSE right after FIN (target closed),
 * the local socket is ended gracefully so bytes already buffered for the app are
 * flushed; a short timer force-destroys it if the app keeps the socket open.
 */

function attachPipe(socket, stream, leftover) {
  let destroyTimer = null;

  const clearDestroyTimer = () => {
    if (destroyTimer) {
      clearTimeout(destroyTimer);
      destroyTimer = null;
    }
  };
  const scheduleDestroy = () => {
    if (destroyTimer) return;
    destroyTimer = setTimeout(() => {
      destroyTimer = null;
      if (!socket.destroyed) socket.destroy();
    }, 1500);
    if (destroyTimer.unref) destroyTimer.unref();
  };

  socket.on('data', (d) => stream.write(d));
  socket.on('end', () => stream.end());
  socket.on('close', () => {
    clearDestroyTimer();
    stream.destroy();
  });
  socket.on('error', () => {});

  stream.on('data', (d) => {
    if (socket.destroyed) return;
    const ok = socket.write(d);
    if (!ok) {
      stream.pauseRead();
      socket.once('drain', () => stream.resumeRead());
    }
  });
  stream.on('end', () => {
    if (!socket.destroyed) {
      try { socket.end(); } catch (e) {}
    }
  });
  stream.on('close', () => {
    if (socket.destroyed) return;
    // Graceful close: flush whatever is still buffered for the local app, then
    // close; the timer above guarantees the socket does not linger forever.
    try { socket.end(); } catch (e) {}
    scheduleDestroy();
  });
  stream.on('error', () => {
    if (!socket.destroyed) socket.destroy();
  });

  if (leftover && leftover.length) stream.write(leftover);
  socket.resume();
}

module.exports = { attachPipe };
