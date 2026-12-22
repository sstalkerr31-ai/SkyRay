package com.skyray.app;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Local proxy on 127.0.0.1:port. Speaks SOCKS5 (no-auth, CONNECT) and, multiplexed by
 * the first byte (0x05 = SOCKS5, anything else = HTTP), HTTP CONNECT for browsers.
 */
class SocksServer {
    private final SkyRayEngine eng;
    private final int port;
    private ServerSocket ss;
    private volatile boolean running = false;
    private Thread acceptThread;

    SocksServer(SkyRayEngine eng, int port) {
        this.eng = eng;
        this.port = port;
    }

    void start() throws IOException {
        ServerSocket srv = new ServerSocket();
        srv.setReuseAddress(true);
        srv.bind(new InetSocketAddress("127.0.0.1", port));
        this.ss = srv;
        running = true;
        acceptThread = new Thread(this::acceptLoop, "skyray-socks");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    void stop() {
        running = false;
        try {
            if (ss != null) ss.close();
        } catch (IOException ignored) {
        }
        ss = null;
        if (acceptThread != null) acceptThread.interrupt();
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket s = ss.accept();
                Thread t = new Thread(() -> handle(s), "skyray-conn");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                if (running) {
                    try {
                        Thread.sleep(50);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        }
    }

    private void handle(Socket s) {
        try {
            s.setTcpNoDelay(true);
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            int b = in.read();
            if (b < 0) {
                s.close();
                return;
            }
            if (b == 5) handleSocks(s, in, out);
            else handleHttp(s, in, out, b);
        } catch (Exception e) {
            closeQuietly(s);
        }
    }

    // ------------------------------------------------------------------ SOCKS5

    private void handleSocks(Socket s, InputStream in, OutputStream out) throws IOException {
        // the version byte (0x05) was already consumed by handle()
        int nmethods = readByte(in);
        for (int i = 0; i < nmethods; i++) readByte(in);
        out.write(new byte[]{5, 0}); // no-auth
        out.flush();

        int hdrVer = readByte(in), cmd = readByte(in);
        readByte(in); // rsv
        int atyp = readByte(in);
        if (hdrVer != 5) { closeQuietly(s); return; }
        String host;
        if (atyp == 1) {
            byte[] a = new byte[4];
            readFully(in, a);
            host = (a[0] & 0xff) + "." + (a[1] & 0xff) + "." + (a[2] & 0xff) + "." + (a[3] & 0xff);
        } else if (atyp == 4) {
            byte[] a = new byte[16];
            readFully(in, a);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i += 2) {
                if (i > 0) sb.append(':');
                sb.append(Integer.toHexString(((a[i] & 0xff) << 8) | (a[i + 1] & 0xff)));
            }
            host = sb.toString();
        } else if (atyp == 3) {
            int n = readByte(in);
            byte[] d = new byte[n];
            readFully(in, d);
            host = new String(d, StandardCharsets.UTF_8);
        } else {
            socksReply(out, 8);
            closeQuietly(s);
            return;
        }
        int portNum = (readByte(in) << 8) | readByte(in);

        if (cmd != 1) {
            socksReply(out, 7);
            closeQuietly(s);
            return;
        }
        SkyRayEngine.Stream st;
        try {
            st = eng.openStream(host, portNum, s);
        } catch (SkyRayEngine.OpenException e) {
            socksReply(out, mapError(e.code));
            closeQuietly(s);
            return;
        }
        socksReply(out, 0);
        pump(s, in, st);
    }

    private static int mapError(int code) {
        switch (code) {
            case SkyRayEngine.ERR_REFUSED: return 5;
            case SkyRayEngine.ERR_TIMEOUT: return 6;
            case SkyRayEngine.ERR_HOST_UNREACHABLE: return 4;
            case SkyRayEngine.ERR_NET_UNREACHABLE: return 3;
            case SkyRayEngine.ERR_NOT_ALLOWED: return 2;
            default: return 1;
        }
    }

    private static void socksReply(OutputStream out, int code) throws IOException {
        out.write(new byte[]{5, (byte) code, 0, 1, 0, 0, 0, 0, 0, 0});
        out.flush();
    }

    // ------------------------------------------------------------------ HTTP CONNECT

    private void handleHttp(Socket s, InputStream in, OutputStream out, int firstByte) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        buf.write(firstByte);
        int state = 0;
        while (buf.size() < 64 * 1024) {
            int b = in.read();
            if (b < 0) { closeQuietly(s); return; }
            buf.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
            if (state == 4) break;
        }
        String head = new String(buf.toByteArray(), StandardCharsets.ISO_8859_1);
        String firstLine = head.split("\r\n", 2)[0];
        String[] parts = firstLine.split(" ");
        if (parts.length < 2 || !parts[0].equalsIgnoreCase("CONNECT")) {
            out.write("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            closeQuietly(s);
            return;
        }
        String target = parts[1];
        String host;
        int portNum = 443;
        int colon = target.lastIndexOf(':');
        if (colon > 0 && !target.endsWith("]")) {
            host = target.substring(0, colon);
            try {
                portNum = Integer.parseInt(target.substring(colon + 1));
            } catch (NumberFormatException e) {
                portNum = 0;
            }
        } else {
            host = target;
        }
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        SkyRayEngine.Stream st;
        try {
            if (host.isEmpty() || portNum < 1 || portNum > 65535) throw new SkyRayEngine.OpenException(SkyRayEngine.ERR_GENERAL, "bad target");
            st = eng.openStream(host, portNum, s);
        } catch (SkyRayEngine.OpenException e) {
            int code = e.code == SkyRayEngine.ERR_TIMEOUT ? 504 : 502;
            out.write(("HTTP/1.1 " + code + (code == 504 ? " Gateway Timeout" : " Bad Gateway") + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            closeQuietly(s);
            return;
        }
        out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
        pump(s, in, st);
    }

    // ------------------------------------------------------------------ pipe app -> tunnel

    private void pump(Socket app, InputStream in, SkyRayEngine.Stream st) {
        byte[] buf = new byte[32 * 1024];
        try {
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n == 0) continue;
                eng.sendData(st, buf, 0, n);
                if (st.closed) break;
            }
            eng.sendFin(st);
        } catch (IOException e) {
            eng.closeFromApp(st);
        }
    }

    // ------------------------------------------------------------------ io helpers

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) throw new IOException("eof");
        return b;
    }

    private static void readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new IOException("eof");
            off += n;
        }
    }

    private static void closeQuietly(Socket s) {
        try {
            if (s != null) s.close();
        } catch (IOException ignored) {
        }
    }
}
