package com.skyray.app;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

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

        if (cmd == 3) {
            handleUdpAssociate(s, in, out);
            return;
        }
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

    // ------------------------------------------------------------------ SOCKS5 UDP ASSOCIATE

    private static final class UdpReq {
        final String host;
        final int port;
        final byte[] data;

        UdpReq(String host, int port, byte[] data) {
            this.host = host;
            this.port = port;
            this.data = data;
        }
    }

    private void handleUdpAssociate(Socket control, InputStream in, OutputStream out) throws IOException {
        final DatagramSocket relay;
        try {
            relay = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
        } catch (IOException e) {
            socksReply(out, 1);
            closeQuietly(control);
            return;
        }
        int relayPort = relay.getLocalPort();
        out.write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, (byte) (relayPort >>> 8), (byte) relayPort});
        out.flush();

        final boolean[] closed = new boolean[1];
        final SkyRayEngine.UdpSession[] sess = new SkyRayEngine.UdpSession[1];
        final InetSocketAddress[] appAddr = new InetSocketAddress[1];

        final Runnable cleanup = new Runnable() {
            @Override
            public void run() {
                synchronized (closed) {
                    if (closed[0]) return;
                    closed[0] = true;
                }
                try {
                    relay.close();
                } catch (Exception ignored) {
                }
                SkyRayEngine.UdpSession s = sess[0];
                if (s != null) {
                    sess[0] = null;
                    eng.closeUdp(s);
                }
            }
        };

        // The association lives as long as the TCP control connection.
        Thread watcher = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    while (in.read() >= 0) {
                        // drain until the client closes the control connection
                    }
                } catch (IOException ignored) {
                }
                cleanup.run();
            }
        }, "skyray-udp-ctrl");
        watcher.setDaemon(true);
        watcher.start();

        SkyRayEngine.UdpListener listener = new SkyRayEngine.UdpListener() {
            @Override
            public void onDatagram(String host, int port, byte[] data) {
                InetSocketAddress target = appAddr[0];
                if (target == null) return;
                byte[] frame = udpReplyFrame(host, port, data);
                if (frame == null) return;
                try {
                    relay.send(new DatagramPacket(frame, frame.length, target));
                } catch (Exception ignored) {
                }
            }

            @Override
            public void onUdpClosed() {
                cleanup.run();
            }
        };

        byte[] buf = new byte[65536];
        try {
            while (true) {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                relay.receive(p);
                if (p.getSocketAddress() instanceof InetSocketAddress) {
                    // only the first local sender owns the association
                    if (appAddr[0] != null && !appAddr[0].equals(p.getSocketAddress())) continue;
                    appAddr[0] = (InetSocketAddress) p.getSocketAddress();
                }
                byte[] msg = Arrays.copyOf(p.getData(), p.getLength());
                UdpReq r = parseUdpRequest(msg);
                if (r == null) continue;
                if (sess[0] == null) {
                    try {
                        sess[0] = eng.openUdp(listener);
                    } catch (SkyRayEngine.OpenException e) {
                        continue;
                    }
                }
                SkyRayEngine.UdpSession s = sess[0];
                if (s != null) eng.sendDatagram(s, r.host, r.port, r.data);
            }
        } catch (IOException e) {
            cleanup.run();
        } finally {
            closeQuietly(control);
        }
    }

    private static UdpReq parseUdpRequest(byte[] msg) {
        if (msg.length < 4) return null;
        if (msg[0] != 0 || msg[1] != 0 || msg[2] != 0) return null; // fragmentation not supported
        int atyp = msg[3] & 0xff;
        int off = 4;
        String host;
        if (atyp == 1) {
            if (msg.length < off + 4 + 2) return null;
            host = (msg[off] & 0xff) + "." + (msg[off + 1] & 0xff) + "." + (msg[off + 2] & 0xff) + "." + (msg[off + 3] & 0xff);
            off += 4;
        } else if (atyp == 4) {
            if (msg.length < off + 16 + 2) return null;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i += 2) {
                if (i > 0) sb.append(':');
                sb.append(Integer.toHexString(((msg[off + i] & 0xff) << 8) | (msg[off + i + 1] & 0xff)));
            }
            host = sb.toString();
            off += 16;
        } else if (atyp == 3) {
            if (msg.length < off + 1) return null;
            int n = msg[off] & 0xff;
            if (msg.length < off + 1 + n + 2) return null;
            host = new String(msg, off + 1, n, StandardCharsets.UTF_8);
            off += 1 + n;
        } else {
            return null;
        }
        int port = ((msg[off] & 0xff) << 8) | (msg[off + 1] & 0xff);
        off += 2;
        byte[] data = Arrays.copyOfRange(msg, off, msg.length);
        if (host.isEmpty() || port < 1 || data.length == 0) return null;
        return new UdpReq(host, port, data);
    }

    /** RFC 1928 UDP reply header: RSV(2) FRAG(1) ATYP ADDR PORT + data */
    private static byte[] udpReplyFrame(String host, int port, byte[] data) {
        if (host == null || host.isEmpty() || data == null) return null;
        ByteArrayOutputStream b = new ByteArrayOutputStream(3 + 1 + 16 + 2 + data.length);
        b.write(0);
        b.write(0);
        b.write(0);
        if (host.matches("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$")) {
            b.write(1);
            for (String part : host.split("\\.")) b.write(Integer.parseInt(part) & 0xff);
        } else if (host.contains(":")) {
            int[] g = parseIpv6Groups(host);
            if (g == null) return null;
            b.write(4);
            for (int i = 0; i < 8; i++) {
                b.write((g[i] >>> 8) & 0xff);
                b.write(g[i] & 0xff);
            }
        } else {
            byte[] hb = host.getBytes(StandardCharsets.UTF_8);
            if (hb.length > 255) return null;
            b.write(3);
            b.write(hb.length);
            b.write(hb, 0, hb.length);
        }
        b.write((port >>> 8) & 0xff);
        b.write(port & 0xff);
        b.write(data, 0, data.length);
        return b.toByteArray();
    }

    private static int[] parseIpv6Groups(String host) {
        int idx = host.indexOf("::");
        String left = idx >= 0 ? host.substring(0, idx) : host;
        String right = idx >= 0 ? host.substring(idx + 2) : null;
        String[] l = left.isEmpty() ? new String[0] : left.split(":");
        String[] r = right == null ? null : (right.isEmpty() ? new String[0] : right.split(":"));
        String[] groups;
        if (r == null) {
            groups = l;
        } else {
            int pad = 8 - l.length - r.length;
            if (pad < 0) return null;
            groups = new String[8];
            for (int i = 0; i < l.length; i++) groups[i] = l[i];
            for (int i = 0; i < pad; i++) groups[l.length + i] = "0";
            for (int i = 0; i < r.length; i++) groups[l.length + pad + i] = r[i];
        }
        if (groups.length != 8) return null;
        int[] out = new int[8];
        for (int i = 0; i < 8; i++) {
            try {
                out[i] = Integer.parseInt(groups[i], 16);
            } catch (Exception e) {
                return null;
            }
            if (out[i] < 0 || out[i] > 0xffff) return null;
        }
        return out;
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
