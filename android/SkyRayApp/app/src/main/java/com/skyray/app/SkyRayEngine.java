package com.skyray.app;

import android.content.Context;
import android.os.PowerManager;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * SkyRay protocol client for Android: TLS WebSocket to the server, PSK handshake,
 * AES-256-GCM frames, multiplexed TCP streams. Exposes a local SOCKS5/HTTP-CONNECT
 * proxy on 127.0.0.1:port via SocksServer.
 */
public class SkyRayEngine {

    public interface Listener {
        /** kind: 0 stopped, 1 connecting/reconnecting, 2 ready, 3 error */
        void onStatus(String text, int kind);

        void onLog(String line);
    }

    static final int ERR_GENERAL = 1, ERR_REFUSED = 2, ERR_TIMEOUT = 3, ERR_HOST_UNREACHABLE = 4,
            ERR_NET_UNREACHABLE = 5, ERR_NOT_ALLOWED = 6, ERR_TOO_MANY = 7;

    static final class OpenException extends Exception {
        final int code;

        OpenException(int code, String message) {
            super(message);
            this.code = code;
        }
    }

    private final Context appCtx;
    private volatile Listener listener;
    private volatile boolean running = false;
    private volatile boolean ready = false;
    private Thread worker;
    private PowerManager.WakeLock wakeLock;

    private String url = "", connectIp = "";
    private byte[] psk;
    private int localPort = 1080;

    private volatile Socket sock;
    private volatile InputStream rawIn;
    private volatile OutputStream rawOut;
    private final Object writeLock = new Object();
    private byte[] sendKey, recvKey;
    private Proto.NonceState sendSeq, recvSeq;

    private final Map<Integer, Stream> streams = new ConcurrentHashMap<>();
    private final Map<Integer, UdpSession> udpSessions = new ConcurrentHashMap<>();
    private int nextStreamId = 1;
    private SocksServer socks;

    SkyRayEngine(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
    }

    void setListener(Listener l) {
        this.listener = l;
    }

    boolean isRunning() {
        return running;
    }

    boolean isReady() {
        return ready;
    }

    synchronized void start(String url, String connectIp, String pskStr, int localPort) {
        stop();
        this.url = url == null ? "" : url.trim();
        this.connectIp = connectIp == null ? "" : connectIp.trim();
        this.psk = Proto.parsePsk(pskStr);
        if (this.psk.length < 16) throw new IllegalArgumentException("PSK слишком короткий (нужно от 16 байт)");
        this.localPort = localPort;
        running = true;
        try {
            PowerManager pm = (PowerManager) appCtx.getSystemService(Context.POWER_SERVICE);
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "skyray:tunnel");
            wakeLock.acquire();
        } catch (Exception ignored) {
        }
        socks = new SocksServer(this, localPort);
        try {
            socks.start();
        } catch (IOException e) {
            log("Не удалось занять порт " + localPort + ": " + e.getMessage());
        }
        worker = new Thread(this::runLoop, "skyray-worker");
        worker.start();
    }

    synchronized void stop() {
        running = false;
        ready = false;
        closeQuietly(sock);
        sock = null;
        rawIn = null;
        rawOut = null;
        if (socks != null) {
            socks.stop();
            socks = null;
        }
        if (wakeLock != null) {
            try {
                wakeLock.release();
            } catch (Exception ignored) {
            }
            wakeLock = null;
        }
        failAllStreams();
        if (worker != null) {
            worker.interrupt();
            worker = null;
        }
    }

    // ------------------------------------------------------------------ main loop

    private void runLoop() {
        long backoff = 500;
        int fails = 0;
        while (running) {
            try {
                status("● Подключение…", 1);
                log("Подключение к " + url + (connectIp.isEmpty() ? "" : " (IP " + connectIp + ")"));
                connectAndHandshake();
                ready = true;
                backoff = 500;
                fails = 0;
                status("● Работает — SOCKS5/HTTP 127.0.0.1:" + localPort, 2);
                log("Подключено. Локальный прокси: 127.0.0.1:" + localPort);
                readerLoop();
                log("Соединение закрыто сервером");
            } catch (Exception e) {
                if (running && e.getMessage() != null) log("Ошибка: " + e.getMessage());
            } finally {
                ready = false;
                closeQuietly(sock);
                sock = null;
                rawIn = null;
                rawOut = null;
                failAllStreams();
            }
            if (!running) break;
            fails++;
            if (fails <= 2 || fails % 5 == 0) status("● Переподключение…", 1);
            try {
                Thread.sleep(backoff);
            } catch (InterruptedException ie) {
                break;
            }
            backoff = Math.min(backoff * 2, 15000);
        }
    }

    // ------------------------------------------------------------------ connect + handshake

    private void connectAndHandshake() throws Exception {
        String u = url;
        boolean tls;
        if (u.startsWith("wss://")) {
            tls = true;
            u = u.substring(6);
        } else if (u.startsWith("ws://")) {
            tls = false;
            u = u.substring(5);
        } else {
            throw new IllegalArgumentException("Сервер должен начинаться с wss:// или ws://");
        }
        int slash = u.indexOf('/');
        String hostPort = slash < 0 ? u : u.substring(0, slash);
        String path = slash < 0 ? "/account/ws" : u.substring(slash);
        String host;
        int port;
        int colon = hostPort.lastIndexOf(':');
        if (colon > 0 && !hostPort.endsWith("]")) {
            host = hostPort.substring(0, colon);
            port = Integer.parseInt(hostPort.substring(colon + 1));
        } else {
            host = hostPort;
            port = tls ? 443 : 80;
        }
        String dialHost = connectIp.isEmpty() ? host : connectIp;
        log("Соединение " + dialHost + ":" + port + (tls ? " (TLS, SNI " + host + ")" : ""));

        Socket s;
        if (tls) {
            SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
            SSLSocket ss = (SSLSocket) f.createSocket();
            ss.setSoTimeout(15000);
            SSLParameters sp = ss.getSSLParameters();
            boolean hostname = isHostName(host);
            if (hostname) sp.setServerNames(Collections.singletonList(new SNIHostName(host)));
            ss.setSSLParameters(sp);
            ss.connect(new InetSocketAddress(dialHost, port), 12000);
            ss.startHandshake();
            // verified for IP literals too (matched against the certificate's IP SAN)
            HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();
            if (!hv.verify(host, ss.getSession())) {
                ss.close();
                throw new SecurityException("Сертификат не соответствует имени " + host);
            }
            s = ss;
        } else {
            s = new Socket();
            s.connect(new InetSocketAddress(dialHost, port), 12000);
        }
        s.setTcpNoDelay(true);
        s.setSoTimeout(15000);
        this.sock = s;
        InputStream in = s.getInputStream();
        OutputStream out = s.getOutputStream();
        this.rawIn = in;
        this.rawOut = out;

        // HTTP Upgrade
        String keyB64 = Base64.getEncoder().encodeToString(Proto.random(16));
        String hostHeader = port == (tls ? 443 : 80) ? host : host + ":" + port;
        String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + hostHeader + "\r\n"
                + "User-Agent: Mozilla/5.0\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + keyB64 + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        out.write(req.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String headers = readHeaders(in);
        String first = headers.split("\r\n", 2)[0];
        if (!first.contains(" 101")) throw new IOException("WebSocket upgrade отклонён: " + first);
        String expectAccept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                .digest((keyB64 + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
        if (!headers.toLowerCase().contains(("sec-websocket-accept: " + expectAccept).toLowerCase())) {
            log("Внимание: Sec-WebSocket-Accept не совпал");
        }

        // Tunnel handshake: HELLO (signed) -> CHALLENGE
        byte[] cn = Proto.random(Proto.NONCE_LEN);
        writeWsFrame(0x2, Proto.buildHello(psk, cn));
        byte[] challenge = readWsMessage();
        if (challenge.length != 2 + Proto.NONCE_LEN + 32 || (challenge[0] & 0xff) != Proto.HS_CHALLENGE) {
            throw new IOException("Неверный ответ сервера (CHALLENGE)");
        }
        if ((challenge[1] & 0xff) != Proto.VERSION) {
            throw new IOException("Неподдерживаемая версия протокола " + (challenge[1] & 0xff));
        }
        byte[] sn = Arrays.copyOfRange(challenge, 2, 2 + Proto.NONCE_LEN);
        byte[] mac = Arrays.copyOfRange(challenge, 2 + Proto.NONCE_LEN, challenge.length);
        if (!Proto.constantTimeEquals(Proto.challengeMac(psk, cn, sn), mac)) {
            throw new SecurityException("Сервер не прошёл проверку PSK — проверь ключ");
        }
        byte[][] keys = Proto.deriveKeys(psk, cn, sn);
        sendKey = keys[0];
        recvKey = keys[1];
        sendSeq = new Proto.NonceState(sendKey);
        recvSeq = new Proto.NonceState(recvKey);

        // Liveness: the server sends a WebSocket ping every 25 s, so 60 s of silence = dead link.
        s.setSoTimeout(60000);
    }

    private static boolean isHostName(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.contains(":")) return false; // IPv6 literal
        return !host.matches("^[0-9.]+$");    // IPv4 literal?
    }

    private static String readHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int state = 0;
        while (buf.size() < 64 * 1024) {
            int b = in.read();
            if (b < 0) throw new EOFException("соединение закрыто при HTTP-рукопожатии");
            buf.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
            if (state == 4) break;
        }
        return new String(buf.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private void readerLoop() throws Exception {
        while (running) {
            byte[] frame = readWsMessage();
            byte[] inner = Proto.open(recvKey, recvSeq, frame);
            if (inner.length < 5) continue;
            int type = inner[0] & 0xff;
            int id = ((inner[1] & 0xff) << 24) | ((inner[2] & 0xff) << 16) | ((inner[3] & 0xff) << 8) | (inner[4] & 0xff);
            byte[] payload = Arrays.copyOfRange(inner, 5, inner.length);
            Stream st = streams.get(id);
            switch (type) {
                case Proto.MSG_OPEN_OK:
                    if (st != null) st.completeOpen(true, 0, null);
                    break;
                case Proto.MSG_OPEN_ERR:
                    if (st != null) {
                        int code = payload.length > 0 ? payload[0] & 0xff : ERR_GENERAL;
                        String m = payload.length > 1 ? new String(payload, 1, payload.length - 1, StandardCharsets.UTF_8) : "";
                        st.completeOpen(false, code, m);
                    }
                    break;
                case Proto.MSG_DATA:
                    if (st != null) st.deliver(payload);
                    break;
                case Proto.MSG_FIN:
                    if (st != null) st.remoteFin();
                    break;
                case Proto.MSG_CLOSE:
                    if (st != null) {
                        st.remoteClose();
                    } else {
                        UdpSession u = udpSessions.remove(id);
                        if (u != null && !u.closed) {
                            u.closed = true;
                            try {
                                u.listener.onUdpClosed();
                            } catch (Exception ignored) {
                            }
                        }
                    }
                    break;
                case Proto.MSG_DGRAM: {
                    UdpSession u = udpSessions.get(id);
                    if (u != null && !u.closed) {
                        try {
                            Proto.Dgram d = Proto.decodeDatagram(payload);
                            u.listener.onDatagram(d.host, d.port, d.data);
                        } catch (Exception ignored) {
                        }
                    }
                    break;
                }
                default:
                    break;
            }
        }
    }

    // ------------------------------------------------------------------ WebSocket framing

    private void writeWsFrame(int opcode, byte[] payload) throws IOException {
        synchronized (writeLock) {
            OutputStream o = rawOut;
            if (o == null) throw new IOException("нет соединения");
            byte[] mask = Proto.random(4);
            o.write(0x80 | (opcode & 0x0f));
            int len = payload.length;
            if (len < 126) {
                o.write(0x80 | len);
            } else if (len < 65536) {
                o.write(0x80 | 126);
                o.write((len >>> 8) & 0xff);
                o.write(len & 0xff);
            } else {
                o.write(0x80 | 127);
                for (int i = 7; i >= 0; i--) o.write((int) ((long) len >>> (8 * i)) & 0xff);
            }
            o.write(mask);
            byte[] masked = new byte[len];
            for (int i = 0; i < len; i++) masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            o.write(masked);
            o.flush();
        }
    }

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) throw new EOFException("соединение закрыто");
        return b;
    }

    private static void readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new EOFException("соединение закрыто");
            off += n;
        }
    }

    private byte[] readWsMessage() throws IOException {
        ByteArrayOutputStream msg = null;
        while (true) {
            InputStream in = rawIn;
            if (in == null) throw new IOException("нет соединения");
            int b0 = readByte(in), b1 = readByte(in);
            boolean fin = (b0 & 0x80) != 0;
            int opcode = b0 & 0x0f;
            boolean masked = (b1 & 0x80) != 0;
            long len = b1 & 0x7f;
            if (len == 126) len = ((long) readByte(in) << 8) | readByte(in);
            else if (len == 127) {
                len = 0;
                for (int i = 0; i < 8; i++) len = (len << 8) | readByte(in);
            }
            if (len > 8L * 1024 * 1024) throw new IOException("слишком большой кадр");
            byte[] mask = null;
            if (masked) {
                mask = new byte[4];
                readFully(in, mask);
            }
            byte[] payload = new byte[(int) len];
            readFully(in, payload);
            if (masked) for (int i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
            if (opcode == 0x9) {           // ping -> pong
                writeWsFrame(0xA, payload);
                continue;
            }
            if (opcode == 0xA) continue;   // pong
            if (opcode == 0x8) throw new EOFException("сервер закрыл соединение");
            if (opcode == 0x1 || opcode == 0x2 || opcode == 0x0) {
                if (msg == null) msg = new ByteArrayOutputStream();
                msg.write(payload);
                if (fin) return msg.toByteArray();
            }
        }
    }

    // ------------------------------------------------------------------ streams

    interface UdpListener {
        void onDatagram(String host, int port, byte[] data);

        void onUdpClosed();
    }

    static final class UdpSession {
        final int id;
        final UdpListener listener;
        volatile boolean closed = false;

        UdpSession(int id, UdpListener listener) {
            this.id = id;
            this.listener = listener;
        }
    }

    static final class Stream {
        final int id;
        final Socket app;
        final OutputStream appOut;
        volatile boolean closed = false;
        private boolean openDone = false, openOk = false;
        private int errCode;
        private String errMsg;

        Stream(int id, Socket app) throws IOException {
            this.id = id;
            this.app = app;
            this.appOut = app.getOutputStream();
        }

        synchronized void completeOpen(boolean ok, int code, String msg) {
            if (openDone) return;
            openDone = true;
            openOk = ok;
            errCode = code;
            errMsg = msg;
            notifyAll();
        }

        synchronized boolean awaitOpen(long timeoutMs) throws InterruptedException {
            long end = System.currentTimeMillis() + timeoutMs;
            while (!openDone) {
                long left = end - System.currentTimeMillis();
                if (left <= 0) return false;
                wait(left);
            }
            return openOk;
        }

        synchronized int errCode() {
            return errCode;
        }

        synchronized String errMsg() {
            return errMsg;
        }

        void deliver(byte[] data) {
            if (closed) return;
            try {
                synchronized (this) {
                    appOut.write(data);
                    appOut.flush();
                }
            } catch (IOException e) {
                closed = true;
                closeApp();
            }
        }

        void remoteFin() {
            try {
                if (!closed && !app.isClosed()) app.shutdownOutput();
            } catch (IOException ignored) {
            }
        }

        void remoteClose() {
            closed = true;
            closeApp();
        }

        void closeApp() {
            try {
                app.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void sendInner(int type, int streamId, byte[] payload) throws IOException {
        synchronized (writeLock) {
            byte[] frame;
            try {
                frame = Proto.seal(sendKey, sendSeq, Proto.encodeMsg(type, streamId, payload));
            } catch (Exception e) {
                throw new IOException("ошибка шифрования: " + e.getMessage());
            }
            writeWsFrame(0x2, frame);
        }
    }

    Stream openStream(String host, int port, Socket app) throws OpenException {
        if (!running) throw new OpenException(ERR_GENERAL, "клиент остановлен");
        if (!ready) throw new OpenException(ERR_GENERAL, "нет соединения с сервером");
        int id;
        synchronized (streams) {
            if (streams.size() >= 512) throw new OpenException(ERR_TOO_MANY, "слишком много потоков");
            do {
                id = nextStreamId;
                nextStreamId = (nextStreamId + 2) & 0x7fffffff;
                if (nextStreamId == 0) nextStreamId = 1;
            } while (streams.containsKey(id) || udpSessions.containsKey(id));
        }
        Stream st;
        try {
            st = new Stream(id, app);
        } catch (IOException e) {
            throw new OpenException(ERR_GENERAL, "сокет приложения: " + e.getMessage());
        }
        streams.put(id, st);
        try {
            sendInner(Proto.MSG_OPEN, id, Proto.encodeOpen(host, port));
        } catch (Exception e) {
            streams.remove(id);
            throw new OpenException(ERR_GENERAL, e.getMessage());
        }
        try {
            boolean ok = st.awaitOpen(15000);
            if (!ok) {
                streams.remove(id);
                if (st.errCode() == 0) throw new OpenException(ERR_TIMEOUT, "таймаут открытия");
                throw new OpenException(st.errCode(), st.errMsg());
            }
            if (st.closed) {
                streams.remove(id);
                throw new OpenException(ERR_GENERAL, "поток закрыт");
            }
            return st;
        } catch (InterruptedException e) {
            streams.remove(id);
            Thread.currentThread().interrupt();
            throw new OpenException(ERR_GENERAL, "прервано");
        }
    }

    UdpSession openUdp(UdpListener listener) throws OpenException {
        if (!running) throw new OpenException(ERR_GENERAL, "клиент остановлен");
        if (!ready) throw new OpenException(ERR_GENERAL, "нет соединения с сервером");
        int id;
        synchronized (streams) {
            if (udpSessions.size() >= 256) throw new OpenException(ERR_TOO_MANY, "слишком много UDP-сессий");
            do {
                id = nextStreamId;
                nextStreamId = (nextStreamId + 2) & 0x7fffffff;
                if (nextStreamId == 0) nextStreamId = 1;
            } while (streams.containsKey(id) || udpSessions.containsKey(id));
        }
        UdpSession s = new UdpSession(id, listener);
        udpSessions.put(id, s);
        return s;
    }

    void sendDatagram(UdpSession s, String host, int port, byte[] data) {
        if (s.closed || !ready) return;
        try {
            sendInner(Proto.MSG_DGRAM, s.id, Proto.encodeDatagram(host, port, data));
        } catch (Exception ignored) {
            // UDP is best-effort
        }
    }

    void closeUdp(UdpSession s) {
        if (s.closed) return;
        s.closed = true;
        udpSessions.remove(s.id);
        try {
            if (ready) sendInner(Proto.MSG_CLOSE, s.id, null);
        } catch (Exception ignored) {
        }
    }

    private void failAllUdp() {
        List<UdpSession> list = new ArrayList<>(udpSessions.values());
        udpSessions.clear();
        for (UdpSession u : list) {
            if (!u.closed) {
                u.closed = true;
                try {
                    u.listener.onUdpClosed();
                } catch (Exception ignored) {
                }
            }
        }
    }

    void sendData(Stream st, byte[] buf, int off, int len) {
        if (st.closed || !ready) return;
        try {
            for (int p = off; p < off + len; p += Proto.MAX_DATA) {
                int n = Math.min(Proto.MAX_DATA, off + len - p);
                sendInner(Proto.MSG_DATA, st.id, Arrays.copyOfRange(buf, p, p + n));
            }
        } catch (Exception e) {
            closeFromApp(st);
        }
    }

    void sendFin(Stream st) {
        if (st.closed || !ready) return;
        try {
            sendInner(Proto.MSG_FIN, st.id, null);
        } catch (Exception ignored) {
        }
    }

    void closeFromApp(Stream st) {
        if (st.closed) return;
        st.closed = true;
        try {
            if (ready) sendInner(Proto.MSG_CLOSE, st.id, null);
        } catch (Exception ignored) {
        }
        streams.remove(st.id);
        st.closeApp();
    }

    private void failAllStreams() {
        List<Stream> list = new ArrayList<>(streams.values());
        streams.clear();
        for (Stream st : list) {
            st.closed = true;
            st.completeOpen(false, ERR_GENERAL, "соединение потеряно");
            st.closeApp();
        }
        failAllUdp();
    }

    // ------------------------------------------------------------------ misc

    private static void closeQuietly(Socket s) {
        try {
            if (s != null) s.close();
        } catch (IOException ignored) {
        }
    }

    private void status(String text, int kind) {
        Log.i("SkyRay", "status: " + text);
        Listener l = listener;
        if (l != null) l.onStatus(text, kind);
    }

    private void log(String line) {
        Log.i("SkyRay", line);
        Listener l = listener;
        if (l != null) l.onLog(line);
    }
}
