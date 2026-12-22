package com.skyray.app;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** SkyRay protocol v1: handshake, HKDF keys, AES-256-GCM frames with counter nonces. */
final class Proto {
    static final int VERSION = 1;

    // handshake frame types (plaintext)
    static final int HS_HELLO = 0x01;
    static final int HS_CHALLENGE = 0x02;
    static final int HS_AUTH_OK = 0x03;

    // inner (encrypted) message types
    static final int MSG_OPEN = 1;
    static final int MSG_OPEN_OK = 2;
    static final int MSG_OPEN_ERR = 3;
    static final int MSG_DATA = 4;
    static final int MSG_FIN = 5;
    static final int MSG_CLOSE = 6;
    static final int MSG_DGRAM = 7;

    static final int NONCE_LEN = 16;
    static final int MAX_DATA = 32 * 1024;

    static final byte[] AAD = "skyray/v1".getBytes(StandardCharsets.US_ASCII);
    static final SecureRandom RNG = new SecureRandom();

    private Proto() {}

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static byte[] parsePsk(String input) {
        if (input == null) throw new IllegalArgumentException("PSK пуст");
        String s = input.trim();
        if (s.isEmpty()) throw new IllegalArgumentException("PSK пуст");
        if (s.startsWith("hex:")) {
            String h = s.substring(4).trim();
            if (h.length() % 2 != 0) throw new IllegalArgumentException("PSK hex нечётной длины");
            byte[] out = new byte[h.length() / 2];
            for (int i = 0; i < out.length; i++) {
                out[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
            }
            return out;
        }
        if (s.startsWith("base64:")) {
            return android.util.Base64.decode(s.substring(7).trim(), android.util.Base64.DEFAULT);
        }
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // ---- crypto primitives

    static byte[] hmac(byte[] key, byte[]... parts) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) mac.update(p);
        return mac.doFinal();
    }

    static byte[] macLabeled(byte[] key, String label, byte[] a, byte[] b) throws Exception {
        return hmac(key, label.getBytes(StandardCharsets.US_ASCII), a, b);
    }

    static byte[] challengeMac(byte[] psk, byte[] clientNonce, byte[] serverNonce) throws Exception {
        return macLabeled(psk, "skyray/challenge/v1", clientNonce, serverNonce);
    }

    static byte[] authMac(byte[] psk, byte[] clientNonce, byte[] serverNonce) throws Exception {
        return macLabeled(psk, "skyray/auth/v1", clientNonce, serverNonce);
    }

    static byte[][] deriveKeys(byte[] psk, byte[] clientNonce, byte[] serverNonce) throws Exception {
        byte[] salt = concat(clientNonce, serverNonce);
        byte[] prk = hmac(salt, psk); // HKDF-Extract
        byte[] info = "skyray/v1/keys".getBytes(StandardCharsets.US_ASCII);
        byte[] okm = hkdfExpand(prk, info, 64);
        return new byte[][]{Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 64)}; // c2s, s2c
    }

    static byte[] hkdfExpand(byte[] prk, byte[] info, int len) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] t = new byte[0];
        int i = 1;
        while (out.size() < len) {
            t = hmac(prk, t, info, new byte[]{(byte) i});
            out.write(t, 0, Math.min(t.length, len - out.size()));
            i++;
        }
        return out.toByteArray();
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    static boolean constantTimeEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    // ---- AEAD with per-direction counter nonces

    static final class NonceState {
        final byte[] prefix;
        long counter = 0;

        NonceState(byte[] key) throws Exception {
            byte[] m = hmac(key, "skyray/v1/nonce-prefix".getBytes(StandardCharsets.US_ASCII));
            prefix = Arrays.copyOf(m, 4);
        }
    }

    static byte[] seal(byte[] key, NonceState st, byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];
        System.arraycopy(st.prefix, 0, nonce, 0, 4);
        long c = st.counter++;
        for (int i = 0; i < 8; i++) nonce[4 + i] = (byte) (c >>> (8 * (7 - i)));
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(AAD);
        byte[] ct = cipher.doFinal(plaintext);
        return concat(nonce, ct);
    }

    static byte[] open(byte[] key, NonceState st, byte[] frame) throws Exception {
        if (frame.length < 12 + 16) throw new SecurityException("frame too short");
        byte[] nonce = Arrays.copyOfRange(frame, 0, 12);
        for (int i = 0; i < 4; i++) {
            if (nonce[i] != st.prefix[i]) throw new SecurityException("unexpected nonce prefix");
        }
        long c = 0;
        for (int i = 0; i < 8; i++) c = (c << 8) | (nonce[4 + i] & 0xffL);
        if (c != st.counter) throw new SecurityException("unexpected frame counter");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(AAD);
        byte[] pt = cipher.doFinal(frame, 12, frame.length - 12);
        st.counter++;
        return pt;
    }

    // ---- message codecs

    static byte[] buildHello(byte[] clientNonce) {
        byte[] b = new byte[2 + NONCE_LEN];
        b[0] = (byte) HS_HELLO;
        b[1] = (byte) VERSION;
        System.arraycopy(clientNonce, 0, b, 2, NONCE_LEN);
        return b;
    }

    static byte[] buildAuthOk(byte[] psk, byte[] clientNonce, byte[] serverNonce) throws Exception {
        byte[] mac = authMac(psk, clientNonce, serverNonce);
        byte[] b = new byte[2 + 32];
        b[0] = (byte) HS_AUTH_OK;
        b[1] = (byte) VERSION;
        System.arraycopy(mac, 0, b, 2, 32);
        return b;
    }

    static byte[] encodeMsg(int type, int streamId, byte[] payload) {
        byte[] p = payload == null ? new byte[0] : payload;
        byte[] b = new byte[5 + p.length];
        b[0] = (byte) type;
        b[1] = (byte) (streamId >>> 24);
        b[2] = (byte) (streamId >>> 16);
        b[3] = (byte) (streamId >>> 8);
        b[4] = (byte) streamId;
        System.arraycopy(p, 0, b, 5, p.length);
        return b;
    }

    static final class Dgram {
        final String host;
        final int port;
        final byte[] data;

        Dgram(String host, int port, byte[] data) {
            this.host = host;
            this.port = port;
            this.data = data;
        }
    }

    static byte[] encodeDatagram(String host, int port, byte[] data) {
        byte[] h = host.getBytes(StandardCharsets.UTF_8);
        if (h.length == 0 || h.length > 255) throw new IllegalArgumentException("bad host");
        if (port < 1 || port > 65535) throw new IllegalArgumentException("bad port");
        byte[] p = data == null ? new byte[0] : data;
        byte[] b = new byte[1 + h.length + 2 + p.length];
        b[0] = (byte) h.length;
        System.arraycopy(h, 0, b, 1, h.length);
        b[1 + h.length] = (byte) (port >>> 8);
        b[2 + h.length] = (byte) port;
        System.arraycopy(p, 0, b, 3 + h.length, p.length);
        return b;
    }

    static Dgram decodeDatagram(byte[] payload) {
        if (payload == null || payload.length < 4) throw new IllegalArgumentException("truncated datagram");
        int hl = payload[0] & 0xff;
        if (payload.length < 1 + hl + 2) throw new IllegalArgumentException("truncated datagram");
        String host = new String(payload, 1, hl, StandardCharsets.UTF_8);
        int port = ((payload[1 + hl] & 0xff) << 8) | (payload[2 + hl] & 0xff);
        if (host.isEmpty() || port < 1) throw new IllegalArgumentException("bad datagram");
        byte[] data = Arrays.copyOfRange(payload, 3 + hl, payload.length);
        return new Dgram(host, port, data);
    }

    static byte[] encodeOpen(String host, int port) {
        byte[] h = host.getBytes(StandardCharsets.UTF_8);
        if (h.length == 0 || h.length > 255) throw new IllegalArgumentException("bad host");
        if (port < 1 || port > 65535) throw new IllegalArgumentException("bad port");
        byte[] b = new byte[1 + h.length + 2];
        b[0] = (byte) h.length;
        System.arraycopy(h, 0, b, 1, h.length);
        b[1 + h.length] = (byte) (port >>> 8);
        b[2 + h.length] = (byte) port;
        return b;
    }
}
