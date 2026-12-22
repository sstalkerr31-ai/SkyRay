package com.skyray.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.Log;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public class MainActivity extends Activity implements SkyRayEngine.Listener {
    private static final int BG = Color.parseColor("#14161a");
    private static final int PANEL = Color.parseColor("#1c1f26");
    private static final int FIELD = Color.parseColor("#0f1115");
    private static final int FG = Color.parseColor("#e6e8ee");
    private static final int MUTED = Color.parseColor("#8b93a1");
    private static final int ACCENT = Color.parseColor("#4f8cff");
    private static final int GREEN = Color.parseColor("#35c26a");
    private static final int ORANGE = Color.parseColor("#f5a623");
    private static final int RED = Color.parseColor("#ff5d5d");

    private static final String DEF_SERVER = "wss://sky.example.com:8444/account/ws";
    private static final String DEF_IP = "";
    private static final String DEF_PORT = "1080";

    private EditText eServer, eIp, ePsk, ePort;
    private Button btnStart, btnStop, btnCopy;
    private TextView tvStatus, tvLog;
    private ScrollView logScroll;
    private SkyRayEngine engine;
    private SharedPreferences prefs;
    private final StringBuilder logBuf = new StringBuilder();
    private final SimpleDateFormat ts = new SimpleDateFormat("HH:mm:ss", Locale.US);
    private boolean udpTest = false;

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        prefs = getSharedPreferences("skyray", MODE_PRIVATE);
        engine = new SkyRayEngine(this);
        engine.setListener(this);
        setContentView(buildUi());
        loadFields();
        applyIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        applyIntent(intent);
    }

    @Override
    protected void onDestroy() {
        engine.stop();
        super.onDestroy();
    }

    // ------------------------------------------------------------------ UI

    private EditText makeEdit(String value, String hint, int inputType, float size) {
        EditText e = new EditText(this);
        e.setText(value);
        e.setHint(hint);
        e.setInputType(inputType);
        e.setTextColor(FG);
        e.setHintTextColor(MUTED);
        e.setBackgroundColor(FIELD);
        e.setPadding(dp(10), dp(8), dp(10), dp(8));
        e.setTextSize(TypedValue.COMPLEX_UNIT_SP, size);
        e.setTypeface(Typeface.MONOSPACE);
        e.setSingleLine(true);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(4);
        lp.bottomMargin = dp(8);
        e.setLayoutParams(lp);
        return e;
    }

    private TextView makeLabel(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextColor(MUTED);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        return t;
    }

    private Button makeButton(String text, int bg, int fg) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setBackgroundColor(bg);
        b.setTextColor(fg);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.rightMargin = dp(6);
        b.setLayoutParams(lp);
        return b;
    }

    private ScrollView buildUi() {
        ScrollView root = new ScrollView(this);
        root.setBackgroundColor(BG);
        root.setFillViewport(true);

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(14), dp(16), dp(16));
        root.addView(box);

        TextView title = new TextView(this);
        title.setText("SkyRay");
        title.setTextColor(FG);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(title);

        TextView sub = new TextView(this);
        sub.setText("туннель поверх WebSocket · локальный прокси 127.0.0.1:порт");
        sub.setTextColor(MUTED);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        box.addView(sub);

        box.addView(makeLabel("Сервер (ws:// или wss://)"));
        eServer = makeEdit(DEF_SERVER, "wss://HOST:PORT/account/ws", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI, 12);
        box.addView(eServer);

        box.addView(makeLabel("IP сервера (опц.) — коннект на IP без DNS, сертификат проверяется по имени"));
        eIp = makeEdit(DEF_IP, "например 203.0.113.10", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI, 13);
        box.addView(eIp);

        box.addView(makeLabel("PSK (ключ)"));
        ePsk = makeEdit("", "hex:... или base64:... или строка", InputType.TYPE_CLASS_TEXT, 12);
        box.addView(ePsk);

        box.addView(makeLabel("Порт локального прокси (SOCKS5 + HTTP CONNECT)"));
        ePort = makeEdit(DEF_PORT, "1080", InputType.TYPE_CLASS_NUMBER, 13);
        box.addView(ePort);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        btnStart = makeButton("▶ Запустить", ACCENT, Color.WHITE);
        btnStop = makeButton("■ Остановить", 0xFF2A2F3A, FG);
        btnCopy = makeButton("Копировать лог", 0xFF2A2F3A, FG);
        btnStop.setEnabled(false);
        btnStart.setOnClickListener(v -> doStart());
        btnStop.setOnClickListener(v -> doStop());
        btnCopy.setOnClickListener(v -> copyLog());
        row.addView(btnStart);
        row.addView(btnStop);
        row.addView(btnCopy);
        box.addView(row);

        tvStatus = new TextView(this);
        tvStatus.setText("● Остановлен");
        tvStatus.setTextColor(MUTED);
        tvStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        tvStatus.setTypeface(Typeface.DEFAULT_BOLD);
        tvStatus.setBackgroundColor(PANEL);
        tvStatus.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        slp.topMargin = dp(10);
        slp.bottomMargin = dp(8);
        tvStatus.setLayoutParams(slp);
        box.addView(tvStatus);

        TextView hint = new TextView(this);
        hint.setText("Приложения: SOCKS5 127.0.0.1:1080 (Telegram — «Use custom proxy» → SOCKS5) или HTTP-прокси 127.0.0.1:1080. Системный VPN на Android — приложение sing-box с конфигом из integrations/sing-box/.");
        hint.setTextColor(MUTED);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        box.addView(hint);

        logScroll = new ScrollView(this);
        logScroll.setBackgroundColor(FIELD);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(280));
        llp.topMargin = dp(10);
        logScroll.setLayoutParams(llp);
        tvLog = new TextView(this);
        tvLog.setTextColor(Color.parseColor("#c9d1d9"));
        tvLog.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setPadding(dp(8), dp(6), dp(8), dp(6));
        tvLog.setTextIsSelectable(true);
        logScroll.addView(tvLog);
        box.addView(logScroll);

        return root;
    }

    private void loadFields() {
        eServer.setText(prefs.getString("server", DEF_SERVER));
        eIp.setText(prefs.getString("ip", DEF_IP));
        ePsk.setText(prefs.getString("psk", ""));
        ePort.setText(prefs.getString("port", DEF_PORT));
    }

    private void saveFields() {
        prefs.edit()
                .putString("server", eServer.getText().toString().trim())
                .putString("ip", eIp.getText().toString().trim())
                .putString("psk", ePsk.getText().toString().trim())
                .putString("port", ePort.getText().toString().trim())
                .apply();
    }

    /** Optional automation / testing: am start ... --es server ... --es ip ... --es psk ... --es port ... --ez autostart true */
    private void applyIntent(Intent intent) {
        if (intent == null) return;
        boolean changed = false;
        String v;
        if ((v = intent.getStringExtra("server")) != null) { eServer.setText(v); changed = true; }
        if ((v = intent.getStringExtra("ip")) != null) { eIp.setText(v); changed = true; }
        if ((v = intent.getStringExtra("psk")) != null) { ePsk.setText(v); changed = true; }
        if ((v = intent.getStringExtra("port")) != null) { ePort.setText(v); changed = true; }
        if (changed) saveFields();
        if (intent.getBooleanExtra("udptest", false)) udpTest = true;
        if (intent.getBooleanExtra("autostart", false)) doStart();
    }

    private void doStart() {
        String server = eServer.getText().toString().trim();
        String ip = eIp.getText().toString().trim();
        String psk = ePsk.getText().toString().trim();
        String portS = ePort.getText().toString().trim();
        if (!(server.startsWith("ws://") || server.startsWith("wss://"))) {
            appendLog("Ошибка: сервер должен начинаться с ws:// или wss://");
            Toast.makeText(this, "Сервер должен начинаться с ws:// или wss://", Toast.LENGTH_LONG).show();
            return;
        }
        if (psk.isEmpty()) {
            appendLog("Ошибка: укажи PSK");
            Toast.makeText(this, "Укажи PSK (ключ с сервера)", Toast.LENGTH_LONG).show();
            return;
        }
        int port;
        try {
            port = Integer.parseInt(portS);
        } catch (Exception e) {
            port = 0;
        }
        if (port < 1 || port > 65535) {
            appendLog("Ошибка: порт должен быть 1..65535");
            Toast.makeText(this, "Порт должен быть 1..65535", Toast.LENGTH_LONG).show();
            return;
        }
        saveFields();
        logBuf.setLength(0);
        tvLog.setText("");
        btnStart.setEnabled(false);
        btnStop.setEnabled(true);
        try {
            engine.start(server, ip, psk, port);
            appendLog("Запуск: " + server + (ip.isEmpty() ? "" : " · IP " + ip) + " · порт " + port);
        } catch (Exception e) {
            appendLog("Ошибка запуска: " + e.getMessage());
            btnStart.setEnabled(true);
            btnStop.setEnabled(false);
            return;
        }
        if (udpTest) {
            udpTest = false;
            runUdpSelfTest(port);
        }
    }

    private void uiLog(final String line) {
        runOnUiThread(() -> appendLog(line));
    }

    /** Automation: --ez udptest true — sends a UDP DNS query through our own SOCKS5 UDP ASSOCIATE. */
    private void runUdpSelfTest(final int port) {
        new Thread(() -> {
            java.net.Socket ctrl = null;
            java.net.DatagramSocket u = null;
            try {
                long t0 = System.currentTimeMillis();
                while (System.currentTimeMillis() - t0 < 12000 && !engine.isReady()) Thread.sleep(100);
                if (!engine.isReady()) {
                    uiLog("UDP self-test: FAIL (туннель не готов)");
                    return;
                }
                ctrl = new java.net.Socket("127.0.0.1", port);
                ctrl.setSoTimeout(6000);
                java.io.InputStream in = ctrl.getInputStream();
                java.io.OutputStream out = ctrl.getOutputStream();
                out.write(new byte[]{5, 1, 0});
                out.flush();
                byte[] r = new byte[2];
                readFully(in, r);
                if (r[0] != 5 || r[1] != 0) throw new IllegalStateException("greeting failed " + r[0] + "," + r[1]);
                out.write(new byte[]{5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
                out.flush();
                byte[] rep = new byte[10];
                readFully(in, rep);
                if (rep[0] != 5 || rep[1] != 0) throw new IllegalStateException("associate failed, code " + rep[1]);
                int relayPort = ((rep[8] & 0xff) << 8) | (rep[9] & 0xff);

                u = new java.net.DatagramSocket();
                u.setSoTimeout(6000);
                java.io.ByteArrayOutputStream q = new java.io.ByteArrayOutputStream();
                q.write(new byte[]{0, 0, 0, 1, 8, 8, 8, 8, 0, 53}); // 8.8.8.8:53
                q.write(new byte[]{(byte) 0xab, (byte) 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1});
                byte[] msg = q.toByteArray();
                u.send(new java.net.DatagramPacket(msg, msg.length, java.net.InetAddress.getByName("127.0.0.1"), relayPort));
                byte[] rbuf = new byte[2048];
                java.net.DatagramPacket rp = new java.net.DatagramPacket(rbuf, rbuf.length);
                u.receive(rp);
                int len = rp.getLength();
                if (len < 10 + 12) throw new IllegalStateException("short reply " + len);
                int rcode = rbuf[10 + 3] & 0x0f;
                String src = (rbuf[4] & 0xff) + "." + (rbuf[5] & 0xff) + "." + (rbuf[6] & 0xff) + "." + (rbuf[7] & 0xff);
                uiLog("UDP self-test: " + (rcode == 0 ? "OK" : "FAIL") + " (ответ " + len + " байт от " + src + ", rcode=" + rcode + ")");
            } catch (Exception e) {
                uiLog("UDP self-test: FAIL " + e);
            } finally {
                try { if (u != null) u.close(); } catch (Exception ignored) {}
                try { if (ctrl != null) ctrl.close(); } catch (Exception ignored) {}
            }
        }, "skyray-udptest").start();
    }

    private static void readFully(java.io.InputStream in, byte[] buf) throws java.io.IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new java.io.EOFException("eof");
            off += n;
        }
    }

    private void doStop() {
        engine.stop();
        setStatus("● Остановлен", MUTED);
        btnStart.setEnabled(true);
        btnStop.setEnabled(false);
    }

    private void copyLog() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("SkyRay log", logBuf.toString()));
            appendLog("Журнал скопирован в буфер обмена");
        } catch (Exception e) {
            appendLog("Не удалось скопировать: " + e.getMessage());
        }
    }

    private void setStatus(String text, int color) {
        tvStatus.setText(text);
        tvStatus.setTextColor(color);
    }

    private void appendLog(String line) {
        Log.i("SkyRayUI", line);
        logBuf.append(ts.format(new Date())).append("  ").append(line).append('\n');
        tvLog.setText(logBuf.toString());
        logScroll.post(() -> logScroll.fullScroll(ScrollView.FOCUS_DOWN));
    }

    // ------------------------------------------------------------------ engine callbacks (background threads)

    @Override
    public void onStatus(String text, int kind) {
        runOnUiThread(() -> {
            setStatus(text, kind == 2 ? GREEN : kind == 1 ? ORANGE : kind == 3 ? RED : MUTED);
            if (kind == 0) {
                btnStart.setEnabled(true);
                btnStop.setEnabled(false);
            }
        });
    }

    @Override
    public void onLog(String line) {
        runOnUiThread(() -> appendLog(line));
    }
}
