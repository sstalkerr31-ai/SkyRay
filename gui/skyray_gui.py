#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SkyRay GUI — простой графический клиент (режим прокси).

Только стандартная библиотека Python 3.8+ (tkinter), внешних зависимостей нет.
Запускает client/cli.js из этого же репозитория и даёт:
  * старт/стоп туннеля, статус и лог;
  * кнопку «Проверить IP через туннель» (api.ipify.org через локальный SOCKS5);
  * тумблер системного прокси Windows: socks=127.0.0.1:PORT (Chrome, Edge),
    прежние настройки восстанавливаются при «Стоп» и закрытии окна.

Без окна (проверка):  python gui/skyray_gui.py --check-ip 1080
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import messagebox
except Exception:  # pragma: no cover
    tk = None

IS_WIN = os.name == "nt"
ROOT = Path(__file__).resolve().parent.parent
CLI_JS = ROOT / "client" / "cli.js"
CONFIG_PATH = Path(__file__).resolve().parent / "skyray_gui_config.json"
# previous Windows proxy settings, kept on disk so a crash or reboot cannot leave the dead proxy behind
PROXY_BACKUP = Path(__file__).resolve().parent / "skyray_proxy_backup.json"

DEFAULTS = {
    "server": "wss://sky.example.com:8444/account/ws",
    "psk": "",
    "port": 1080,
    "conns": 2,
    "system_proxy": False,
    "insecure": False,   # pass --insecure to the client (self-signed wss:// certificates)
    "connect_ip": "",    # dial this IP instead of resolving the server hostname (no DNS needed)
}

# palette
BG = "#14161a"
PANEL = "#1c1f26"
FIELD = "#0f1115"
FG = "#e6e8ee"
MUTED = "#8b93a1"
ACCENT = "#4f8cff"
GREEN = "#35c26a"
ORANGE = "#f5a623"
RED = "#ff5d5d"

HINT_TEMPLATE = (
    "Порт {port} понимает и SOCKS5 (socks5h://127.0.0.1:{port}), и HTTP-прокси (127.0.0.1:{port}). "
    "Chrome/Edge берут системный прокси Windows; Firefox — SOCKS v5 + «Proxy DNS when using SOCKS v5». "
    "Если включён v2RayTun в режиме TUN — выключи его на время проверки, иначе весь трафик забирает он."
)


def find_node():
    exe = shutil.which("node")
    if exe:
        return exe
    if IS_WIN:
        for base in (
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
            Path(os.environ.get("LOCALAPPDATA", "")),
        ):
            for sub in (Path("nodejs") / "node.exe", Path("Programs") / "nodejs" / "node.exe"):
                cand = base / sub
                if cand.is_file():
                    return str(cand)
    return None


# --------------------------------------------------------------------------- SOCKS5 probe

def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("соединение закрыто")
        buf += chunk
    return buf


def socks5_open(proxy_port, host, port, timeout=10.0, proxy_host="127.0.0.1"):
    """Открыть TCP-соединение к host:port через локальный SOCKS5 (с удалённым DNS)."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        rep = _recv_exact(sock, 2)
        if rep != b"\x05\x00":
            raise ConnectionError("SOCKS5: сервер не принял метод без пароля")
        h = host.encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
        head = _recv_exact(sock, 4)
        if head[0] != 5:
            raise ConnectionError("SOCKS5: неверный ответ")
        if head[1] != 0:
            raise ConnectionError(f"SOCKS5: отказ, код {head[1]}")
        atyp = head[3]
        if atyp == 1:
            _recv_exact(sock, 4 + 2)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2)
        elif atyp == 3:
            n = _recv_exact(sock, 1)[0]
            _recv_exact(sock, n + 2)
        else:
            raise ConnectionError("SOCKS5: неизвестный тип адреса")
        return sock
    except Exception:
        sock.close()
        raise


IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{3,45}$")


def socks_check_ip(proxy_port, timeout=10.0):
    """Вернуть (ip, None) — внешний IP по версии api.ipify.org через SOCKS5, либо (None, ошибка)."""
    try:
        sock = socks5_open(proxy_port, "api.ipify.org", 443, timeout=timeout)
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(sock, server_hostname="api.ipify.org") as s:
            s.settimeout(timeout)
            s.sendall(
                b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: skyray-gui\r\nConnection: close\r\n\r\n"
            )
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        body = data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace").strip()
        if IP_RE.match(body):
            return body, None
        return None, f"неожиданный ответ: {body[:80]!r}"
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


# --------------------------------------------------------------------------- Windows system proxy

_ISET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _win_proxy_get():
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _ISET_KEY) as k:
        try:
            en = int(winreg.QueryValueEx(k, "ProxyEnable")[0])
        except FileNotFoundError:
            en = 0
        try:
            srv = str(winreg.QueryValueEx(k, "ProxyServer")[0])
        except FileNotFoundError:
            srv = ""
    return en, srv


def _win_notify():
    try:
        import ctypes

        w = ctypes.windll.wininet
        w.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        w.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def win_proxy_set(enable, server):
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _ISET_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enable else 0)
        if server is not None:
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
    _win_notify()


# --------------------------------------------------------------------------- GUI

class SkyRayApp:
    STATUS = {
        "stopped": (MUTED, "● Остановлен"),
        "connecting": (ORANGE, "● Подключение…"),
        "error": (RED, "● Ошибка подключения — смотри лог"),
        "ready": (GREEN, "● Работает — SOCKS5 127.0.0.1:{port}"),
    }

    def __init__(self, root):
        self.root = root
        self.proc = None
        self.saved_proxy = None
        self.proxy_active = False
        self.ready = False
        self.q = queue.Queue()
        self.cfg = self._load_cfg()
        self._build()
        self._recover_sysproxy()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(50, self._pump)

    # ---- config
    def _load_cfg(self):
        cfg = dict(DEFAULTS)
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k in DEFAULTS:
                    if k in data:
                        cfg[k] = data[k]
        except Exception:
            pass
        return cfg

    def _save_cfg(self, server, psk, port, conns, system_proxy, insecure=False, connect_ip=""):
        try:
            CONFIG_PATH.write_text(
                json.dumps(
                    {
                        "server": server,
                        "psk": psk,
                        "port": port,
                        "conns": conns,
                        "system_proxy": system_proxy,
                        "insecure": bool(insecure),
                        "connect_ip": connect_ip,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except Exception:
            pass

    # ---- widgets
    def _entry(self, parent, var, width=46, show=None):
        return tk.Entry(
            parent,
            textvariable=var,
            width=width,
            bg=FIELD,
            fg=FG,
            insertbackground=FG,
            disabledbackground=FIELD,
            relief="flat",
            highlightthickness=1,
            highlightbackground="#2a2f3a",
            highlightcolor=ACCENT,
            font=("Segoe UI", 10),
            show=show,
        )

    def _button(self, parent, text, bg, command, fg=FG):
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground="#3a4150",
            activeforeground=FG,
            relief="flat",
            bd=0,
            padx=14,
            pady=7,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            disabledforeground="#5b6270",
        )

    def _label(self, parent, text, color=MUTED, size=10, bold=False):
        return tk.Label(
            parent, text=text, bg=BG, fg=color, font=("Segoe UI", size, "bold" if bold else "normal")
        )

    def _build(self):
        root = self.root
        root.title("SkyRay — прокси-клиент")
        root.geometry("800x620")
        root.minsize(720, 540)
        root.configure(bg=BG)

        head = tk.Frame(root, bg=BG)
        head.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(head, text="SkyRay", bg=BG, fg=FG, font=("Segoe UI", 18, "bold")).pack(side="left")
        tk.Label(
            head, text="  туннель поверх WebSocket · локальный SOCKS5", bg=BG, fg=MUTED, font=("Segoe UI", 10)
        ).pack(side="left", pady=(6, 0))

        self.var_server = tk.StringVar(value=str(self.cfg["server"]))
        self.var_psk = tk.StringVar(value=str(self.cfg["psk"]))
        self.var_port = tk.StringVar(value=str(self.cfg["port"]))
        self.var_conns = tk.StringVar(value=str(self.cfg["conns"]))
        self.var_sysproxy = tk.BooleanVar(value=bool(self.cfg["system_proxy"]))
        self.var_showpsk = tk.BooleanVar(value=False)
        self.var_connectip = tk.StringVar(value=str(self.cfg.get("connect_ip", "")))

        form = tk.Frame(root, bg=BG)
        form.pack(fill="x", padx=16)
        form.columnconfigure(1, weight=1)

        r = 0
        self._label(form, "Сервер").grid(row=r, column=0, sticky="w", pady=4, padx=(0, 10))
        self.e_server = self._entry(form, self.var_server)
        self.e_server.grid(row=r, column=1, sticky="we", pady=4)
        r += 1

        self._label(form, "PSK (ключ)").grid(row=r, column=0, sticky="w", pady=4, padx=(0, 10))
        pskrow = tk.Frame(form, bg=BG)
        pskrow.grid(row=r, column=1, sticky="we", pady=4)
        pskrow.columnconfigure(0, weight=1)
        self.e_psk = self._entry(pskrow, self.var_psk, show="•")
        self.e_psk.grid(row=0, column=0, sticky="we")
        tk.Checkbutton(
            pskrow,
            text="показать",
            variable=self.var_showpsk,
            command=self._toggle_psk,
            bg=BG,
            fg=MUTED,
            selectcolor=PANEL,
            activebackground=BG,
            activeforeground=FG,
            highlightthickness=0,
            font=("Segoe UI", 9),
        ).grid(row=0, column=1, padx=(8, 0))
        r += 1

        self._label(form, "IP сервера (опц.)").grid(row=r, column=0, sticky="w", pady=4, padx=(0, 10))
        iprow = tk.Frame(form, bg=BG)
        iprow.grid(row=r, column=1, sticky="w", pady=4)
        self.e_ip = self._entry(iprow, self.var_connectip, width=18)
        self.e_ip.pack(side="left")
        self._label(iprow, "  напрямую на IP, без DNS (нужно при включённом TUN)").pack(side="left")
        r += 1

        opts = tk.Frame(form, bg=BG)
        opts.grid(row=r, column=1, sticky="w", pady=(6, 2))
        self._label(opts, "Порт SOCKS5:").pack(side="left")
        self.e_port = self._entry(opts, self.var_port, width=6)
        self.e_port.pack(side="left", padx=(6, 18))
        self._label(opts, "Соединений:").pack(side="left")
        self.sp_conns = tk.Spinbox(
            opts,
            from_=1,
            to=8,
            width=3,
            textvariable=self.var_conns,
            bg=FIELD,
            fg=FG,
            buttonbackground=PANEL,
            insertbackground=FG,
            relief="flat",
            highlightthickness=1,
            highlightbackground="#2a2f3a",
            font=("Segoe UI", 10),
        )
        self.sp_conns.pack(side="left", padx=(6, 18))
        tk.Checkbutton(
            opts,
            text="Системный прокси Windows (127.0.0.1:PORT)",
            variable=self.var_sysproxy,
            bg=BG,
            fg=FG,
            selectcolor=PANEL,
            activebackground=BG,
            activeforeground=FG,
            highlightthickness=0,
            font=("Segoe UI", 9),
        ).pack(side="left")

        for w in (self.e_server, self.e_psk, self.e_port, self.e_ip):
            w.bind("<Return>", lambda _e: self.start())

        btns = tk.Frame(root, bg=BG)
        btns.pack(fill="x", padx=16, pady=(10, 6))
        self.btn_start = self._button(btns, "▶  Запустить", ACCENT, self.start, fg="white")
        self.btn_start.pack(side="left")
        self.btn_stop = self._button(btns, "■  Остановить", "#2a2f3a", self.stop)
        self.btn_stop.pack(side="left", padx=(8, 0))
        self.btn_stop.configure(state=tk.DISABLED)
        self.btn_ip = self._button(btns, "Проверить IP через туннель", "#2a2f3a", self.check_ip)
        self.btn_ip.pack(side="left", padx=(8, 0))
        self.btn_ip.configure(state=tk.DISABLED)
        self.var_ip = tk.StringVar(value="")
        tk.Label(btns, textvariable=self.var_ip, bg=BG, fg=GREEN, font=("Consolas", 10, "bold")).pack(
            side="left", padx=(14, 0)
        )

        st = tk.Frame(root, bg=PANEL)
        st.pack(fill="x", padx=16, pady=(4, 6))
        self.var_status = tk.StringVar(value="● Остановлен")
        self.lbl_status = tk.Label(
            st,
            textvariable=self.var_status,
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 11, "bold"),
            anchor="w",
            padx=12,
            pady=8,
        )
        self.lbl_status.pack(fill="x")

        self.var_hint = tk.StringVar(value=HINT_TEMPLATE.format(port=self.cfg["port"]))
        tk.Label(
            root,
            textvariable=self.var_hint,
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=760,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=16)

        loghdr = tk.Frame(root, bg=BG)
        loghdr.pack(fill="x", padx=16, pady=(6, 0))
        self._label(loghdr, "Журнал").pack(side="left")
        tk.Button(
            loghdr,
            text="Копировать лог",
            command=self.copy_log,
            bg="#2a2f3a",
            fg=FG,
            activebackground="#3a4150",
            activeforeground=FG,
            relief="flat",
            bd=0,
            padx=10,
            pady=3,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="right")

        logf = tk.Frame(root, bg=FIELD)
        logf.pack(fill="both", expand=True, padx=16, pady=(4, 14))
        self.txt = tk.Text(
            logf,
            bg=FIELD,
            fg="#c9d1d9",
            insertbackground=FG,
            relief="flat",
            font=("Consolas", 9),
            wrap="word",
            state=tk.DISABLED,
            padx=8,
            pady=6,
        )
        self.txt.bind("<Control-c>", lambda _e: self.copy_log())
        sb = tk.Scrollbar(logf, command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt.pack(side="left", fill="both", expand=True)

    def _toggle_psk(self):
        self.e_psk.configure(show="" if self.var_showpsk.get() else "•")

    def copy_log(self):
        try:
            text = self.txt.get("1.0", "end").strip()
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update_idletasks()
            self._append_log(f"[{time.strftime('%H:%M:%S')}] Журнал скопирован в буфер обмена")
        except Exception as e:
            self._append_log(f"[{time.strftime('%H:%M:%S')}] Не удалось скопировать: {e}")

    # ---- helpers
    def _port(self):
        return int(str(self.var_port.get()).strip())

    def _append_log(self, line):
        try:
            if not self.root.winfo_exists():
                return
            self.txt.configure(state=tk.NORMAL)
            self.txt.insert("end", line + "\n")
            if int(self.txt.index("end-1c").split(".")[0]) > 1500:
                self.txt.delete("1.0", "200.0")
            self.txt.see("end")
            self.txt.configure(state=tk.DISABLED)
        except Exception:
            pass

    def log(self, msg):
        """Потокобезопасно: строка попадёт в лог из главного потока."""
        self.q.put(("log", f"[{time.strftime('%H:%M:%S')}] {msg}"))

    def _set_status_ui(self, kind):
        """Только из главного потока."""
        color, text = self.STATUS.get(kind, (MUTED, kind))
        try:
            text = text.format(port=self._port())
        except Exception:
            pass
        self.ready = kind == "ready"
        self.lbl_status.configure(fg=color)
        self.var_status.set(text)
        self.btn_ip.configure(state=tk.NORMAL if self.ready else tk.DISABLED)

    # ---- event pump (main thread)
    def _pump(self):
        try:
            if not self.root.winfo_exists():
                return
        except Exception:
            return
        try:
            for _ in range(300):
                ev = self.q.get_nowait()
                kind = ev[0]
                if kind == "log":
                    self._append_log(ev[1])
                elif kind == "line":
                    self._on_line_ui(ev[1])
                elif kind == "exit":
                    self._on_exit_ui(ev[1], ev[2])
                elif kind == "ip":
                    self._on_ip_ui(ev[1], ev[2])
        except queue.Empty:
            pass
        except Exception as e:
            try:
                self._append_log(f"[pump error] {e!r}")
            except Exception:
                pass
        try:
            self.root.after(50, self._pump)
        except Exception:
            pass

    def _on_line_ui(self, line):
        self._append_log("  " + line)
        low = line.lower()
        if "[tunnel] ready" in low:
            self._set_status_ui("ready")
            self._maybe_enable_sysproxy()
        elif "error" in low and not self.ready and self.proc is not None:
            self._set_status_ui("error")

    def _on_exit_ui(self, proc, code):
        if self.proc is not proc:
            return
        self.proc = None
        self._restore_sysproxy()
        self._append_log(f"[{time.strftime('%H:%M:%S')}] Процесс завершён (код {code})")
        self.btn_start.configure(state=tk.NORMAL)
        self.btn_stop.configure(state=tk.DISABLED)
        self._set_status_ui("stopped")

    def _on_ip_ui(self, ip, err):
        if ip:
            self.var_ip.set("IP: " + ip)
            self._append_log(f"[{time.strftime('%H:%M:%S')}] Внешний IP через туннель: {ip}")
        else:
            self.var_ip.set("ошибка")
            self._append_log(f"[{time.strftime('%H:%M:%S')}] Проверка IP не удалась: {err}")
        self.btn_ip.configure(state=tk.NORMAL if self.ready else tk.DISABLED)

    # ---- system proxy (main thread only)
    def _maybe_enable_sysproxy(self):
        if not (IS_WIN and self.var_sysproxy.get()) or self.proxy_active:
            return
        try:
            port = self._port()
            self.saved_proxy = _win_proxy_get()
            PROXY_BACKUP.write_text(
                json.dumps({"enable": self.saved_proxy[0], "server": self.saved_proxy[1], "ours": f"127.0.0.1:{port}"}),
                encoding="utf-8",
            )
            # plain host:port in WinINET = HTTP proxy for all protocols; Chrome honours it
            # (socks=host:port in the registry is ignored by Chromium, hence the HTTP proxy path).
            win_proxy_set(True, f"127.0.0.1:{port}")
            self.proxy_active = True
            self.log(f"Системный прокси Windows включён: 127.0.0.1:{port} (HTTP-прокси; Chrome/Edge подхватят автоматически)")
        except Exception as e:
            self.log(f"Не удалось включить системный прокси: {e}")

    def _restore_sysproxy(self):
        if not self.proxy_active or self.saved_proxy is None:
            return
        try:
            en, srv = self.saved_proxy
            win_proxy_set(bool(en), srv)
            PROXY_BACKUP.unlink(missing_ok=True)
            self.log("Системный прокси Windows восстановлен как было")
        except Exception as e:
            self.log(f"Не удалось восстановить системный прокси: {e}")
        self.proxy_active = False
        self.saved_proxy = None

    def _recover_sysproxy(self):
        """Restore the proxy if the previous run died without doing it."""
        if not IS_WIN or not PROXY_BACKUP.is_file():
            return
        try:
            data = json.loads(PROXY_BACKUP.read_text(encoding="utf-8"))
            if _win_proxy_get()[1] == data["ours"]:
                win_proxy_set(bool(data["enable"]), str(data["server"]))
                self.log("Прошлый запуск не вернул системный прокси — восстановил")
            PROXY_BACKUP.unlink()
        except Exception as e:
            self.log(f"Не удалось восстановить системный прокси: {e}")

    # ---- actions (main thread)
    def start(self):
        if self.proc and self.proc.poll() is None:
            return
        server = self.var_server.get().strip()
        psk = self.var_psk.get().strip()
        try:
            port = self._port()
        except Exception:
            port = 0
        try:
            conns = int(str(self.var_conns.get()).strip())
        except Exception:
            conns = 1
        conns = max(1, min(8, conns))
        if not (server.startswith("ws://") or server.startswith("wss://")):
            messagebox.showerror("SkyRay", "Сервер должен начинаться с ws:// или wss://")
            return
        if not psk:
            messagebox.showerror("SkyRay", "Укажи PSK (общий ключ с сервером)")
            return
        if not (1 <= port <= 65535):
            messagebox.showerror("SkyRay", "Порт SOCKS5 должен быть от 1 до 65535")
            return
        node = find_node()
        if not node:
            messagebox.showerror("SkyRay", "Node.js не найден. Установи Node.js 18+ (nodejs.org)")
            return
        if not CLI_JS.is_file():
            messagebox.showerror("SkyRay", f"Не найден {CLI_JS}")
            return

        insecure = bool(self.cfg.get("insecure", False))
        if insecure:
            self.log("ВНИМАНИЕ: проверка TLS-сертификата отключена (insecure)")
        connect_ip = self.var_connectip.get().strip()
        self._save_cfg(server, psk, port, conns, bool(self.var_sysproxy.get()), insecure, connect_ip)
        args = [
            node,
            str(CLI_JS),
            "--server",
            server,
            "--listen",
            f"127.0.0.1:{port}",
            "--conns",
            str(conns),
        ]
        if insecure:
            args.append("--insecure")
        if connect_ip:
            args += ["--connect-ip", connect_ip]
        try:
            self.proc = subprocess.Popen(
                args,
                env=dict(os.environ, SKYRAY_PSK=psk),
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=0x08000000 if IS_WIN else 0,  # CREATE_NO_WINDOW
            )
        except Exception as e:
            messagebox.showerror("SkyRay", f"Не удалось запустить клиент: {e}")
            return

        self.var_hint.set(HINT_TEMPLATE.format(port=port))
        self.btn_start.configure(state=tk.DISABLED)
        self.btn_stop.configure(state=tk.NORMAL)
        self.var_ip.set("")
        self._set_status_ui("connecting")
        self.log(f"Запуск: {server} · SOCKS5 127.0.0.1:{port} · соединений: {conns}")
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()

    def _reader(self, proc):
        try:
            for line in proc.stdout:
                line = line.rstrip("\r\n")
                if line:
                    self.q.put(("line", line))
        except Exception:
            pass
        try:
            code = proc.wait()
        except Exception:
            code = None
        self.q.put(("exit", proc, code))

    def stop(self):
        self._restore_sysproxy()
        p = self.proc
        if not p:
            return
        self.log("Остановка…")
        try:
            p.terminate()
        except Exception:
            pass

        def reap():
            try:
                p.wait(timeout=4)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass

        threading.Thread(target=reap, daemon=True).start()

    def check_ip(self):
        try:
            port = self._port()
        except Exception:
            return
        self.btn_ip.configure(state=tk.DISABLED)
        self.var_ip.set("проверяю…")

        def work():
            ip, err = socks_check_ip(port)
            self.q.put(("ip", ip, err))

        threading.Thread(target=work, daemon=True).start()

    def on_close(self):
        self._restore_sysproxy()
        p = self.proc
        if p and p.poll() is None:
            try:
                p.terminate()
            except Exception:
                pass
        try:
            self._save_cfg(
                self.var_server.get().strip(),
                self.var_psk.get().strip(),
                self._port(),
                int(str(self.var_conns.get()).strip() or "1"),
                bool(self.var_sysproxy.get()),
                bool(self.cfg.get("insecure", False)),
                self.var_connectip.get().strip(),
            )
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


def main():
    if "--check-ip" in sys.argv:
        try:
            port = int(sys.argv[sys.argv.index("--check-ip") + 1])
        except Exception:
            print("usage: skyray_gui.py --check-ip PORT", file=sys.stderr)
            return 2
        ip, err = socks_check_ip(port)
        if ip:
            print(ip)
            return 0
        print("ERROR:", err, file=sys.stderr)
        return 1

    if tk is None:
        print("tkinter недоступен: нужен Python с tkinter", file=sys.stderr)
        return 2
    if IS_WIN:
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    SkyRayApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
