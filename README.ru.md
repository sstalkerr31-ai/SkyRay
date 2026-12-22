# SkyRay

**Туннель, который едет поверх WebSocket-эндпоинта.** Локальный SOCKS5-прокси на
компьютере заворачивает TCP-соединения в одну аутентифицированную WebSocket-сессию
до вашего сервера (`/account/ws` — тот же путь, что использует сервер
Sky: Children of the Light), при желании — внутри TLS. Рассчитан на сети, где
VPN-протоколы блокируются DPI, а обычный HTTPS/WebSocket-трафик — нет.

```
приложения ──SOCKS5──▶ skyray client ══ ws(s)://HOST/account/ws ══▶ tunnel server ──TCP──▶ интернет
                       (PSK-рукопожатие, AES-256-GCM, мультиплексирование, авто-реконнект)
```

[English version](README.md) · [Спецификация протокола](docs/PROTOCOL.md) · [Гайд по деплою](docs/DEPLOY.md) · [Безопасность](SECURITY.md)

## Возможности

- **Аутентификация по PSK** — взаимный HMAC-SHA256 challenge/response; тихие и
  мусорные пробы не получают ответа и отбрасываются. Открытым прокси сервер не является.
- **AES-256-GCM** с уникальными nonce на каждый кадр (префикс из ключа + 64-битный
  счётчик); повторы, перестановка и кадры из другой сессии отвергаются.
- **Мультиплексирование TCP-потоков** в одном WebSocket (OPEN / DATA / FIN / CLOSE),
  корректный half-close, backpressure в обе стороны.
- **Пул параллельных сессий** (`--conns 1..8`), чтобы не упираться в head-of-line одного TCP.
- **Авто-реконнект** с экспоненциальным backoff и keepalive ping/pong.
- **Никаких лишних зависимостей** кроме `ws` — достаточно Node.js 18+.
- **Деплой-кит**: установщик для VPS одной командой, systemd-юнит, конфиг nginx с TLS
  и сайтом-прикрытием, Dockerfile, docker-compose.
- **Интеграция с игровым сервером**: тот же модуль встраивается в
  `that-sky-server-fixed` на `/account/ws` — туннель делит HTTP-порт игры и выглядит
  как игровой трафик.
- **Тесты** (юнит-тесты протокола + e2e) в CI на Linux и Windows.

## Быстрый старт (локально, 3 команды)

```bash
npm ci
node client/cli.js --gen-psk                                  # напечатает hex:...  -> это ваш PSK
node server/standalone.js --port 9100 --psk 'hex:...'         # терминал 1
node client/cli.js --server ws://127.0.0.1:9100/account/ws --psk 'hex:...'   # терминал 2
curl --socks5-hostname 127.0.0.1:1080 http://example.com
```

## Деплой на VPS

```bash
git clone <url-вашего-репо> skyray && cd skyray
sudo bash deploy/install-vps.sh sky.example.com     # HTTPS + wss:// через Let's Encrypt
# или без домена (обычный ws:// на порту 80):
sudo bash deploy/install-vps.sh
```

Скрипт ставит Node.js 20+, nginx, systemd-сервис, генерирует PSK в
`/etc/skyray.env` и печатает готовую команду для клиента. Для Docker:

```bash
cd deploy && cp .env.example .env    # вписать SKYRAY_PSK в .env
docker compose up -d --build
```

Ручная установка через systemd/nginx, фаервол и диагностика: [docs/DEPLOY.md](docs/DEPLOY.md).

## Клиент

```bash
node client/cli.js --server wss://sky.example.com/account/ws --psk 'hex:...' \
     --listen 127.0.0.1:1080 --conns 2
# или с JSON-конфигом (см. client-config.example.json):
node client/cli.js --config client-config.json
```

| Флаг | По умолчанию | Назначение |
|---|---|---|
| `--server URL` | `ws://127.0.0.1:9000/account/ws` | адрес туннеля (`ws://` или `wss://`) |
| `--psk SECRET` | env `SKYRAY_PSK` | общий ключ (`hex:...`, `base64:...` или строка) |
| `--listen ADDR` | `127.0.0.1:1080` | локальный адрес SOCKS5 + HTTP-прокси (один порт, тип определяется по первому байту) |
| `--conns N` | `1` | параллельных WebSocket-сессий (1–8) |
| `--connect-ip IP` | — | подключаться на этот IP вместо резолва имени из `--server` (TLS SNI и проверка сертификата остаются по имени; нужно, когда DNS недоступен — например, при включённом TUN) |
| `--config FILE` | — | JSON-конфиг |
| `--insecure` | выкл | не проверять TLS-сертификат (только для тестов) |
| `--gen-psk` | — | напечатать новый случайный PSK и выйти |

Приложения направляйте на `socks5h://127.0.0.1:1080` (SOCKS5 с удалённым DNS).
Настройки Firefox, Chrome, curl, Telegram — в [docs/DEPLOY.md](docs/DEPLOY.md#5-client-on-your-machine).

## Интеграция с `that-sky-server-fixed`

Туннель может использовать собственный `/account/ws` игрового сервера на его
HTTP-порту вместо отдельного standalone-сервера:

```bash
SRV="/path/to/that-sky-server-fixed"
cp lib/protocol.js "$SRV/src/tunnel/protocol.js"
sed "s#require('../lib/protocol.js')#require('./protocol.js')#" \
    server/tunnel.js > "$SRV/src/tunnel/tunnel.js"
```

Затем подключить в `src/requests/skyNetworkTcp.js` внутри `init()` (только при
заданном `SKYRAY_PSK`) и запускать сервер с `SKYRAY_PSK=hex:...`; в
`sky-server-panel` добавить `"skyray_psk": "hex:..."` в `config.json`. Полный
сниппет: [docs/DEPLOY.md](docs/DEPLOY.md#6-integrating-into-that-sky-server-fixed-sky-private-server).

## Графический клиент (Windows)

`Запустить SkyRay.bat` в корне репозитория (или `python gui\skyray_gui.py`) — простое окно на tkinter, без внешних зависимостей:

- поля «Сервер», «PSK», «IP сервера (опц.)», «Порт SOCKS5», «Соединений» — сохраняются в `gui/skyray_gui_config.json`; «IP сервера» позволяет ходить на `wss://домен` без DNS (актуально при включённом TUN);
- кнопка «Копировать лог» (и Ctrl+C) — скинуть журнал для диагностики;
- «Запустить» / «Остановить», цветной статус и лог подключения;
- «Проверить IP через туннель» — покажет внешний IP (api.ipify.org через локальный SOCKS5);
- галочка «Системный прокси Windows» — при подключении прописывает в WinINET HTTP-прокси `127.0.0.1:PORT` (Chrome и Edge подхватывают сразу; Chromium игнорирует записи `socks=` в реестре, поэтому используется HTTP-прокси на том же порту), при «Стоп» и закрытии окна возвращает прежние значения.

Если на машине запущен v2RayTun в режиме TUN — на время проверки его нужно выключить: он перехватывает весь трафик и локальный SOCKS SkyRay останется в стороне.

## WSS (TLS) и TUN-режим

**WSS.** Клиент умеет `wss://` из коробки: в GUI укажи `wss://HOST:PORT/account/ws`; для самоподписанного сертификата добавь в `gui/skyray_gui_config.json` `"insecure": true` (у CLI — флаг `--insecure`). Доверенный сертификат Let's Encrypt: `deploy/nginx-skyray.conf` (443) или `deploy/nginx-skyray-altport.conf` (другой порт, если 443 занят, например Xray/3x-ui). Если своего домена нет, подойдёт `<IP>.sslip.io` (резолвится в твой IP): `certbot certonly --standalone -d <IP>.sslip.io --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx"` — хуки нужны, чтобы автопродление освобождало порт 80.

**TUN (весь трафик системы).** SkyRay отдаёт обычный локальный SOCKS5/HTTP-прокси, поэтому его понимает любой стандартный клиент с TUN:

- **sing-box**: `integrations/sing-box/config.json` — TUN-inbound (`auto_route`) → SOCKS-outbound на `127.0.0.1:1080`, DNS через туннель (DoT 1.1.1.1); трафик на IP твоего сервера (`ip_cidr`) идёт напрямую, чтобы не было петли. Если сменишь сервер — поправь IP в `route.rules`. Положи `sing-box.exe` (SagerNet/sing-box, windows-amd64) рядом и запусти `integrations/sing-box/Запустить TUN.bat` (запросит права администратора). Сначала должен быть запущен SkyRay GUI (зелёный статус).
- **v2rayN / Nekoray / Clash (Mihomo) / Hiddify**: добавь сервер типа SOCKS5 `127.0.0.1:1080` без логина и пароля, включи их TUN или системный прокси. v2RayTun локальный SOCKS-сервер добавлять не умеет — там просто переключайся между ним и SkyRay.

## Android-приложение

`android/SkyRay-1.0-debug.apk` — тестовое приложение (нативное, Java без зависимостей): свой TLS-WebSocket клиент, протокол SkyRay, локальный SOCKS5 + HTTP CONNECT на `127.0.0.1:1080`, UI с полями «Сервер / IP / PSK / порт», логом и кнопкой копирования. Подробности и инструкция: `android/README.md`. Системный VPN на Android — через приложение sing-box с тем же конфигом TUN→SOCKS `127.0.0.1:1080`.

## Что обходит, а что нет

- **Работает против DPI-блокировки VPN-протоколов**: в сети это обычная
  WebSocket-сессия (с TLS — обычное HTTPS-соединение к вашему домену с настоящим
  сертификатом). Нет сигнатур OpenVPN/WireGuard/Shadowsocks, которые можно поймать.
- **Против блокировок по SNI/IP** — пока ваш домен/IP не в списке; держите домен
  неприметным, не публикуйте его, при необходимости меняйте.
- **НЕ обходит режим «белых списков»** (шатдауны мобильного интернета, когда доступны
  только разрешённые сервисы): недоступный домен не спасут никакие протоколы.
- Большой объём трафика привлекает внимание: шейпинга пока нет (см. roadmap).

Используйте на свой страх и риск и в рамках закона; ответственность за использование — на вас.

## Тесты

```bash
npm test          # юнит-тесты протокола + e2e: HTTP, echo 2 МиБ, half-close,
                  # refused, неверный PSK, зондирование, пул, авто-реконнект
```

CI гоняет набор на Ubuntu и Windows с Node 20, 22 и 24.

## Структура проекта

```
lib/protocol.js         рукопожатие, ключи HKDF, кадры AES-256-GCM, кодеки сообщений
server/tunnel.js        attachTunnel(wsServer, opts): потоки, backpressure, keepalive
server/standalone.js    HTTP + WS сервер с страницей-прикрытием
client/tunnel-client.js одна WS-сессия, рукопожатие, реконнект
client/pool.js          N параллельных сессий, выбор наименее загруженной
client/socks5.js        локальный SOCKS5 (TCP CONNECT, half-open)
client/cli.js           точка входа CLI
test/                   protocol.test.js, e2e.js
deploy/                 Dockerfile, docker-compose, systemd, nginx, установщик VPS
docs/                   PROTOCOL.md, DEPLOY.md
```

## Roadmap

- [ ] Шейпинг/паддинг под профиль игрового WebSocket-трафика
- [ ] TUN-режим (системный VPN вместо SOCKS5)
- [x] SOCKS5 UDP ASSOCIATE (UDP через туннель, тип сообщения `DGRAM`; поддержано и в Android-приложении)
- [ ] Несколько PSK-пользователей и отзыв ключей
- [ ] Опциональная forward secrecy в стиле Noise

## Правовая информация

- Проект независимый и **не связан с thatgamecompany**. «Sky: Children of the Light» — товарный знак её правообладателя; название игры используется только для описания совместимости (номинативно).
- В репозитории **нет кода, ассетов или серверов TGC**; клиент не подключается к серверам TGC и не эмулирует их протокол. Протокол SkyRay v1 — оригинальный (PSK-рукопожатие + AES-256-GCM); `/account/ws` — просто путь WebSocket по умолчанию из конфигурации.
- Опциональная интеграция рассчитана на community-сервер `that-sky-server-fixed` (GPL-3.0, ссылка на апстрим в README); его код в репозиторий не входит, а проект распространяется под MIT, что совместимо с GPL-3.0 (комбинированная работа тогда распространяется под GPL-3.0).
- Ответственность за использование (включая соблюдение законов вашей юрисдикции и правил сервисов) — на пользователе. Это не юридическая консультация.

## Лицензия

MIT (см. [LICENSE](LICENSE)). Опциональная интеграция рассчитана на GPL-3.0 community-сервер
`that-sky-server-fixed`: MIT-код можно объединять с GPL-3.0-кодом (комбинированная работа
распространяется под GPL-3.0). Проект не связан с thatgamecompany.
