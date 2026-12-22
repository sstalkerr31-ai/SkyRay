# SkyRay для Android

`SkyRay-1.0-debug.apk` — тестовый APK (debug-подпись, Android 8+, minSdk 26, targetSdk 34, собран под SDK 36).
Нативное приложение на Java без внешних зависимостей: свой TLS-WebSocket клиент, протокол SkyRay v1
(PSK-рукопожатие, AES-256-GCM, мультиплексирование), локальный **SOCKS5 + HTTP CONNECT** на `127.0.0.1:1080`.

## Установка
1. Перекинь APK на телефон, открой и разреши «Установка из неизвестных источников».
2. Запусти SkyRay. Поля:
   - «Сервер»: `wss://sky.example.com:8444/account/ws` (подставь свой домен)
   - «IP сервера (опц.)»: IP своего сервера, например `203.0.113.10` (коннект на IP без DNS, сертификат проверяется по имени)
   - «PSK»: ключ из Windows-GUI (кнопка «показать») или с сервера: `grep SKYRAY_PSK= /etc/skyray.env`
   - «Порт»: `1080`
3. **▶ Запустить** → дождись зелёного «● Работает — SOCKS5/HTTP 127.0.0.1:1080».

## Как пользоваться
- **Telegram**: Настройки → Данные и память → Прокси → добавить прокси → SOCKS5, хост `127.0.0.1`, порт `1080`, без логина/пароля.
- **Браузеры/приложения с прокси**: SOCKS5 `127.0.0.1:1080` (или HTTP-прокси `127.0.0.1:1080`).
- **Системный VPN (весь трафик)**: приложение **sing-box for Android (SFA)** с кастомным конфигом —
  TUN inbound → SOCKS outbound `127.0.0.1:1080` (см. `integrations/sing-box/config.json`;
  в SFA может потребоваться заменить `interface_name`). Окно SkyRay при этом должно оставаться запущенным.
- Чтобы Android не убивал приложение в фоне: Настройки → Приложения → SkyRay → Батарея → «Без ограничений».

## Ограничения
- UDP поддержан: SOCKS5 UDP ASSOCIATE (датаграммы идут через туннель, как в Windows-клиенте).
- Для автоматизации: `am start ... --es server ... --es ip ... --es psk ... --es port 1080 --ez autostart true [--ez udptest true]` — приложение подставит поля, запустит туннель и (с `udptest`) выполнит DNS-запрос по UDP через свой SOCKS5, результат в logcat (тег `SkyRayUI`).
- Это не VpnService: приложение даёт локальный прокси; системный VPN — через sing-box-приложение.
- Автозапуска после перезагрузки нет; после убийства процесса запусти заново.
- Debug-подпись, не для продакшена. PSK в APK не вшит.

## Сборка из исходников
```
cd android/SkyRayApp
set JAVA_HOME=C:\Program Files\Java\jdk-21.0.10
set ANDROID_HOME=C:\Users\<user>\AppData\Local\Android\Sdk
gradle assembleDebug
```
Нужны Gradle 8.7, Android Gradle Plugin 8.4, JDK 17+, build-tools 36.1.0, platform android-36.
Исходники: `app/src/main/java/com/skyray/app/{Proto,SkyRayEngine,SocksServer,MainActivity}.java`.
