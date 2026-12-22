@echo off
chcp 65001 >nul
cd /d "%~dp0"

net session >nul 2>&1
if not "%errorlevel%"=="0" (
    echo Запрос прав администратора ^(нужны для TUN^)...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

if not exist "sing-box.exe" (
    echo.
    echo Не найден sing-box.exe в папке:
    echo   %~dp0
    echo.
    echo Скачай архив sing-box для Windows ^(SagerNet/sing-box, *windows-amd64.zip^),
    echo распакуй sing-box.exe в эту папку и запусти этот файл снова.
    pause
    exit /b 1
)
echo.
echo Запуск SkyRay TUN...
echo  - SkyRay GUI должен быть уже запущен и подключён ^(зелёный статус^).
echo  - Для остановки: Ctrl+C или закрой это окно.
echo.
"sing-box.exe" run -c "config.json"
pause
