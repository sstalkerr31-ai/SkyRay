@echo off
cd /d "%~dp0"
where pythonw >nul 2>nul && (start "" pythonw "gui\skyray_gui.py") || (python "gui\skyray_gui.py")
