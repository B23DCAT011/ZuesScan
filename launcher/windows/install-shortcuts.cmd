@echo off
rem Double-click: ZuesScan icons on the Desktop and in the Start menu (no admin rights).
rem install-shortcuts.cmd -Uninstall removes them.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-Shortcuts.ps1" %*
echo.
pause
