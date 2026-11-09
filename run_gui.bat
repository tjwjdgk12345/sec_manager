@echo off
rem Web Vulnerability Scanner - desktop app launcher (double-click to run).
rem ASCII-only on purpose: cmd.exe parses .bat with the OEM codepage (CP949 on
rem Korean Windows), so non-ASCII text here would corrupt command parsing.
rem Korean UI/text lives in the app (gui.py / the web UI), which uses UTF-8.
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
title Web Vulnerability Scanner

if not exist ".venv\Scripts\python.exe" (
  echo [ERROR] .venv not found. Create it and install dependencies first:
  echo     python -m venv .venv
  echo     .venv\Scripts\pip install -r requirements.txt
  echo.
  pause
  exit /b 1
)

rem Ensure pywebview (native window). Not --quiet, so progress is visible.
".venv\Scripts\python.exe" -c "import webview" 2>nul
if errorlevel 1 (
  echo ============================================================
  echo  [one-time setup] Installing pywebview for the native window.
  echo  Downloads from the internet; may take 1-2 minutes.
  echo  Please keep this window open.
  echo ============================================================
  ".venv\Scripts\python.exe" -m pip install pywebview
  if errorlevel 1 (
    echo.
    echo [note] pywebview install failed - launching in the default browser instead.
    echo.
  )
)

echo.
echo Starting the app... if the native window is not visible, check the taskbar.
echo Keep this console window open - closing it stops the app.
echo.
".venv\Scripts\python.exe" -m src.app.gui %*

echo.
echo The app has exited. You can close this window.
pause
