@echo off
title SilverEase Backend Server
cd /d "%~dp0"

echo ========================================================
echo   Starting SilverEase Backend Server (Flask)
echo ========================================================
echo.

REM Check if python in AppData exists
if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" app.py
    goto end
)

REM Fallback to py or python in PATH
where py >nul 2>nul
if %ERRORLEVEL% equ 0 (
    py app.py
    goto end
)

python app.py

:end
pause
