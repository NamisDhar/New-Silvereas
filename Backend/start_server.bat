@echo off
title SilverEase Backend Server
cd /d "%~dp0"

echo ========================================================
echo   Starting SilverEase Backend Server (Flask)
echo ========================================================
echo.

if exist "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" (
    "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" app.py
    goto end
)

if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" app.py
    goto end
)

where py >nul 2>nul
if %ERRORLEVEL% equ 0 (
    py app.py
    goto end
)

python app.py

:end
pause
