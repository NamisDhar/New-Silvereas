@echo off
title Run SilverEase Tests
cd /d "%~dp0"

echo ========================================================
echo   Running SilverEase Backend Unit Tests
echo ========================================================
echo.

if exist "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" (
    "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" -m unittest test_api.py -v
    goto end
)

if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" -m unittest test_api.py -v
    goto end
)

where py >nul 2>nul
if %ERRORLEVEL% equ 0 (
    py -m unittest test_api.py -v
    goto end
)

python -m unittest test_api.py -v

:end
echo.
pause
