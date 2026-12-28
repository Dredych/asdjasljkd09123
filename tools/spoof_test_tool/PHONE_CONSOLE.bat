@echo off
setlocal
chcp 65001 >nul
title FuckOS spoof.dylib - iPhone console

where python >nul 2>nul
if errorlevel 1 (
    echo Python not found. Install Python or run this file on a FuckOS PC.
    echo.
    pause
    exit /b 1
)

python "%~dp0phone_console.py"
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if not "%EXIT_CODE%"=="0" echo Script finished with code %EXIT_CODE%.
pause
exit /b %EXIT_CODE%
