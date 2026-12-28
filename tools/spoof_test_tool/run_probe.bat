@echo off
setlocal
chcp 65001 >nul
title spoof_probe — проверка спуфера dylib

python "%~dp0spoof_probe.py" --try-all %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if "%EXIT_CODE%"=="0" (
    echo Готово.
) else (
    echo Завершилось с кодом %EXIT_CODE%.
)
echo.
pause
exit /b %EXIT_CODE%
