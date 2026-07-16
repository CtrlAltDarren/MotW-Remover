@echo off
title MotW Remover Launcher
cd /d "%~dp0"

echo.
echo ==========================================
echo   Mark of the Web (MotW) Remover
echo ==========================================
echo.
echo Opening the tool...
echo Please wait.
echo.

:: Launch the PowerShell script and keep the window open for output
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0MotW_Remover.ps1"

IF %ERRORLEVEL% NEQ 0 (
    echo.
    echo The tool could not be opened or encountered an error.
    echo.
) ELSE (
echo ==========================================
echo The tool has been closed.
echo ==========================================
echo You can now close this window.
echo ==========================================
)

pause