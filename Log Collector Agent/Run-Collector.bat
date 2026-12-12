@echo off
REM Requests Administrator rights, then runs Collect-Logs.ps1 from the same folder.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Collect-Logs.ps1" -Days 7
pause
