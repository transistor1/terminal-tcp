@echo off
setlocal

set "SCRIPT=%~dp0start_mcp_windows.ps1"
if not exist "%SCRIPT%" (
    echo Windows Terminal MCP launcher is missing: "%SCRIPT%" 1>&2
    exit /b 2
)

where powershell.exe >nul 2>nul
if errorlevel 1 (
    echo Windows PowerShell was not found on PATH. 1>&2
    exit /b 2
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%
