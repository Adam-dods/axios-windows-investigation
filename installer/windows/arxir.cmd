@echo off
setlocal
rem Keep Results available across separate CMD invocations for this Windows user.
set "ARXIR_CMD_SESSION=1"
set "ARXIR_SESSION_DIRECTORY=%LOCALAPPDATA%\ARXIR\cmd-session"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0arxir.ps1" %*
exit /b %ERRORLEVEL%
