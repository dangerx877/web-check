@echo off
rem WebCheck Pro - command line on Windows.
rem   run_cli.bat --help                       platform CLI (init, migrate, api, worker, user, backup, ...)
rem   run_cli.bat scan example.com -p passive  website scanner
rem Uses the installer's venv if present, otherwise this source checkout with the "py" launcher.
setlocal
set "VENV=%LOCALAPPDATA%\WebCheckPro\venv"
set "SRC=%~dp0..\.."
rem UTF-8 console I/O for non-ASCII output (report titles, IDNs)
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
if exist "%VENV%\Scripts\python.exe" goto venv
where py >nul 2>nul
if not errorlevel 1 goto launcher
set "PY=python"
goto source

:venv
"%VENV%\Scripts\python.exe" -m webcheck_pro.platform.cli %*
exit /b %ERRORLEVEL%

:launcher
set "PY=py -3"

:source
pushd "%SRC%"
%PY% -m webcheck_pro.platform.cli %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
