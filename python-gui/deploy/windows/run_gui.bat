@echo off
rem WebCheck Pro - start the desktop GUI on Windows.
rem Uses the installer's venv (%LOCALAPPDATA%\WebCheckPro\venv) if present, otherwise runs from this
rem source checkout with the "py" launcher (pip install -r requirements.txt first).
setlocal
set "VENV=%LOCALAPPDATA%\WebCheckPro\venv"
set "SRC=%~dp0..\.."
if exist "%VENV%\Scripts\pythonw.exe" goto venv
where pyw >nul 2>nul
if not errorlevel 1 goto launcher
where pythonw >nul 2>nul
if not errorlevel 1 goto plain
echo Python 3.10+ not found. Run deploy\windows\install.ps1 or install Python from python.org.
pause
exit /b 1

:venv
start "" "%VENV%\Scripts\pythonw.exe" -m webcheck_pro %*
exit /b 0

:launcher
pushd "%SRC%"
start "" pyw -3 run_gui.py %*
popd
exit /b 0

:plain
pushd "%SRC%"
start "" pythonw run_gui.py %*
popd
exit /b 0
