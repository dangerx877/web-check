#Requires -Version 5.1
<#
.SYNOPSIS
    Installs WebCheck Pro 3 for the current Windows user (no administrator rights needed).

.DESCRIPTION
    * finds Python 3.11+ through the "py" launcher (or python.exe on PATH),
    * creates a virtual environment in %LOCALAPPDATA%\WebCheckPro\venv,
    * installs WebCheck Pro and its dependencies with pip,
    * creates Start Menu and (optionally) Desktop shortcuts for the GUI,
    * runs "webcheck-pro init" (config, master key, database schema).
    Re-run the script to upgrade: the venv is reused and the package reinstalled, then "migrate" runs.

.PARAMETER Source
    python-gui source folder or a .whl file. Default: the checkout that contains this script.

.PARAMETER Python
    Explicit python.exe to use instead of the py launcher.

.PARAMETER Minimal
    Install PySide6-Essentials only (smaller; visualisations open in the web browser).

.PARAMETER NoDesktopShortcut
    Do not create the Desktop shortcut.

.PARAMETER WithPostgres
    Print the steps to use a PostgreSQL server instead of the built-in SQLite database
    (the PostgreSQL driver is always installed; nothing else is changed).

.PARAMETER Dev
    Also install the test/build tools from requirements-dev.txt.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\windows\install.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\windows\install.ps1 -Minimal -NoDesktopShortcut
#>
[CmdletBinding()]
param(
    [string]$Source,
    [string]$Python,
    [switch]$Minimal,
    [switch]$NoDesktopShortcut,
    [switch]$WithPostgres,
    [switch]$Dev
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = (Resolve-Path (Join-Path $ScriptDir '..\..')).Path
if (-not $Source) { $Source = $RepoDir }
if (-not (Test-Path -LiteralPath $Source)) { throw "Source not found: $Source" }
$Source = (Resolve-Path -LiteralPath $Source).Path
$ReqDir = if (Test-Path -LiteralPath $Source -PathType Container) { $Source } else { $RepoDir }

$AppDir = Join-Path $env:LOCALAPPDATA 'WebCheckPro'
$VenvDir = Join-Path $AppDir 'venv'
$VenvPy = Join-Path $VenvDir 'Scripts\python.exe'

# ------------------------------------------------------------------ find Python 3.11+ --
function Test-PythonVersion([string[]]$Cmd) {
    try {
        $exe = $Cmd[0]
        $rest = @()
        if ($Cmd.Length -gt 1) { $rest = $Cmd[1..($Cmd.Length - 1)] }
        $out = & $exe @rest -c 'import sys; print("%d.%d" % sys.version_info[:2]); sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>$null
        return ($LASTEXITCODE -eq 0) -and $out
    } catch { return $false }
}

$PyCmd = $null
if ($Python) {
    if (-not (Test-PythonVersion @($Python))) { throw "$Python is not Python 3.11 or newer" }
    $PyCmd = @($Python)
} else {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        foreach ($v in @('-3.15', '-3.14', '-3.13', '-3.12', '-3.11', '-3')) {
            if (Test-PythonVersion @('py', $v)) { $PyCmd = @('py', $v); break }
        }
    }
    if (-not $PyCmd -and (Get-Command python -ErrorAction SilentlyContinue)) {
        # Skip the Microsoft Store alias stub (WindowsApps\python.exe opens the Store).
        $p = (Get-Command python).Source
        if ($p -notlike '*\WindowsApps\*' -and (Test-PythonVersion @('python'))) { $PyCmd = @('python') }
    }
}
if (-not $PyCmd) {
    throw "Python 3.11+ not found. Install it from https://www.python.org/downloads/windows/ " +
          "(tick 'py launcher'), or: winget install Python.Python.3.12"
}
$pyExe = $PyCmd[0]
$pyArgs = @()
if ($PyCmd.Length -gt 1) { $pyArgs = $PyCmd[1..($PyCmd.Length - 1)] }
Write-Step ("Using Python: " + (& $pyExe @pyArgs -c 'import sys; print(sys.executable, sys.version.split()[0])'))

# ------------------------------------------------------------------------------ venv --
New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
if (-not (Test-Path -LiteralPath $VenvPy)) {
    Write-Step "Creating virtual environment $VenvDir"
    & $pyExe @pyArgs -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw "venv creation failed" }
}

function Invoke-Pip([string[]]$PipArgs) {
    & $VenvPy -m pip --disable-pip-version-check @PipArgs
    if ($LASTEXITCODE -ne 0) { throw "pip $($PipArgs -join ' ') failed" }
}
Write-Step "Upgrading pip"
Invoke-Pip @('install', '--quiet', '--upgrade', 'pip', 'setuptools', 'wheel')

$req = if ($Minimal) { 'requirements-minimal.txt' } else { 'requirements.txt' }
Write-Step "Installing dependencies ($req)"
Invoke-Pip @('install', '--quiet', '-r', (Join-Path $ReqDir $req))
if ($Dev) { Invoke-Pip @('install', '--quiet', '-r', (Join-Path $ReqDir 'requirements-dev.txt')) }
Write-Step "Installing WebCheck Pro from $Source"
Invoke-Pip @('install', '--quiet', '--no-deps', '--upgrade', '--force-reinstall', $Source)

# ------------------------------------------------------------------ init + migrate --
$Cli = Join-Path $VenvDir 'Scripts\webcheck-pro.exe'
Write-Step "Initialising configuration and database"
& $Cli init --no-admin
if ($LASTEXITCODE -ne 0) { throw "webcheck-pro init failed" }
& $Cli migrate
if ($LASTEXITCODE -ne 0) { throw "webcheck-pro migrate failed" }

# ------------------------------------------------------------------------ shortcuts --
$GuiExe = Join-Path $VenvDir 'Scripts\webcheck-pro-gui.exe'
if (-not (Test-Path -LiteralPath $GuiExe)) { $GuiExe = Join-Path $VenvDir 'Scripts\pythonw.exe' }
$GuiArgs = if ($GuiExe -like '*pythonw.exe') { '-m webcheck_pro' } else { '' }
$IconPath = Join-Path $AppDir 'webcheck_pro.ico'
$IconSrc = Join-Path $RepoDir 'deploy\pyinstaller\webcheck_pro.ico'
if (Test-Path -LiteralPath $IconSrc) { Copy-Item -Force -LiteralPath $IconSrc -Destination $IconPath }

function New-Shortcut([string]$Path) {
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($Path)
    $lnk.TargetPath = $GuiExe
    $lnk.Arguments = $GuiArgs
    $lnk.WorkingDirectory = $env:USERPROFILE
    $lnk.Description = 'WebCheck Pro - research, website analysis and defensive security'
    if (Test-Path -LiteralPath $IconPath) { $lnk.IconLocation = "$IconPath,0" }
    $lnk.Save()
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
}
$StartMenu = Join-Path ([Environment]::GetFolderPath('Programs')) 'WebCheck Pro'
New-Item -ItemType Directory -Force -Path $StartMenu | Out-Null
New-Shortcut (Join-Path $StartMenu 'WebCheck Pro.lnk')
Write-Step "Start Menu shortcut: $StartMenu\WebCheck Pro.lnk"
if (-not $NoDesktopShortcut) {
    $desk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'WebCheck Pro.lnk'
    New-Shortcut $desk
    Write-Step "Desktop shortcut: $desk"
}

Write-Host ""
Write-Host "WebCheck Pro installed." -ForegroundColor Green
Write-Host "  GUI : Start Menu > WebCheck Pro   (or $GuiExe)"
Write-Host "  CLI : $Cli --help"
Write-Host "  Scan: $Cli scan example.com -p passive"
Write-Host "  Data: $Cli config path   (per-user folders under %LOCALAPPDATA%; set WCP_HOME to relocate)"

if ($WithPostgres) {
    Write-Host ""
    Write-Host "PostgreSQL (optional) - SQLite needs no setup; for a shared/multi-user install:" -ForegroundColor Yellow
    Write-Host "  1. Install PostgreSQL 14+ (https://www.postgresql.org/download/windows/ or: winget install PostgreSQL.PostgreSQL.16)"
    Write-Host "  2. In psql:  CREATE ROLE webcheck LOGIN PASSWORD '<strong password>';"
    Write-Host "               CREATE DATABASE webcheck OWNER webcheck ENCODING 'UTF8';"
    Write-Host "  3. $Cli init --set-database-url postgresql+psycopg://webcheck:<password>@localhost:5432/webcheck"
    Write-Host "     (or set the WCP_DATABASE_URL environment variable instead of storing it in config.toml)"
    Write-Host "  4. $Cli migrate"
    Write-Host "  The psycopg[binary] driver is already installed (no libpq/compiler needed). pg_dump.exe on PATH"
    Write-Host "  enables native backups; otherwise backups use the portable logical format."
}
