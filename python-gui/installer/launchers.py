"""Launchers: Windows ``.lnk`` shortcuts (WScript.Shell via PowerShell), Linux ``.desktop`` entries,
macOS ``.app`` bundle + ``.command`` files.

Nothing is ever passed through a shell: the PowerShell script is a fixed constant sent with
``-EncodedCommand`` and the shortcut data travels as JSON in an environment variable.
"""

from __future__ import annotations

import base64
import json
import os
import plistlib
import re
import shlex
import subprocess  # nosec B404 - list2cmdline only (Windows argument quoting)
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping, Sequence

from . import PRODUCT, PRODUCT_ID
from .layout import Layout

START_MENU_FOLDER = PRODUCT          # "WebCheck Pro" folder in the Start Menu


# ================================================================= Windows --
@dataclass
class WinShortcut:
    folder: str          # [Environment]::GetFolderPath name: "Programs" (Start Menu) or "Desktop"
    subdir: str          # "" or "WebCheck Pro"
    name: str            # file name without .lnk
    target: str
    arguments: str       # one string, quoted with Windows rules (subprocess.list2cmdline)
    workdir: str
    description: str
    icon: str = ""


def win_args(args: Sequence[str]) -> str:
    """Quote an argument list for CreateProcess / a shortcut's Arguments field."""
    return subprocess.list2cmdline([str(a) for a in args])


PS_SHORTCUT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$specs = ConvertFrom-Json -InputObject $env:WCP_SHORTCUT_SPECS
$shell = New-Object -ComObject WScript.Shell
try {
  foreach ($s in $specs) {
    $base = [Environment]::GetFolderPath([string]$s.folder)
    if (-not $base) { throw ('unknown special folder ' + $s.folder) }
    $dir = $base
    if ($s.subdir) { $dir = Join-Path $base ([string]$s.subdir) }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $path = Join-Path $dir ([string]$s.name + '.lnk')
    $lnk = $shell.CreateShortcut($path)
    $lnk.TargetPath = [string]$s.target
    $lnk.Arguments = [string]$s.arguments
    $lnk.WorkingDirectory = [string]$s.workdir
    $lnk.Description = [string]$s.description
    if ($s.icon) { $lnk.IconLocation = ([string]$s.icon + ',0') }
    $lnk.Save()
    Write-Output ('CREATED ' + $path)
  }
} finally {
  [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
}
"""

PS_FOLDERS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Write-Output ('Programs=' + [Environment]::GetFolderPath('Programs'))
Write-Output ('Desktop=' + [Environment]::GetFolderPath('Desktop'))
"""

PS_DEFERRED_DELETE_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$pid0 = [int]$env:WCP_WAIT_PID
for ($i = 0; $i -lt 120; $i++) {
  if (-not (Get-Process -Id $pid0 -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 500
}
Start-Sleep -Seconds 1
foreach ($p in (ConvertFrom-Json -InputObject $env:WCP_DELETE_PATHS)) {
  if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
}
"""


def powershell_exe() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    p = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(p) if p.is_file() else "powershell.exe"


def powershell_argv(script: str) -> list[str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc]


def windows_shortcut_command(specs: list[WinShortcut]) -> tuple[list[str], dict[str, str]]:
    """``(argv, extra_env)`` that creates ``specs`` – data only in the environment, never in argv."""
    return powershell_argv(PS_SHORTCUT_SCRIPT), {"WCP_SHORTCUT_SPECS": json.dumps([asdict(s) for s in specs])}


def windows_shortcut_specs(lay: Layout, components: Sequence[str], *, menu: bool, desktop: bool,
                           icon: str = "") -> list[WinShortcut]:
    home = os.environ.get("USERPROFILE", str(Path.home()))
    setup = str(lay.setup_script)
    specs: list[WinShortcut] = []
    if menu:
        if "desktop" in components:
            specs.append(WinShortcut("Programs", START_MENU_FOLDER, PRODUCT, str(lay.gui), "", home,
                                     "WebCheck Pro - research, website analysis and defensive security", icon))
        if "server" in components:
            specs.append(WinShortcut("Programs", START_MENU_FOLDER, f"{PRODUCT} API server", str(lay.cli),
                                     win_args(["api"]), home, "Run the WebCheck Pro REST API (console)", icon))
            specs.append(WinShortcut("Programs", START_MENU_FOLDER, f"{PRODUCT} worker", str(lay.cli),
                                     win_args(["worker", "--with-scheduler"]), home,
                                     "Run a WebCheck Pro background worker + scheduler (console)", icon))
        specs.append(WinShortcut("Programs", START_MENU_FOLDER, f"Repair {PRODUCT}", str(lay.pythonw),
                                 win_args([setup, "--repair"]), str(lay.location), "Check and repair the installation", icon))
        specs.append(WinShortcut("Programs", START_MENU_FOLDER, f"Uninstall {PRODUCT}", str(lay.pythonw),
                                 win_args([setup, "--uninstall"]), str(lay.location), "Remove WebCheck Pro", icon))
    if desktop and "desktop" in components:
        specs.append(WinShortcut("Desktop", "", PRODUCT, str(lay.gui), "", home,
                                 "WebCheck Pro - research, website analysis and defensive security", icon))
    return specs


# =================================================================== Linux --
_DESKTOP_RESERVED = set(' \t\n"\'\\><~|&;$*?#()`')


def desktop_exec_quote(args: Sequence[str]) -> str:
    """Quote an argv for a ``.desktop`` ``Exec=`` key (Desktop Entry Specification 1.5):

    * an argument containing a reserved character is put in double quotes, and inside the quotes
      ``"``, `````, ``$`` and ``\\`` are escaped with a backslash;
    * ``%`` is written as ``%%`` (field codes);
    * finally the general string-value escaping applies: every backslash is doubled.
    """
    out = []
    for a in args:
        a = str(a).replace("%", "%%")
        if not a or any(ch in _DESKTOP_RESERVED for ch in a):
            a = '"' + re.sub(r'(["`$\\])', r"\\\1", a) + '"'
        out.append(a)
    return " ".join(out).replace("\\", "\\\\")


def desktop_value(s: str) -> str:
    """Escape a generic string value (no newlines / control characters in a key=value line)."""
    return str(s).replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t").replace("\r", "\\r")


def desktop_entry(name: str, exec_args: Sequence[str], *, comment: str = "", icon: str = "", terminal: bool = False,
                  categories: str = "Network;Security;", path: str = "",
                  actions: Mapping[str, tuple[str, Sequence[str]]] | None = None) -> str:
    lines = ["[Desktop Entry]", "Type=Application", "Version=1.5", f"Name={desktop_value(name)}"]
    if comment:
        lines.append(f"Comment={desktop_value(comment)}")
    lines.append(f"Exec={desktop_exec_quote(exec_args)}")
    if path:
        lines.append(f"Path={desktop_value(path)}")
    if icon:
        lines.append(f"Icon={desktop_value(icon)}")
    lines += [f"Terminal={'true' if terminal else 'false'}", f"Categories={categories}", "StartupNotify=true"]
    if actions:
        lines.append("Actions=" + "".join(f"{k};" for k in actions))
        for key, (title, argv) in actions.items():
            lines += ["", f"[Desktop Action {key}]", f"Name={desktop_value(title)}", f"Exec={desktop_exec_quote(argv)}"]
    return "\n".join(lines) + "\n"


def xdg_data_home(env: Mapping[str, str] | None = None, home: Path | None = None) -> Path:
    env = os.environ if env is None else env
    return Path(env["XDG_DATA_HOME"]) if env.get("XDG_DATA_HOME") else (home or Path.home()) / ".local" / "share"


def xdg_desktop_dir(env: Mapping[str, str] | None = None, home: Path | None = None) -> Path:
    """``XDG_DESKTOP_DIR`` from ``~/.config/user-dirs.dirs`` (as written by xdg-user-dirs), else ~/Desktop."""
    env = os.environ if env is None else env
    home = home or Path.home()
    cfg = Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else home / ".config"
    try:
        for line in (cfg / "user-dirs.dirs").read_text(encoding="utf-8").splitlines():
            m = re.match(r'\s*XDG_DESKTOP_DIR\s*=\s*"([^"]*)"', line)
            if m:
                val = m.group(1).replace("$HOME", str(home))
                if val and val != str(home):
                    return Path(val)
    except OSError:
        pass
    return home / "Desktop"


def linux_entries(lay: Layout, components: Sequence[str], *, tk_ok: bool, icon: str = "") -> dict[str, str]:
    """``{file name: content}`` for ~/.local/share/applications."""
    setup = [str(lay.python), str(lay.setup_script)]
    out: dict[str, str] = {}
    if "desktop" in components:
        out["webcheck-pro.desktop"] = desktop_entry(
            PRODUCT, [str(lay.gui)], comment="Research, website analysis and defensive security", icon=icon,
            actions={"repair": (f"Repair {PRODUCT}", setup + ["--repair"]),
                     "uninstall": (f"Uninstall {PRODUCT}", setup + ["--uninstall"])})
    if "server" in components:
        out["webcheck-pro-api.desktop"] = desktop_entry(
            f"{PRODUCT} API server", [str(lay.cli), "api"], comment="Run the WebCheck Pro REST API", icon=icon,
            terminal=True, categories="Network;Security;")
        out["webcheck-pro-worker.desktop"] = desktop_entry(
            f"{PRODUCT} worker", [str(lay.cli), "worker", "--with-scheduler"],
            comment="Run a background worker and the scheduler", icon=icon, terminal=True)
    # without tkinter in the venv's interpreter the setup tool falls back to its console mode
    out["webcheck-pro-setup.desktop"] = desktop_entry(
        f"{PRODUCT} Setup", setup, comment="Modify, repair or uninstall WebCheck Pro", icon=icon,
        terminal=not tk_ok, categories="Settings;System;",
        actions={"repair": (f"Repair {PRODUCT}", setup + ["--repair"]),
                 "uninstall": (f"Uninstall {PRODUCT}", setup + ["--uninstall"])})
    return out


# =================================================================== macOS --
def macos_launcher_script(argv: Sequence[str]) -> str:
    return "#!/bin/sh\n# WebCheck Pro launcher (created by the installer)\nexec " + \
        " ".join(shlex.quote(str(a)) for a in argv) + ' "$@"\n'


def macos_info_plist(name: str, version: str, executable: str, bundle_id: str) -> bytes:
    return plistlib.dumps({
        "CFBundleName": name, "CFBundleDisplayName": name, "CFBundleIdentifier": bundle_id,
        "CFBundleVersion": version, "CFBundleShortVersionString": version, "CFBundlePackageType": "APPL",
        "CFBundleExecutable": executable, "CFBundleInfoDictionaryVersion": "6.0", "LSMinimumSystemVersion": "11.0",
        "NSHighResolutionCapable": True,
    })


def write_app_bundle(app: Path, argv: Sequence[str], name: str, version: str, bundle_id: str) -> Path:
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    (app / "Contents" / "Info.plist").write_bytes(macos_info_plist(name, version, "launcher", bundle_id))
    exe = macos / "launcher"
    exe.write_text(macos_launcher_script(argv), encoding="utf-8")
    exe.chmod(0o755)
    return app


def write_command_file(path: Path, argv: Sequence[str]) -> Path:
    path.write_text(macos_launcher_script(argv), encoding="utf-8")
    path.chmod(0o755)
    return path


def macos_applications_dir(home: Path | None = None) -> Path:
    return (home or Path.home()) / "Applications"


def bundle_id(suffix: str = "") -> str:
    return "io.github.webcheckpro." + (PRODUCT_ID.lower() + (("." + suffix) if suffix else ""))
