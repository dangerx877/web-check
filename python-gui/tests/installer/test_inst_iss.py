"""Static checks of deploy/windows/WebCheckPro.iss (ISCC itself only runs in the Windows CI job)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ISS = ROOT / "deploy" / "windows" / "WebCheckPro.iss"
KNOWN_SECTIONS = {"Setup", "Languages", "Tasks", "InstallDelete", "Files", "Icons", "Run", "UninstallDelete",
                  "UninstallRun", "Registry", "Dirs", "Code", "Messages", "CustomMessages"}


def sections() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    cur = None
    for line in ISS.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r"\[(\w+)\]", line.strip())
        if m:
            cur = m.group(1)
            assert cur not in out, f"duplicate section {cur}"
            out[cur] = []
        elif cur and line.strip() and not line.lstrip().startswith(";"):
            out[cur].append(line)
    return out


def test_sections_and_setup_directives():
    sec = sections()
    assert set(sec) <= KNOWN_SECTIONS
    setup = dict(line.split("=", 1) for line in sec["Setup"])
    assert setup["PrivilegesRequired"] == "lowest"                       # per-user, no admin
    assert setup["DefaultDirName"] == r"{autopf}\WebCheckPro"            # = %LOCALAPPDATA%\Programs with lowest
    assert re.fullmatch(r"\{\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}", setup["AppId"])
    assert setup["UsePreviousAppDir"] == "yes" and "{#AppVersion}" in setup["OutputBaseFilename"]
    base = ISS.parent
    for key in ("SetupIconFile", "LicenseFile"):
        assert (base / setup[key].replace("\\", "/")).resolve().is_file(), key


def test_entries_are_well_formed():
    sec = sections()
    for name in ("Tasks", "InstallDelete", "Files", "Icons", "Run", "UninstallDelete"):
        for line in sec[name]:
            parts = [p.strip() for p in re.split(r';\s*(?=[A-Za-z]+:)', line)]
            for p in parts:
                assert re.match(r"[A-Za-z]+: ", p), (name, p)
                val = p.split(": ", 1)[1]
                if val.startswith('"'):
                    assert val.endswith('"') and (val.count('"') % 2 == 0), (name, p)
    assert any("desktopicon" in x and "unchecked" in x for x in sec["Tasks"])
    assert any("{uninstallexe}" in x for x in sec["Icons"])
    assert any("{autodesktop}" in x and "Tasks: desktopicon" in x for x in sec["Icons"])
    assert any("recursesubdirs" in x for x in sec["Files"])


def test_preprocessor_and_code_balance():
    text = ISS.read_text(encoding="utf-8")
    assert text.count("#ifndef") == text.count("#endif")
    for d in re.findall(r"\{#(\w+)", text):
        assert re.search(rf"#define {d}\b", text), d
    code = "\n".join(sections()["Code"])
    words = re.findall(r"\b(begin|end|try|case)\b", re.sub(r"'[^']*'", "''", code), re.I)
    depth = 0
    for w in words:
        depth += 1 if w.lower() in ("begin", "try", "case") else -1
        assert depth >= 0
    assert depth == 0, "unbalanced begin/end in [Code]"
    assert "CurUninstallStepChanged" in code and "usPostUninstall" in code
    assert "MB_DEFBUTTON2" in code and "UninstallSilent" in code      # keep data by default / when silent
    assert code.count("(") == code.count(")")
