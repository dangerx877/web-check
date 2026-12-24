"""Static checks of packaging metadata and deployment files (fast, no network)."""

from __future__ import annotations

import importlib
import importlib.util
import re
import sys
from pathlib import Path

import pytest

from deploy_helpers import DEPLOY, ROOT

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
PROJECT = PYPROJECT["project"]


def _req_name(line: str) -> str:
    return re.split(r"[<>=!~;\[ ]", line.strip(), maxsplit=1)[0].lower().replace("_", "-")


def _req_lines(path: Path) -> list[str]:
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split(" #")[0].strip()
        if line and not line.startswith(("#", "-r", "-c")):
            out.append(line)
    return out


def test_project_metadata():
    assert PROJECT["name"] == "webcheck-pro"
    assert PROJECT["version"] == "3.0.0"
    assert PROJECT["requires-python"] == ">=3.11"
    cls = PROJECT["classifiers"]
    for c in ("Operating System :: Microsoft :: Windows", "Operating System :: MacOS",
              "Operating System :: POSIX :: Linux", "Programming Language :: Python :: 3.11",
              "Programming Language :: Python :: 3.15"):
        assert c in cls


def test_dependencies_platform_markers():
    deps = PROJECT["dependencies"]
    names = {_req_name(d) for d in deps}
    for n in ("pyside6", "httpx", "fastapi", "uvicorn", "openpyxl", "reportlab", "rapidfuzz", "networkx",
              "qrcode", "pyjwt", "python-multipart", "sqlalchemy", "cryptography", "starlette", "tzdata"):
        assert n in names, n
    assert "pyside6-essentials" not in names          # full PySide6 (QtWebEngine for viz)
    assert "tomli" not in names                       # tomllib is in the standard library from 3.11
    tz = next(d for d in deps if _req_name(d) == "tzdata")
    assert "sys_platform == 'win32'" in tz
    extras = PROJECT["optional-dependencies"]
    assert {_req_name(d) for d in extras["dev"]} >= {"pytest", "pytest-benchmark", "bandit"}
    assert any(_req_name(d) == "psycopg" for d in extras["postgres"])


def test_requirements_in_sync_with_pyproject():
    deps = {_req_name(d) for d in PROJECT["dependencies"]}
    server = {_req_name(d) for d in _req_lines(ROOT / "requirements-server.txt")}
    assert server == deps - {"pyside6"}, "requirements-server.txt must equal pyproject deps minus PySide6"
    full = _req_lines(ROOT / "requirements.txt")
    assert {_req_name(d) for d in full} == {"pyside6"}
    assert "-r requirements-server.txt" in (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert {_req_name(d) for d in _req_lines(ROOT / "requirements-minimal.txt")} == {"pyside6-essentials"}
    dev = {_req_name(d) for d in _req_lines(ROOT / "requirements-dev.txt")}
    assert dev >= {"pytest", "pytest-benchmark", "bandit", "pyinstaller"}


def test_uvicorn_standard_skips_uvloop_on_windows():
    """uvicorn[standard] must not force uvloop on Windows (it has no Windows wheels)."""
    try:
        from importlib.metadata import requires
        reqs = requires("uvicorn") or []
    except Exception:  # noqa: BLE001
        pytest.skip("uvicorn not installed")
    uv = [r for r in reqs if r.startswith("uvloop")]
    assert uv and all("sys_platform != 'win32'" in r for r in uv)


@pytest.mark.parametrize("section", ["scripts", "gui-scripts"])
def test_entry_points_resolve(section):
    for name, target in PROJECT[section].items():
        mod, _, attr = target.partition(":")
        m = importlib.import_module(mod)
        assert callable(getattr(m, attr)), f"{name} -> {target}"


def test_cli_entry_point_is_headless():
    """`webcheck-pro` must work in the server image (no PySide6): the target module must not import Qt."""
    mod = PROJECT["scripts"]["webcheck-pro"].partition(":")[0]
    src = Path(importlib.util.find_spec(mod).origin).read_text(encoding="utf-8")
    assert "PySide6" not in src


def _data_files_in_tree() -> set[str]:
    out = set()
    for p in (ROOT / "webcheck_pro").rglob("*"):
        if p.is_file() and p.suffix not in (".py", ".pyc", ".pyo") and "__pycache__" not in p.parts:
            out.add(p.relative_to(ROOT).as_posix())
    return out


def test_package_data_globs_cover_every_data_file():
    """Every non-.py file under webcheck_pro must match a [tool.setuptools.package-data] glob."""
    import fnmatch
    pkg_data = PYPROJECT["tool"]["setuptools"]["package-data"]
    missing = []
    for rel in sorted(_data_files_in_tree()):
        parts = rel.split("/")
        ok = False
        for i in range(1, len(parts)):          # every package prefix that contains the file
            pkg = ".".join(parts[:i])
            sub = "/".join(parts[i:])
            for key in ("*", pkg):
                for pat in pkg_data.get(key, []):
                    candidates = {pat, pat.replace("**/", "")}
                    if any(fnmatch.fnmatch(sub, c) for c in candidates):
                        ok = True
        if not ok:
            missing.append(rel)
    assert not missing, f"data files not covered by package-data globs: {missing}"


def test_pytest_markers_registered():
    markers = " ".join(PYPROJECT["tool"]["pytest"]["ini_options"]["markers"])
    for m in ("live", "benchmark", "postgres", "browser", "slow"):
        assert re.search(rf"\b{m}:", markers), m


# ----------------------------------------------------------------------------- docker --
def _yaml():
    return pytest.importorskip("yaml")


def test_compose_file_structure():
    yaml = _yaml()
    doc = yaml.safe_load((DEPLOY / "docker" / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = doc["services"]
    assert set(svc) >= {"db", "bootstrap", "api", "worker", "scheduler"}
    assert svc["db"]["image"] == "${WCP_PG_IMAGE:-postgres:18}" and "healthcheck" in svc["db"]
    # PostgreSQL 18+ images keep PGDATA under /var/lib/postgresql/<major>/docker: mount the parent
    assert "wcp-pgdata:${WCP_PG_MOUNT:-/var/lib/postgresql}" in svc["db"]["volumes"]
    assert any("pgdata" in v for v in svc["db"]["volumes"])
    assert svc["worker"]["deploy"]["replicas"]
    assert svc["api"]["depends_on"]["bootstrap"]["condition"] == "service_completed_successfully"
    assert svc["bootstrap"]["command"] == ["bootstrap"]
    for name in ("api", "worker", "scheduler", "bootstrap"):
        s = svc[name]
        assert s["read_only"] is True and s["init"] is True
        assert "/data" in s["volumes"][0]
        env = s["environment"]
        assert "WCP_MASTER_PASSPHRASE" not in env and "WCP_DB_PASSWORD" not in env
        assert env["WCP_MASTER_PASSPHRASE_FILE"].startswith("/run/secrets/")
    assert set(doc["secrets"]) == {"db_password", "master_passphrase", "admin_password"}
    text = (DEPLOY / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    assert not re.search(r"(?i)(PASSWORD|PASSPHRASE):\s*['\"]?[A-Za-z0-9]{6,}", text), "literal secret in compose"


def test_dockerfile_conventions():
    df = (DEPLOY / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.14-slim" in df
    assert df.count("FROM ") >= 2                       # multi-stage
    assert re.search(r"^USER\s+webcheck", df, re.M)
    assert "HEALTHCHECK" in df and "VOLUME [\"/data\"]" in df and "WCP_HOME=/data" in df
    assert "requirements-server.txt" in df and "--no-deps" in df
    code = "\n".join(line for line in df.splitlines() if not line.lstrip().startswith("#"))
    assert "PySide6" not in code
    di = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "tests" in di and "deploy/docker/secrets" in di


def test_entrypoint_secret_files_and_database_url(tmp_path):
    spec = importlib.util.spec_from_file_location("wcp_entrypoint", DEPLOY / "docker" / "entrypoint.py")
    ep = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ep)
    (tmp_path / "pw").write_text("p@ss:w/rd$#\n", encoding="utf-8")
    (tmp_path / "mp").write_text("master-pass", encoding="utf-8")
    env = {"WCP_DB_PASSWORD_FILE": str(tmp_path / "pw"), "WCP_MASTER_PASSPHRASE_FILE": str(tmp_path / "mp"),
           "WCP_DB_HOST": "db", "WCP_DB_USER": "webcheck", "WCP_DB_NAME": "wc"}
    ep._load_secret_files(env)
    assert env["WCP_MASTER_PASSPHRASE"] == "master-pass" and "WCP_MASTER_PASSPHRASE_FILE" not in env
    ep._database_url(env)
    url = env["WCP_DATABASE_URL"]
    assert url == "postgresql+psycopg://webcheck:p%40ss%3Aw%2Frd%24%23@db:5432/wc"
    from sqlalchemy.engine import make_url
    assert make_url(url).password == "p@ss:w/rd$#"
    # an explicit URL wins
    env2 = {"WCP_DATABASE_URL": "sqlite://", "WCP_DB_HOST": "db"}
    ep._database_url(env2)
    assert env2["WCP_DATABASE_URL"] == "sqlite://"


# ---------------------------------------------------------------------------- systemd --
UNITS = DEPLOY / "linux" / "systemd"
HARDENING = ("NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectHome=yes",
             "ReadWritePaths=/var/lib/webcheck-pro /etc/webcheck-pro", "CapabilityBoundingSet=",
             "User=webcheck-pro", "EnvironmentFile=/etc/webcheck-pro/webcheck-pro.env")


@pytest.mark.parametrize("unit,cmd", [("webcheck-pro-api.service", "api"),
                                      ("webcheck-pro-worker@.service", "worker"),
                                      ("webcheck-pro-scheduler.service", "scheduler"),
                                      ("webcheck-pro-backup.service", "backup create")])
def test_systemd_units_hardened(unit, cmd):
    text = (UNITS / unit).read_text(encoding="utf-8")
    assert f"ExecStart=/opt/webcheck-pro/bin/webcheck-pro {cmd}" in text
    for h in HARDENING:
        assert h in text, f"{unit}: {h}"


def test_backup_timer_and_install_scripts():
    assert "OnCalendar=" in (UNITS / "webcheck-pro-backup.timer").read_text(encoding="utf-8")
    sh = (DEPLOY / "linux" / "install.sh").read_text(encoding="utf-8")
    assert sh.startswith("#!/usr/bin/env bash") and "set -euo pipefail" in sh
    for unit in ("webcheck-pro-api.service", "webcheck-pro-worker@.service", "webcheck-pro-scheduler.service",
                 "webcheck-pro-backup.timer", "webcheck-pro.target"):
        assert unit in sh
        assert (UNITS / unit).is_file()
    assert "/opt/webcheck-pro" in sh and "/etc/webcheck-pro" in sh and "/var/lib/webcheck-pro" in sh


@pytest.mark.skipif(sys.platform == "win32", reason="bash syntax check")
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_shell_scripts_parse(script):
    import shutil
    import subprocess
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not available")
    r = subprocess.run([bash, "-n", str(DEPLOY / "linux" / script)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# ---------------------------------------------------------------------------- windows --
@pytest.mark.parametrize("name", ["run_gui.bat", "run_cli.bat"])
def test_windows_batch_files_crlf_ascii(name):
    data = (DEPLOY / "windows" / name).read_bytes()
    data.decode("ascii")
    lines = data.split(b"\n")[:-1]
    assert lines and all(line.endswith(b"\r") for line in lines), "batch files must use CRLF"


def test_install_ps1():
    data = (DEPLOY / "windows" / "install.ps1").read_bytes()
    data.decode("ascii")             # Windows PowerShell 5.1 reads BOM-less scripts as ANSI
    text = data.decode("ascii")
    for needle in ("LOCALAPPDATA", "WebCheckPro", "venv", "WScript.Shell", "py", "-m venv", "WithPostgres",
                   "init", "migrate", "(3, 11)"):
        assert needle in text, needle


def test_pyinstaller_spec_and_icon():
    spec = (DEPLOY / "pyinstaller" / "webcheck_pro.spec").read_text(encoding="utf-8")
    assert "collect_data_files(\"webcheck_pro\"" in spec and "console=False" in spec and "console=True" in spec
    assert "QtWebEngineWidgets" in spec
    from PIL import Image
    with Image.open(DEPLOY / "pyinstaller" / "webcheck_pro.ico") as im:
        assert im.format == "ICO"
        assert (256, 256) in im.info.get("sizes", {im.size})
    compile(spec, "webcheck_pro.spec", "exec")
    compile((DEPLOY / "pyinstaller" / "build.py").read_text(encoding="utf-8"), "build.py", "exec")


def test_ci_workflow():
    yaml = _yaml()
    wf = ROOT.parent / ".github" / "workflows" / "python-gui.yml"
    if not wf.is_file():
        pytest.skip("not in the full repository checkout")
    doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
    on = doc.get("on", doc.get(True))
    assert "python-gui/**" in on["push"]["paths"]
    jobs = doc["jobs"]
    inc = jobs["test"]["strategy"]["matrix"]["include"]
    assert {(i["os"], i["python"]) for i in inc} >= {("ubuntu-latest", "3.11"), ("ubuntu-latest", "3.15"),
                                                       ("windows-latest", "3.11"), ("windows-latest", "3.15")}
    assert set(jobs["test-macos"]["strategy"]["matrix"]["python"]) == {"3.11", "3.15"}
    # the Windows Setup.exe build must not wait for (often scarce) macOS runners
    assert "test-macos" not in jobs["build"]["needs"] and "test" in jobs["build"]["needs"]
    assert "lowest-direct" in str(jobs["lowest-deps"]["steps"])
    assert doc["defaults"]["run"]["working-directory"] == "python-gui"
    assert jobs["postgres"]["services"]["postgres"]["image"] == "postgres:${{ matrix.pg }}"
    assert {"15", "18", "19"} <= set(jobs["postgres"]["strategy"]["matrix"]["pg"])
    assert "WCP_TEST_PG_URL" in jobs["postgres"]["env"]
    assert {"lint", "build", "docker"} <= set(doc["jobs"])


def test_workflow_actions_pinned_to_commit_sha():
    """Third-party code in CI runs with repository tokens: every `uses:` is pinned to a full commit SHA."""
    import re
    wfdir = ROOT.parent / ".github" / "workflows"
    files = [wfdir / n for n in ("python-gui.yml", "python-gui-release.yml", "codeql.yml", "scorecard.yml")]
    if not all(f.is_file() for f in files):
        pytest.skip("not in the full repository checkout")
    for f in files:
        for ref in re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", f.read_text(encoding="utf-8"), re.M):
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), f"{f.name}: {ref} is not SHA-pinned"
