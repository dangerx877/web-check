"""Installation test: wheel -> fresh venv -> CLI init/migrate/scan, package data present."""

from __future__ import annotations

import json
import pytest

from deploy_helpers import clean_env, run

pytestmark = pytest.mark.slow


def _py(venv, code, env, cwd):
    return run([venv.python, "-c", code], env=env, cwd=cwd)


def test_wheel_contains_package_data(wheel_path):
    import zipfile
    with zipfile.ZipFile(wheel_path) as zf:
        names = set(zf.namelist())
    for f in ("webcheck_pro/viz/vendor/vis-network/vis-network.min.js",
              "webcheck_pro/viz/vendor/echarts/echarts.min.js",
              "webcheck_pro/viz/vendor/leaflet/leaflet.css",
              "webcheck_pro/viz/vendor/naturalearth/ne_110m_countries.geojson",
              "webcheck_pro/viz/assets/common.js", "webcheck_pro/viz/vendor/VENDORED.md"):
        assert f in names, f
    assert not any(n.startswith("tests/") or "__pycache__" in n for n in names)
    meta = next(n for n in names if n.endswith(".dist-info/entry_points.txt"))
    with zipfile.ZipFile(wheel_path) as zf:
        ep = zf.read(meta).decode()
    assert "webcheck-pro = webcheck_pro.platform.cli:main" in ep
    assert "webcheck-pro-gui = webcheck_pro.gui.app:main" in ep


def test_installed_package_is_the_wheel_and_has_data(installed_venv, tmp_path):
    env = clean_env()
    r = _py(installed_venv, "import webcheck_pro, pathlib, json; p = pathlib.Path(webcheck_pro.__file__).parent;"
            "print(json.dumps({'file': str(p), 'vendor': sorted(x.relative_to(p).as_posix() "
            "for x in (p / 'viz' / 'vendor').rglob('*.js'))}))", env, tmp_path)
    info = json.loads(r.stdout.strip().splitlines()[-1])
    assert str(installed_venv.path) in info["file"], "imported webcheck_pro is not the installed wheel"
    assert "viz/vendor/vis-network/vis-network.min.js" in info["vendor"]
    # the viz builders find their assets in the installed location
    r = _py(installed_venv, "from webcheck_pro.viz import _core; "
            "print(len(_core.vendor_text('echarts/echarts.min.js')), len(_core.asset_text('common.js')), "
            "_core.VENDOR_DIR)", env, tmp_path)
    js_len, asset_len, vdir = r.stdout.split()
    assert int(js_len) > 100_000 and int(asset_len) > 1000 and str(installed_venv.path) in vdir


def test_cli_help_init_migrate_scan(installed_venv, tmp_path, vuln_url):
    home = tmp_path / "home"
    env = clean_env(WCP_HOME=str(home))
    cli = installed_venv.script("webcheck-pro")
    assert cli.exists(), cli
    r = run([cli, "--help"], env=env, cwd=tmp_path)
    assert "init" in r.stdout and "migrate" in r.stdout

    r = run([cli, "version"], env=env, cwd=tmp_path)
    assert "WebCheck Pro" in r.stdout

    env_admin = dict(env, WCP_TEST_ADMIN_PW="Correct-Horse-Battery-9")
    r = run([cli, "init", "--admin-user", "admin", "--password-env", "WCP_TEST_ADMIN_PW"], env=env_admin, cwd=tmp_path)
    assert "admin user 'admin' created" in r.stdout
    assert (home / "config" / "config.toml").is_file()
    assert (home / "config" / "master.key").is_file()
    assert (home / "data" / "webcheck.db").is_file()

    # idempotent re-run (upgrade path) + migrate
    run([cli, "init", "--no-admin"], env=env, cwd=tmp_path)
    r = run([cli, "migrate"], env=env, cwd=tmp_path)
    assert "schema is up to date" in r.stdout or "applied" in r.stdout
    r = run([cli, "migrate", "--status"], env=env, cwd=tmp_path)
    assert "platform" in r.stdout and "pending:" not in r.stdout
    r = run([cli, "user", "list"], env=env, cwd=tmp_path)
    assert "admin" in r.stdout

    # python -m entry (same dispatcher as the GUI launcher, but a platform command)
    r = run([installed_venv.python, "-m", "webcheck_pro", "config", "path"], env=env, cwd=tmp_path)
    assert str(home) in r.stdout

    # classic scanner through the platform CLI against the local test server
    out = tmp_path / "report.json"
    run([cli, "scan", vuln_url, "-m", "http_info", "-o", str(out), "-q", "--no-color"], env=env, cwd=tmp_path)
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep.get("target") or rep.get("host") or rep.get("modules")
    scan = installed_venv.script("webcheck-pro-scan")
    r = run([scan, "--list-modules"], env=env, cwd=tmp_path)
    assert "http_info" in r.stdout


def test_backup_roundtrip_via_cli(installed_venv, tmp_path):
    home = tmp_path / "home"
    env = clean_env(WCP_HOME=str(home))
    cli = installed_venv.script("webcheck-pro")
    run([cli, "init", "--no-admin"], env=env, cwd=tmp_path)
    r = run([cli, "backup", "create", "--dir", str(tmp_path / "bk")], env=env, cwd=tmp_path)
    assert "backup written" in r.stdout
    files = list((tmp_path / "bk").glob("wcp-backup-*"))
    assert len(files) == 1
    r = run([cli, "backup", "verify", str(files[0])], env=env, cwd=tmp_path)
    assert r.stdout.startswith("OK")
