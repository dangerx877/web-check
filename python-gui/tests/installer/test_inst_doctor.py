"""``webcheck-pro doctor`` (added for the installer's Repair mode): read-only health report as JSON."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("sqlalchemy")

from webcheck_pro.platform import cli  # noqa: E402


def run(capsys, *args):
    rc = cli.main(list(args))
    out = capsys.readouterr().out
    return rc, out


def test_doctor_before_init_changes_nothing(tmp_path, monkeypatch, capsys):
    home = tmp_path / "webcheck-pro"
    monkeypatch.setenv("WCP_HOME", str(home))
    rc, out = run(capsys, "doctor", "--json")
    rep = json.loads(out)
    assert rc == 1 and rep["ok"] is False
    assert rep["config"]["exists"] is False and "run init" in rep["config"]["error"]
    assert rep["database"]["exists"] is False and rep["database"]["reachable"] is False
    assert not home.exists()                        # no folders, no key, no database created


def test_doctor_after_init_and_on_corruption(tmp_path, monkeypatch, capsys):
    home = tmp_path / "webcheck-pro"
    monkeypatch.setenv("WCP_HOME", str(home))
    assert cli.main(["init", "--no-admin"]) == 0
    capsys.readouterr()
    rc, out = run(capsys, "doctor", "--json")
    rep = json.loads(out)
    assert rc == 0 and rep["ok"], rep
    assert rep["database"]["integrity"] == "ok" and rep["migrations"]["pending"] == []
    assert rep["audit"]["ok"] is True and rep["paths"]["key_file_exists"] is True
    rc, out = run(capsys, "doctor")
    assert rc == 0 and "overall:    OK" in out
    db = home / "data" / "webcheck.db"
    raw = bytearray(db.read_bytes())
    raw[100:4096] = b"\xff" * (4096 - 100)
    db.write_bytes(bytes(raw))
    rc, out = run(capsys, "doctor", "--json")
    rep = json.loads(out)
    assert rc == 1 and rep["database"]["integrity"] != "ok" and rep["database"]["reachable"] is False


def test_doctor_reports_broken_config(tmp_path, monkeypatch, capsys):
    home = tmp_path / "webcheck-pro"
    monkeypatch.setenv("WCP_HOME", str(home))
    (home / "config").mkdir(parents=True)
    (home / "config" / "config.toml").write_text("[general\nbroken = ")
    rc, out = run(capsys, "doctor", "--json")
    rep = json.loads(out)
    assert rc == 1 and rep["config"]["exists"] and not rep["config"]["ok"] and rep["config"]["error"]
