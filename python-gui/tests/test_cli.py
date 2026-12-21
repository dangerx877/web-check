"""CLI tests (in-process, local servers only)."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import uuid

import pytest

from webcheck_pro import cli
from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import REGISTRY, BaseModule, register


@pytest.fixture
def dummy():
    """Factory registering temporary modules; removed from REGISTRY afterwards."""
    names = []

    def make(run_fn, level=Intrusiveness.PASSIVE, **attrs):
        name = f"zz_cli_{uuid.uuid4().hex[:10]}"
        register(type(name, (BaseModule,), {"name": name, "label": name, "category": Category.SECURITY,
                                            "level": level, "description": "dummy", "run": run_fn, **attrs}))
        names.append(name)
        return name

    yield make
    for n in names:
        REGISTRY.pop(n, None)


def _high(self):
    self.add("Something high", Severity.HIGH, evidence="e")
    self.add("Something low", Severity.LOW)
    return {"x": 1}


def test_list_modules(capsys):
    assert cli.main(["--list-modules"]) == 0
    out = capsys.readouterr().out
    assert "NAME" in out and "CATEGORY" in out and "http_info" in out and "passive" in out
    assert "\033[" not in out       # not a tty -> no colour


def test_scan_json(vuln_url, capsys):
    rc = cli.main([vuln_url, "-m", "http_info", "--json", "--no-color"])
    assert rc == 0
    cap = capsys.readouterr()
    data = json.loads(cap.out)
    assert data["host"] == "127.0.0.1"
    res = {r["module"]: r for r in data["results"]}
    assert res["http_info"]["error"] is None and res["http_info"]["data"]["status"] == 200
    assert "http_info" in cap.err and "Grade" in cap.err      # progress + summary on stderr


def test_output_html(vuln_url, tmp_path, capsys):
    out = tmp_path / "report.html"
    assert cli.main([vuln_url, "-m", "http_info", "-o", str(out), "-q"]) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>") and "Content-Security-Policy" in text and "<script" not in text
    assert capsys.readouterr().err == ""          # quiet

    md = tmp_path / "report.txt"
    assert cli.main([vuln_url, "-m", "http_info", "-o", str(md), "--format", "md", "-q"]) == 0
    assert md.read_text(encoding="utf-8").startswith("# WebCheck Pro report")


def test_fail_on(dummy, capsys):
    name = dummy(_high)
    base = ["http://127.0.0.1:9", "-m", name, "-q"]
    assert cli.main(base + ["--fail-on", "high"]) == 2
    assert cli.main(base + ["--fail-on", "low"]) == 2
    assert cli.main(base + ["--fail-on", "critical"]) == 0
    assert cli.main(base) == 0


def test_fail_on_with_real_module(vuln_url):
    # http_info on the vulnerable server yields no findings -> never fails
    assert cli.main([vuln_url, "-m", "http_info", "-q", "--fail-on", "low"]) == 0


def test_active_requires_authorized(dummy, capsys):
    ran = []

    def active(self):
        ran.append(1)
        return {}

    name = dummy(active, level=Intrusiveness.ACTIVE)
    rc = cli.main(["http://127.0.0.1:9", "-p", "active", "-m", name, "--json"])
    cap = capsys.readouterr()
    assert rc == 0 and not ran
    assert "warning" in cap.err.lower() and "--authorized" in cap.err
    res = {r["module"]: r for r in json.loads(cap.out)["results"]}
    assert "authori" in res[name]["skipped"]

    assert cli.main(["http://127.0.0.1:9", "-p", "active", "-m", name, "--authorized", "-q"]) == 0
    assert ran == [1]

    # standard profile never runs active modules, even with --authorized
    ran.clear()
    assert cli.main(["http://127.0.0.1:9", "-m", name, "--authorized", "-q"]) == 0
    assert not ran


def test_bad_input(capsys):
    assert cli.main(["javascript:alert(1)"]) == 1
    assert cli.main(["example.com", "-m", "nope_not_real"]) == 1
    assert cli.main([]) == 1
    assert cli.main(["example.com", "--workers", "0"]) == 1
    with pytest.raises(SystemExit):
        cli.main(["example.com", "-p", "nuclear"])
    err = capsys.readouterr().err
    assert "invalid target" in err and "unknown module" in err


def test_ctrl_c_cancels_cleanly(dummy, capsys):
    if os.name == "nt":
        pytest.skip("os.kill(SIGINT) terminates the whole process on Windows")
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGINT"):
        pytest.skip("needs main thread signals")
    started = threading.Event()

    def loop(self):
        started.set()
        for _ in range(500):
            self.ctx.check_cancelled()
            time.sleep(0.01)
        return {}

    name = dummy(loop)

    def interrupt():
        started.wait(5)
        os.kill(os.getpid(), signal.SIGINT)

    threading.Thread(target=interrupt, daemon=True).start()
    t0 = time.monotonic()
    rc = cli.main(["http://127.0.0.1:9", "-m", name, "--json", "--no-color"])
    assert rc == 130 and time.monotonic() - t0 < 4
    cap = capsys.readouterr()
    assert "Cancelling" in cap.err
    res = {r["module"]: r for r in json.loads(cap.out)["results"]}
    assert res[name]["skipped"] == "cancelled"
