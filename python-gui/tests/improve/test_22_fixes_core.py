"""Fixes 22 (core): fast cancellation with modules that ignore it, WCAG-AA severity colours, port-scan
options in ScanConfig and the CLI. No network beyond 127.0.0.1."""

from __future__ import annotations

import contextlib
import pathlib
import threading
import time
import uuid

import pytest

from webcheck_pro import cli
from webcheck_pro.core.context import ScanConfig, validate_port_spec
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import REGISTRY, BaseModule, register

LOCAL = "http://127.0.0.1:9"
NMAP_FIXTURE = pathlib.Path(__file__).parent / "ports" / "nmap_sample.xml"


@contextlib.contextmanager
def modules(*fns, level=Intrusiveness.PASSIVE):
    names = []
    try:
        for fn in fns:
            name = f"zz_fix22_{uuid.uuid4().hex[:10]}"
            register(type(name, (BaseModule,), {"name": name, "label": name, "category": Category.SECURITY,
                                                "level": level, "description": "dummy", "run": fn}))
            names.append(name)
        yield names
    finally:
        for n in names:
            REGISTRY.pop(n, None)


# --------------------------------------------------------------------------------- cancellation --
def test_cancel_abandons_modules_that_ignore_cancellation():
    release = threading.Event()
    started = threading.Event()

    def stubborn(self):
        started.set()
        release.wait(30)          # blocking call, never looks at the cancel token
        self.add("late finding", Severity.HIGH, "must be discarded")
        return {"late": True}

    def polite(self):
        while True:
            self.ctx.check_cancelled()
            time.sleep(0.01)

    with modules(stubborn, polite) as (s, p):
        sc = Scanner(LOCAL, ScanConfig(module_timeout=60, workers=2), modules=[s, p])
        out = {}
        th = threading.Thread(target=lambda: out.setdefault("rep", sc.run()), daemon=True)
        th.start()
        assert started.wait(5)
        t0 = time.monotonic()
        sc.cancel()
        th.join(10)
        elapsed = time.monotonic() - t0
        release.set()
        assert not th.is_alive()
        assert elapsed < sc.cancel_grace + 1.5, elapsed        # not module_timeout (60 s)
        res = {r.module: r for r in out["rep"].results}
        assert res[s].skipped == "cancelled" and not res[s].findings and res[s].data == {}
        assert res[p].skipped == "cancelled"
        time.sleep(0.2)                                         # the straggler finishing late changes nothing
        assert len(out["rep"].results) == 2 and not out["rep"].findings


def test_scan_time_limit_also_uses_grace():
    release = threading.Event()

    def stubborn(self):
        release.wait(30)
        return {}

    with modules(stubborn) as (s,):
        t0 = time.monotonic()
        rep = Scanner(LOCAL, ScanConfig(module_timeout=60, scan_timeout=0.3), modules=[s]).run()
        release.set()
        assert time.monotonic() - t0 < 0.3 + Scanner.cancel_grace + 1.5
        assert "scan time limit" in rep.results[0].skipped


def test_fast_modules_unaffected_by_grace():
    with modules(lambda self: {"ok": 1}) as (m,):
        rep = Scanner(LOCAL, ScanConfig(), modules=[m]).run()
        assert rep.results[0].ok and rep.results[0].data == {"ok": 1}


# ----------------------------------------------------------------------------- colour contrast --
def _lum(h):
    vals = [int(h.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    vals = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in vals]
    return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]


def contrast(a, b):
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def _hue(h):
    import colorsys
    r, g, b = (int(h.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4))
    return colorsys.rgb_to_hls(r, g, b)[0] * 360


@pytest.mark.parametrize("sev", list(Severity))
def test_severity_colours_reach_wcag_aa_with_white(sev):
    assert contrast(sev.color, "#ffffff") >= 4.5, (sev, sev.color, contrast(sev.color, "#ffffff"))


def test_severity_hue_families_kept():
    assert 200 <= _hue(Severity.LOW.color) <= 225            # blue
    assert 35 <= _hue(Severity.MEDIUM.color) <= 50           # amber
    assert 15 <= _hue(Severity.HIGH.color) < 35              # orange
    assert _hue(Severity.CRITICAL.color) < 10                # red
    assert len({s.color for s in Severity}) == 5


def test_html_report_badges_reach_wcag_aa():
    from webcheck_pro.reports import _common, html_report
    for c in list(_common.SEV_COLORS.values()) + list(_common.GRADE_COLORS.values()):
        assert contrast(c, "#ffffff") >= 4.5, c
    assert _common.SEV_COLORS == {s.name: s.color for s in Severity}
    assert f".sev-medium{{background:{Severity.MEDIUM.color}}}" in html_report._CSS


def test_viz_palette_follows_severity_colors():
    from webcheck_pro import viz
    for sev in Severity:
        assert viz.SEVERITY_COLORS[sev.name.lower()] == sev.color


# ------------------------------------------------------------------------------- port options --
@pytest.mark.parametrize("spec,expected", [
    (None, None), ("", None), ("default", None), (" Top-100 ", "top100"), ("TOP1000", "top1000"),
    ("22, 80,8000-8100", "22,80,8000-8100"), ([443, 22], "443,22"), ("65535", "65535"),
])
def test_validate_port_spec(spec, expected):
    assert validate_port_spec(spec) == expected
    assert ScanConfig(port_spec=spec).port_spec == expected


@pytest.mark.parametrize("spec", ["0", "65536", "80-22", "http", "22;80", "1-2-3", "1" * 2001, "٢٢", 22])
def test_validate_port_spec_rejects(spec):
    with pytest.raises(ValueError):
        ScanConfig(port_spec=spec)


def test_scan_config_nmap_xml(tmp_path):
    assert ScanConfig(nmap_xml=NMAP_FIXTURE).nmap_xml == str(NMAP_FIXTURE)
    assert ScanConfig(nmap_xml=bytearray(b"<nmaprun/>")).nmap_xml == b"<nmaprun/>"
    assert ScanConfig(nmap_xml="").nmap_xml is None
    for bad in (5, "a\x00b", ["x"]):
        with pytest.raises(ValueError):
            ScanConfig(nmap_xml=bad)


def test_port_scan_consumes_config_fields():
    from webcheck_pro.modules.security._nmap_xml import load_nmap_xml
    from webcheck_pro.modules.security.port_scan import port_list
    cfg = ScanConfig(port_spec="22,8000-8002", nmap_xml=str(NMAP_FIXTURE))
    assert port_list(cfg.port_spec, [1]) == [22, 8000, 8001, 8002]
    assert len(port_list(ScanConfig(port_spec="top100").port_spec, [1])) == 100
    assert load_nmap_xml(cfg.nmap_xml)["hosts"]


def _recorder(seen):
    def run(self):
        seen["port_spec"] = self.ctx.config.port_spec
        seen["nmap_xml"] = self.ctx.config.nmap_xml
        return {}
    return run


def test_cli_ports_and_nmap_xml_reach_scan_config(capsys):
    seen = {}
    with modules(_recorder(seen)) as (m,):
        rc = cli.main([LOCAL, "-m", m, "-q", "--ports", "22, 443", "--nmap-xml", str(NMAP_FIXTURE)])
    assert rc == cli.EXIT_OK
    assert seen == {"port_spec": "22,443", "nmap_xml": str(NMAP_FIXTURE.resolve())}
    assert "--profile active --authorized" in capsys.readouterr().err     # port_scan will not run


@pytest.mark.parametrize("args,msg", [(["--ports", "99999"], "--ports"), (["--ports", "a,b"], "--ports"),
                                      (["--nmap-xml", "/nonexistent/x.xml"], "no such file")])
def test_cli_rejects_bad_port_options(args, msg, capsys):
    with modules(lambda self: {}) as (m,):
        assert cli.main([LOCAL, "-m", m, "-q"] + args) == cli.EXIT_ERROR
    assert msg in capsys.readouterr().err


def test_cli_help_lists_port_options():
    h = cli.build_parser().format_help()
    assert "--ports" in h and "--nmap-xml" in h
