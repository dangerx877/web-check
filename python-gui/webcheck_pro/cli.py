"""WebCheck Pro command-line interface.

    python webcheck_cli.py example.com -p standard -o report.html
    python webcheck_cli.py https://127.0.0.1:8443 -p active --authorized --insecure --fail-on high
    python webcheck_cli.py example.com -o results.sarif --fail-on medium     # CI / code scanning

Exit codes: 0 ok, 1 usage/runtime error, 2 findings at or above --fail-on, 3 scan incomplete
(module errors or timeouts, only with --fail-on-error), 130 cancelled (Ctrl-C).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
import threading
import urllib.parse
from typing import Any, Sequence, TextIO

from . import __version__
from .core.context import ScanConfig, validate_port_spec
from .core.models import Intrusiveness, ModuleResult, ScanReport, Severity
from .core.module import load_all
from .core.target import Target

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_CANCELLED = 0, 1, 2, 3, 130
OUTPUT_FORMATS = ["json", "html", "md", "sarif"]
_EPILOG = """exit codes:
  0    scan finished (and no finding reached --fail-on)
  1    usage error, invalid target, or the scan/report could not be completed
  2    at least one finding at or above --fail-on
  3    with --fail-on-error: at least one module errored or timed out (results are incomplete)
  130  cancelled with Ctrl-C (a partial report is still written)

report formats: json, html, md, sarif (SARIF 2.1.0 for GitHub code scanning and other CI tools);
use "-o -" to write the report to stdout."""

_ANSI = {"INFO": "90", "LOW": "34", "MEDIUM": "33", "HIGH": "38;5;208", "CRITICAL": "1;31",
         "ok": "32", "err": "31", "skip": "90", "bold": "1", "warn": "33",
         "A": "1;32", "B": "32", "C": "33", "D": "38;5;208", "E": "31", "F": "1;31"}


# Target-derived strings (titles, errors, URLs, log lines) are hostile: a page title or server error
# could carry ANSI/OSC escape sequences (clear screen, fake output, OSC 8 links, OSC 52 clipboard writes)
# or bidi overrides. Strip C0/C1 controls, DEL and bidi/zero-width formatting chars before printing.
_UNSAFE_CHARS = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_JSON_UNSAFE = re.compile("[\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def safe_text(value: Any, limit: int = 2000) -> str:
    """Single-line, terminal-safe rendering of an untrusted value."""
    s = str(value)
    if len(s) > limit:
        s = s[:limit] + "…"
    return _UNSAFE_CHARS.sub("\uFFFD", s.replace("\r\n", " ").replace("\n", " ").replace("\t", " "))


def safe_json(text: str) -> str:
    """json.dumps(ensure_ascii=False) escapes C0 controls but not DEL/C1/bidi; escape those too.
    They can only occur inside JSON strings, so \\uXXXX escapes keep the document valid."""
    return _JSON_UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


class _Out:
    def __init__(self, stream: TextIO, color: bool):
        self.stream = stream
        self.color = color

    def c(self, text: str, style: str) -> str:
        code = _ANSI.get(style)
        return f"\033[{code}m{text}\033[0m" if self.color and code else text

    def print(self, text: str = "") -> None:
        try:
            print(text, file=self.stream, flush=True)
        except (BrokenPipeError, ValueError):
            pass


def _use_color(stream: TextIO, disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR"):
        return False
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    return _enable_windows_ansi() if os.name == "nt" else True


def _enable_windows_ansi() -> bool:
    """Turn on VT100 escape processing in the Windows console; False if unsupported."""
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:  # noqa: BLE001 - any failure: fall back to plain text
        return False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webcheck-pro",
        description="WebCheck Pro – website OSINT and security checks. "
                    "Only scan systems you own or are explicitly authorised to test.",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", nargs="?", help="domain, URL or IP address to scan")
    p.add_argument("-p", "--profile", choices=list(ScanConfig.PROFILES), default="standard",
                   help="intrusiveness profile (default: standard)")
    p.add_argument("-m", "--modules", help="comma-separated module names to run (default: all allowed)")
    p.add_argument("--list-modules", action="store_true", help="list available modules and exit")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you are authorised to actively test the target (required for active modules)")
    p.add_argument("--no-third-party", action="store_true", help="skip modules that query third-party services")
    p.add_argument("--timeout", type=float, help="per-request timeout in seconds (default 10)")
    p.add_argument("--module-timeout", type=float, help="per-module timeout in seconds (default 90)")
    p.add_argument("--workers", type=int, help="concurrent modules (default 6)")
    p.add_argument("--delay", type=float, help="politeness delay between requests to the same host, seconds")
    p.add_argument("--max-requests", type=int, help="request budget for the target host (default: unlimited)")
    p.add_argument("--retries", type=int,
                   help="retries for GET/HEAD on network errors, 429 and 503, with backoff (default 0)")
    p.add_argument("--scan-timeout", type=float, help="wall-clock limit for the whole scan in seconds")
    p.add_argument("--ports", metavar="SPEC",
                   help="ports for the port_scan module (active profile + --authorized): 'top100', 'top1000' "
                        "or a list such as '22,80,443,8000-8100' (at most 2048 ports)")
    p.add_argument("--nmap-xml", metavar="FILE",
                   help="nmap XML report (nmap -oX); port_scan re-verifies the open ports it lists for the "
                        "target's own addresses (other hosts in the file are ignored)")
    p.add_argument("--proxy", help="send all HTTP(S) requests through this proxy (http://host:port)")
    p.add_argument("--no-env-proxy", action="store_true",
                   help="ignore HTTP(S)_PROXY / NO_PROXY environment variables")
    p.add_argument("--insecure", action="store_true", help="disable TLS certificate verification")
    p.add_argument("-o", "--output", help="write report to file ('-' = stdout; format from extension or --format)")
    p.add_argument("--format", choices=OUTPUT_FORMATS, help="report format for --output")
    p.add_argument("--json", action="store_true", help="print the JSON report to stdout")
    p.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"],
                   help="exit with code 2 if any finding is at or above this severity")
    p.add_argument("--fail-on-error", action="store_true",
                   help="exit with code 3 if any module errored or timed out")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress or summary output")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def list_modules(out: _Out) -> None:
    reg = load_all()
    rows = [("NAME", "CATEGORY", "LEVEL", "3RD-PARTY", "DESCRIPTION")]
    for name, cls in reg.items():
        rows.append((name, cls.category, cls.level.name.lower(), "yes" if cls.third_party else "no",
                     (cls.description or "").replace("\n", " ")))
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    for i, r in enumerate(rows):
        line = "  ".join(r[j].ljust(widths[j]) for j in range(4)) + "  " + r[4]
        out.print(out.c(line, "bold") if i == 0 else line)
    out.print(f"\n{len(reg)} modules.")


def _progress_line(out: _Out, r: ModuleResult) -> str:
    if r.error:
        status, style, extra = "ERR ", "err", safe_text(r.error, 500)
    elif r.skipped:
        status, style, extra = "SKIP", "skip", safe_text(r.skipped, 500)
    else:
        status, style = "OK  ", "ok"
        if r.findings:
            worst = max(f.severity for f in r.findings)
            extra = out.c(f"{len(r.findings)} finding{'s' if len(r.findings) != 1 else ''} "
                          f"(worst: {worst.label})", worst.name)
        else:
            extra = "no findings"
        extra += f"  [{r.duration:.1f}s]"
    return f"  {out.c(status, style)} {safe_text(r.module, 100):<24} {extra}"


def print_summary(out: _Out, report: ScanReport, top: int = 10) -> None:
    counts = report.severity_counts()
    grade = report.grade()
    n_ok = sum(1 for r in report.results if r.ok)
    n_err = sum(1 for r in report.results if r.error)
    n_skip = sum(1 for r in report.results if r.skipped)
    out.print()
    out.print(out.c("=" * 64, "bold"))
    out.print(f" Target : {safe_text(report.target, 500)}")
    out.print(f" Profile: {safe_text(report.profile, 50)}    Modules: {n_ok} ok, {n_err} errored, {n_skip} skipped")
    out.print(f" Grade  : {out.c(grade, grade)}    Score: {report.score()}/100")
    sev_line = "   ".join(out.c(f"{s.label}: {counts[s.name]}", s.name) for s in sorted(Severity, reverse=True))
    out.print(f" {sev_line}")
    findings = report.findings
    if findings:
        out.print(out.c("-" * 64, "bold"))
        out.print(" Top findings:")
        for f in findings[:top]:
            out.print(f"  {out.c(f'{f.severity.label:<8}', f.severity.name)} {safe_text(f.module, 100):<20} "
                      f"{safe_text(f.title, 300)}")
        if len(findings) > top:
            out.print(f"  … and {len(findings) - top} more")
    out.print(out.c("=" * 64, "bold"))


def _parse_modules(spec: str | None, registry: dict[str, Any]) -> list[str] | None:
    if not spec:
        return None
    names = [m.strip() for m in spec.split(",") if m.strip()]
    unknown = [m for m in names if m not in registry]
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)} (see --list-modules)")
    return list(dict.fromkeys(names))


def output_format(path: str, explicit: str | None) -> str:
    if explicit:
        return explicit
    low = path.lower()
    if low.endswith((".sarif", ".sarif.json")):
        return "sarif"
    from . import reports
    return reports.format_from_path(path)


def render_report(report: ScanReport, fmt: str) -> str:
    if fmt == "sarif":
        from .core.sarif import render_sarif
        return render_sarif(report)
    from . import reports
    return reports.render(report, fmt)


def write_atomic(path: str, content: str) -> None:
    """Write via a temp file + os.replace so CI never picks up a half-written report."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".wcp-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _check_proxy(url: str) -> str | None:
    """Error message for an unusable --proxy value, else None."""
    try:
        p = urllib.parse.urlsplit(url)
        p.port  # noqa: B018 - validates the port
    except ValueError:
        return "invalid proxy URL"
    if p.scheme not in ("http", "https", "socks5", "socks5h") or not p.hostname:
        return "proxy must be http://, https://, socks5:// or socks5h:// with a host"
    if p.scheme.startswith("socks"):
        try:
            import socksio  # noqa: F401
        except ImportError:
            return "SOCKS proxies need the optional 'socksio' package (pip install httpx[socks])"
    return None


def main(argv: Sequence[str] | None = None) -> int:
    from .core.engine import Scanner

    parser = build_parser()
    args = parser.parse_args(argv)
    out = _Out(sys.stdout, _use_color(sys.stdout, args.no_color))
    err = _Out(sys.stderr, _use_color(sys.stderr, args.no_color))

    if args.list_modules:
        list_modules(out)
        return EXIT_OK
    if not args.target:
        parser.print_usage(sys.stderr)
        err.print("error: a target is required (or use --list-modules)")
        return EXIT_ERROR

    try:
        target = Target.parse(args.target)
    except ValueError as e:
        err.print(f"error: invalid target: {safe_text(e)}")
        return EXIT_ERROR
    if target.homograph_warning:
        err.print(err.c(f"warning: {safe_text(target.unicode_host, 300)} ({target.host}) may be a look-alike "
                        f"(homograph) domain: {safe_text(target.homograph_warning, 300)}", "warn"))

    registry = load_all()
    try:
        modules = _parse_modules(args.modules, registry)
    except ValueError as e:
        err.print(f"error: {e}")
        return EXIT_ERROR

    kw: dict[str, Any] = {"authorized": args.authorized, "verify_tls": not args.insecure,
                          "use_third_party": not args.no_third_party, "trust_env": not args.no_env_proxy}
    for opt, field in (("timeout", "timeout"), ("module_timeout", "module_timeout"),
                       ("workers", "workers"), ("delay", "request_delay"), ("max_requests", "max_requests"),
                       ("retries", "retries"), ("scan_timeout", "scan_timeout")):
        val = getattr(args, opt)
        if val is not None:
            if (val != val or val < 0 or (opt in ("workers", "max_requests") and val < 1)
                    or (opt in ("timeout", "module_timeout", "scan_timeout") and val <= 0)
                    or (opt == "retries" and val > 10) or val == float("inf")):
                err.print(f"error: invalid value for --{opt.replace('_', '-')}: {val}")
                return EXIT_ERROR
            kw[field] = val
    if args.proxy:
        problem = _check_proxy(args.proxy)
        if problem:
            err.print(f"error: {problem}")
            return EXIT_ERROR
        kw["proxy"] = args.proxy
    if args.ports is not None:
        try:
            kw["port_spec"] = validate_port_spec(args.ports)
        except ValueError as e:
            err.print(f"error: --ports: {safe_text(e)}")
            return EXIT_ERROR
    if args.nmap_xml:
        if not os.path.isfile(args.nmap_xml):
            err.print(f"error: --nmap-xml: no such file: {safe_text(args.nmap_xml, 300)}")
            return EXIT_ERROR
        kw["nmap_xml"] = os.path.abspath(args.nmap_xml)
    if (args.ports is not None or args.nmap_xml) and not (args.profile == "active" and args.authorized):
        err.print(err.c("warning: --ports / --nmap-xml are used by the port_scan module, which runs only with "
                        "--profile active --authorized", "warn"))
    to_stdout = args.output == "-"
    if to_stdout and args.json:
        err.print("error: use either --json or '-o -', not both")
        return EXIT_ERROR
    config = ScanConfig.for_profile(args.profile, **kw)

    if args.profile == "active" and not args.authorized:
        err.print(err.c("warning: active profile without --authorized: active modules will be skipped. "
                        "Pass --authorized only if you have permission to test this target.", "warn"))
    elif args.authorized and args.profile == "active" and not args.quiet:
        err.print(err.c("notice: active modules enabled – make sure you are authorised to test this target.",
                        "warn"))
    if args.insecure and not args.quiet:
        err.print(err.c("warning: TLS certificate verification disabled", "warn"))

    def on_result(r: ModuleResult) -> None:
        if not args.quiet:
            err.print(_progress_line(err, r))

    def on_log(msg: str) -> None:
        if not args.quiet and not msg.startswith("["):
            err.print(err.c(safe_text(msg), "skip"))

    try:
        scanner = Scanner(target, config, modules=modules, on_log=on_log, on_result=on_result)
    except ValueError as e:
        err.print(f"error: {e}")
        return EXIT_ERROR

    result: dict[str, Any] = {}
    # An explicit "finished" event, not Thread.is_alive(): a Ctrl-C that interrupts Thread.join() can leave
    # the thread reported as dead while it is still running (seen on macOS CI), losing the partial report.
    finished = threading.Event()

    def _run() -> None:
        try:
            result["report"] = scanner.run()
        except BaseException as e:  # noqa: BLE001
            result["error"] = e
        finally:
            finished.set()

    worker = threading.Thread(target=_run, name="wcp-scan", daemon=True)
    cancelled = False
    try:
        worker.start()  # inside the try: a Ctrl-C right after start must still cancel cleanly
        while not finished.wait(0.2):
            pass
    except KeyboardInterrupt:
        cancelled = True
        err.print(err.c("\nCancelling scan… (press Ctrl-C again to abort immediately)", "warn"))
        scanner.cancel()
        try:
            while not finished.wait(0.2):
                pass
        except KeyboardInterrupt:
            err.print("Aborted.")
            return EXIT_CANCELLED

    if "error" in result or "report" not in result:
        err.print(f"error: scan failed: {safe_text(repr(result.get('error')))}")
        return EXIT_ERROR
    report: ScanReport = result["report"]

    machine_stdout = args.json or to_stdout
    if args.output and not to_stdout:
        fmt = output_format(args.output, args.format)
        try:
            write_atomic(args.output, render_report(report, fmt))
        except OSError as e:
            err.print(f"error: cannot write report: {safe_text(e)}")
            return EXIT_ERROR
        if not args.quiet:
            err.print(f"Report written to {safe_text(args.output, 500)} ({fmt})")
    elif to_stdout:
        fmt = args.format or "json"
        text = render_report(report, fmt)
        out.print(safe_json(text.rstrip("\n")) if fmt in ("json", "sarif") else text.rstrip("\n"))

    if args.json:
        from . import reports
        out.print(safe_json(reports.to_json(report)))

    if not args.quiet:
        print_summary(err if machine_stdout else out, report)

    return exit_code(report, fail_on=args.fail_on, fail_on_error=args.fail_on_error, cancelled=cancelled)


def exit_code(report: ScanReport, fail_on: str | None = None, fail_on_error: bool = False,
              cancelled: bool = False) -> int:
    """CI exit status: cancelled (130) > findings at/above fail_on (2) > incomplete scan (3) > ok (0)."""
    if cancelled:
        return EXIT_CANCELLED
    if fail_on:
        threshold = Severity.coerce(fail_on)
        if any(f.severity >= threshold for f in report.findings):
            return EXIT_FINDINGS
    if fail_on_error and any(r.error for r in report.results):
        return EXIT_INCOMPLETE
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
