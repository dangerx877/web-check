# WebCheck Pro – architecture contract (read before writing code)

Package: `python-gui/webcheck_pro/` (run everything from `python-gui/`). Python 3.11+.
Dependencies (already installed): PySide6, httpx, dnspython, cryptography, pytest. Don't add others.

## Core (DONE – do not modify without being asked; report needed changes instead)
- `core/models.py`  Severity(INFO..CRITICAL, .label, .color), Category.RECON/SECURITY,
  Intrusiveness(PASSIVE=0, SAFE=1, ACTIVE=2), Finding, ModuleResult, ScanReport(.findings,
  .severity_counts(), .score(), .grade(), .to_dict()).
- `core/target.py`  Target.parse(text) -> .url .scheme .host .port .is_ip .is_private .apex .origin
- `core/context.py` ScanConfig.for_profile("passive"|"standard"|"active", **kw); ScanContext with:
    ctx.target, ctx.config, ctx.log(msg), ctx.check_cancelled(),
    ctx.request(method, url, follow_redirects=True, headers=None, max_body=None, verify=None) -> Response
    ctx.get(url, **kw), ctx.main_page() (cached), ctx.url("/path") (absolute URL on target origin),
    ctx.dns(name, rtype) -> list[str] (cached; [] on NXDOMAIN/NoAnswer),
    ctx.memo(key, factory) (per-scan thread-safe cache), ctx.resolver (dnspython Resolver).
  Response: .url .status .headers(httpx.Headers) .text .content .elapsed_ms .history .cookies_raw .http_version
  Hardening built into ctx.request (do not bypass): body cap on DECODED bytes (own bounded gzip/deflate
  decoder; only `gzip, deflate` advertised), total wall-clock deadline per request incl. redirects
  (`ScanConfig.request_deadline`, default max(30, 3*timeout)), non-http(s) redirects refused, and a scope
  guard: hosts other than the target that resolve to private/loopback/link-local/reserved IPs are refused
  (`BlockedRequest`) unless `ScanConfig.allow_private_redirects` is True (default None = only when the target
  itself is private). Third-party API calls pass `verify=True` so `--insecure` never applies to them.
- `core/module.py`  BaseModule (name, label, category, level, description, third_party, order;
  run() -> dict; self.add(title, severity, description, evidence, recommendation, references); self.log()),
  `Skip` exception, `@register`, `load_all()`.
- `core/engine.py`  Scanner(target, config, modules=None, on_log, on_start, on_result).run() -> ScanReport; .cancel()
- Reference module: `modules/recon/http_info.py`.

## Module rules
1. One file per module in `modules/recon/` or `modules/security/`, decorated with `@register`, unique `name`.
2. ALL target HTTP goes through `ctx.request/get/main_page` (politeness, caps, cancellation). Third-party APIs
   may also use ctx.get (absolute URL). Set `third_party = True` on modules that call external services.
3. Set `level` honestly: PASSIVE = main page + DNS + third-party only; SAFE = a handful of extra benign
   GET/HEAD/OPTIONS requests; ACTIVE = port scans / many requests, and only for scans the user has
   authorised. TRACE, the open-redirect canary and the single guarded PUT probe of `http_methods` run only
   in authorised ACTIVE scans. The PUT probe targets a new random path with an empty body and an `If-Match`
   that can never match, so a standards-compliant server stores nothing; a server that ignores the
   precondition may create an empty file, which the finding tells the owner to remove. Never send DELETE,
   PATCH, WebDAV writes or PUT/POST with payloads, never brute-force credentials, never exploit.
4. Raise `Skip("reason")` when not applicable (e.g. IP target for DNS/WHOIS, http target for TLS checks).
   Targets may be `http://127.0.0.1:PORT` (tests) – handle gracefully.
5. Return JSON-serialisable data only (str/int/float/bool/None/list/dict).
6. Findings: concise title, correct severity, evidence (the actual header/value/URL), actionable recommendation,
   reference URLs (OWASP/MDN/CWE) where useful. Informational facts go into data, not findings, unless notable.
7. Treat all target content as hostile: no eval, no pickle, bounded regexes (avoid catastrophic backtracking),
   cap sizes and loop counts, never write target content to disk.
8. Network in this sandbox is restricted (no port 43, no crt.sh/archive.org, DNS may be intercepted). Code must
   fail cleanly (exception -> module error) and tests must use the local servers in `tests/vulnerable_server.py`
   (fixtures `vuln_url`, `hardened_url`, `soft404_url` in tests/conftest.py) or pure-function unit tests.
   Keep pure parsing/analysis logic in testable functions.

## Shared helpers between modules
- `modules/recon/subdomains.py` must expose `get_subdomains(ctx) -> list[str]` (uses ctx.memo("subdomains", ...)).
  The security module `subdomain_takeover` imports it.
- Put generic helpers used by several modules in `modules/_util.py` (owner: recon agent creates it; security
  agent may create `modules/security/_common.py` for its own helpers).

## Reports API (`reports/__init__.py`)
  export(report: ScanReport | dict, path: str, fmt: str)   # fmt: json | html | md
  render_html(report) -> str ; render_markdown(report) -> str ; to_json(report) -> str ; load_json(path) -> dict
  Functions accept a ScanReport or the dict from ScanReport.to_dict() (history reload uses dicts).

Research notes: see docs/RESEARCH.md.

## Platform foundation (WebCheck Pro 3)
Shared services (database, migrations, search, jobs, security, HTTP, connectors, privacy, ...) live in
`webcheck_pro/platform/`; see `docs/PLATFORM.md` for the API and `docs/PLATFORM_PLAN.md` for the rules.
