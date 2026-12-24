"""Exposed sensitive files (VCS metadata, env files, backups, keys, debug endpoints).

False-positive safeguards:

* mandatory per-path content signatures (magic bytes / structure, never just "status 200");
* the requested path (and its URL-/HTML-encoded forms) is removed from the body before a text signature
  is evaluated, so a soft-404 page that echoes "You requested /phpinfo.php" cannot match;
* calibration ("soft-404 baseline") with random paths: a generic file, a directory, and one random path
  per probed extension and per probed sub-directory (catch-all routers often answer per extension);
  a hit is discarded when the signature also fires on a baseline body (catch-all serving the same
  content everywhere) or the body is near-identical to a baseline;
* content-type sanity (an HTML page is rejected for non-HTML files) and redirects are negative.

Several paths and signatures were cross-checked against the ProjectDiscovery nuclei-templates
"http/exposures" and "http/misconfiguration" directories (MIT licence, (c) ProjectDiscovery, Inc.,
https://github.com/projectdiscovery/nuclei-templates); the signatures here are our own, stricter
re-implementations.
"""

from __future__ import annotations

import difflib
import html
import posixpath
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import parse_html, rand_token, redact, safe_request

MAX_BODY = 65536
C, H, M, L, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
WSTG_BACKUP = ("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
               "02-Configuration_and_Deployment_Management_Testing/"
               "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information")
CWE_538 = "https://cwe.mitre.org/data/definitions/538.html"
CWE_527 = "https://cwe.mitre.org/data/definitions/527.html"
CWE_200 = "https://cwe.mitre.org/data/definitions/200.html"

# Linear-time: horizontal whitespace only (\s would span lines -> catastrophic backtracking on hostile
# bodies) and a bounded variable name; the secret keyword is checked on the captured name.
SECRET_KEY_RE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Z0-9_]{1,128})[ \t]*=[ \t]*\S", re.M)
_SECRET_WORD_RE = re.compile(r"PASSWORD|PASSWD|SECRET|KEY|TOKEN|CREDENTIAL")
ENV_LINE_RE = re.compile(r"^(?:export\s+)?[A-Z_][A-Z0-9_]*=", re.M)


# ----------------------------------------------------------------------- signatures (pure) --
def sig_env(b: bytes, t: str):
    if len(ENV_LINE_RE.findall(t)) < 2 or "<html" in t[:500].lower():
        return None
    return C if has_secret_assignment(t) else H


def has_secret_assignment(t: str) -> bool:
    return any(_SECRET_WORD_RE.search(m.group(1)) for m in SECRET_KEY_RE.finditer(t[:MAX_BODY]))


def sig_regex(rx: str, flags=re.M, sev: Severity | None = None) -> Callable[[bytes, str], Severity | bool | None]:
    r = re.compile(rx, flags)
    return lambda b, t: (sev or True) if r.search(t[:MAX_BODY]) else None


def sig_magic(*magics: bytes):
    return lambda b, t: True if any(b.startswith(m) for m in magics) else None


def sig_all(*rxs: str, flags=re.M | re.I):
    rs = [re.compile(x, flags) for x in rxs]
    return lambda b, t: True if all(r.search(t[:MAX_BODY]) for r in rs) else None


def sig_git_head(b, t):
    return True if re.match(r"^(ref: refs/[\w./-]+|[0-9a-f]{40})\s*$", t.strip()[:200]) else None


_SQL_BANNER_RE = re.compile(r"-- MySQL dump|-- MariaDB dump|PostgreSQL database dump|-- phpMyAdmin SQL Dump|"
                            r"-- Dumping data for table|^PRAGMA foreign_keys|^BEGIN TRANSACTION;", re.I | re.M)
# statement at the start of a line (horizontal whitespace only: linear on hostile bodies)
_SQL_STMT_RE = re.compile(r"^[ \t]*(?:CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS|LOCK TABLES)[ \t`\"\[]",
                          re.I | re.M)


def sig_sql(b, t):
    """A dump banner, or SQL statements at line starts (prose that merely mentions INSERT INTO does not match)."""
    head = t[:MAX_BODY]
    if _SQL_BANNER_RE.search(head[:8192]):
        return True
    if re.search(r"<(?:html|body|p|div)\b", head[:2048], re.I):
        return None
    return True if _SQL_STMT_RE.search(head) else None


def sig_php_cfg(b, t):
    # PHP source: an opening tag, or WordPress-style define('DB_...') constants
    if "<?php" not in t[:4096] and not re.search(r"define\(\s*['\"]DB_", t[:MAX_BODY]):
        return None
    if re.search(r"(DB_PASSWORD|DB_NAME|\$db_?pass|password\s*=|'password'\s*=>)", t, re.I):
        return C if re.search(r"(DB_PASSWORD|password)", t, re.I) else H
    return None


def sig_admin(b, t):
    page = parse_html(t)
    return True if any(f.has_password for f in page.forms) else None


def sig_json_keys(*keys: str, sev=None):
    rs = [re.compile(r'"%s"\s*:' % re.escape(k)) for k in keys]

    def f(b, t):
        s = t.lstrip()
        if not s.startswith(("{", "[")):
            return None
        return (sev or True) if all(r.search(t) for r in rs) else None
    return f


def sig_vscode_sftp(b, t):
    if not t.lstrip().startswith("{") or '"host"' not in t:
        return None
    if '"password"' in t:
        return C
    return H if re.search(r'"(username|remotePath|privateKeyPath)"', t) else None


def sig_web_config(b, t):
    if "<configuration" not in t[:8192]:
        return None
    return H if re.search(r"(connectionString|password=|machineKey)", t, re.I) else M


def sig_sourcemap(b, t):
    """Source map v3 (https://sourcemaps.info/spec.html): JSON with "version": 3 and "mappings"."""
    s = t.lstrip()
    if s.startswith(")]}'"):          # optional XSSI prefix allowed by the spec
        s = s[4:].lstrip()
    if not s.startswith("{"):
        return None
    head = s[:MAX_BODY]
    if re.search(r'"version"\s*:\s*3\b', head) and '"mappings"' in head and \
            re.search(r'"(sources|sections)"\s*:', head):
        return M if '"sourcesContent"' in head else L
    return None


def sig_vim_swap(b, t):
    return True if b.startswith(b"b0VIM ") else None


def sig_rails_db(b, t):
    if not re.search(r"^[ \t]*adapter:[ \t]*\w", t, re.M):
        return None
    return C if re.search(r"^[ \t]*password:[ \t]*\S", t, re.M) else H


def sig_htaccess(b, t):
    return True if re.search(r"^[ \t]*(RewriteEngine|RewriteRule|AuthUserFile|AuthType|Require (all|valid-user)|"
                             r"Deny from|Allow from|Order (allow|deny)|<IfModule|php_value|Options [+-]?\w)",
                             t[:MAX_BODY], re.M | re.I) and "<html" not in t[:500].lower() else None


@dataclass(frozen=True)
class Probe:
    path: str
    title: str
    severity: Severity
    check: Callable[[bytes, str], object]   # returns None/False (negative), True (use default sev) or a Severity
    group: str = ""
    html_ok: bool = False                   # True if a genuine hit is an HTML page
    refs: tuple[str, ...] = (WSTG_BACKUP, CWE_538)


def build_probes(host: str) -> list[Probe]:
    host_name = re.sub(r"[^a-z0-9.-]", "", host.lower())[:60] or "site"
    P = Probe
    env = sig_env
    php_cfg = sig_php_cfg
    sql = sig_sql
    key = sig_all(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    archive = sig_magic(b"PK\x03\x04", b"\x1f\x8b", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c")
    log = sig_regex(r"(PHP (Fatal error|Warning|Notice|Parse error)|\[\w{3} \w{3} \d{1,2} [\d:.]+ \d{4}\]|"
                    r"^\[\d{2}-\w{3}-\d{4} [\d:]+|^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\S*\s.*"
                    r"(ERROR|WARN|INFO|DEBUG|Exception|Stack trace))")
    return [
        P("/.git/HEAD", "Git repository exposed", H, sig_git_head, "git"),
        P("/.git/config", "Git repository exposed", H, sig_all(r"^[ \t]*\[core\]"), "git"),
        P("/.svn/entries", "Subversion metadata exposed", H, sig_regex(r"\A(?:\d{1,2}\s*\Z|(?:8|9|10)\s*\n\s*\ndir\n)"), "svn"),
        P("/.svn/wc.db", "Subversion metadata exposed", H, sig_magic(b"SQLite format 3\x00"), "svn"),
        P("/.hg/requires", "Mercurial repository exposed", H,
          sig_regex(r"\A(?:(?:revlogv1|store|fncache|dotencode|generaldelta|sparserevlog|share-safe|"
                    r"revlog-compression-[\w-]+|persistent-nodemap|exp-[\w-]+)\s*\n?){1,20}\Z"), "hg"),
        P("/.bzr/branch-format", "Bazaar repository exposed", H, sig_regex(r"\ABazaar"), "bzr"),
        P("/.env", "Environment file exposed", H, env),
        P("/.env.local", "Environment file exposed", H, env),
        P("/.env.production", "Environment file exposed", H, env),
        P("/.env.backup", "Environment file exposed", H, env),
        P("/.env.bak", "Environment file exposed", H, env),
        P("/.env.dev", "Environment file exposed", H, env),
        P("/.env.development", "Environment file exposed", H, env),
        P("/.env.prod", "Environment file exposed", H, env),
        P("/.env.staging", "Environment file exposed", H, env),
        P("/.env.old", "Environment file exposed", H, env),
        P("/.DS_Store", "macOS .DS_Store file listing exposed", L, sig_magic(b"\x00\x00\x00\x01Bud1")),
        P("/CVS/Root", "CVS metadata exposed", M,
          sig_regex(r"\A(?::(?:pserver|ext|ssh|local|gserver|kserver):[^\n]{1,300}|/[\w./-]{1,300})\s*\Z"), "cvs"),
        P("/Thumbs.db", "Windows Thumbs.db file exposed", I, sig_magic(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
        P("/backup.zip", "Backup archive exposed", H, archive),
        P("/site.zip", "Backup archive exposed", H, archive),
        P("/www.zip", "Backup archive exposed", H, archive),
        P(f"/{host_name}.zip", "Backup archive exposed", H, archive),
        P("/backup.tar.gz", "Backup archive exposed", H, archive),
        P("/backup.tgz", "Backup archive exposed", H, archive),
        P("/site.tar.gz", "Backup archive exposed", H, archive),
        P("/backup.rar", "Backup archive exposed", H, archive),
        P("/backup.7z", "Backup archive exposed", H, archive),
        P("/backup.sql", "Database dump exposed", H, sql),
        P("/dump.sql", "Database dump exposed", H, sql),
        P("/database.sql", "Database dump exposed", H, sql),
        P("/db.sql", "Database dump exposed", H, sql),
        P(f"/{host_name}.sql", "Database dump exposed", H, sql),
        P("/wp-config.php.bak", "Configuration backup exposed", H, php_cfg),
        P("/wp-config.php~", "Configuration backup exposed", H, php_cfg),
        P("/wp-config.php.old", "Configuration backup exposed", H, php_cfg),
        P("/wp-config.php.save", "Configuration backup exposed", H, php_cfg),
        P("/config.php.bak", "Configuration backup exposed", H, php_cfg),
        P("/config.php~", "Configuration backup exposed", H, php_cfg),
        P("/configuration.php.bak", "Configuration backup exposed", H, php_cfg),
        P("/.wp-config.php.swp", "Editor swap file of a configuration file exposed", H, sig_vim_swap),
        P("/.config.php.swp", "Editor swap file of a configuration file exposed", H, sig_vim_swap),
        P("/.index.php.swp", "Editor swap file exposed", M, sig_vim_swap),
        P("/config/database.yml", "Rails database configuration exposed", H, sig_rails_db),
        P("/database.yml", "Rails database configuration exposed", H, sig_rails_db),
        P("/WEB-INF/web.xml", "Java WEB-INF/web.xml exposed", M, sig_all(r"<web-app[\s>]")),
        P("/.htaccess", "Apache .htaccess exposed", L, sig_htaccess),
        P("/web.config", "IIS web.config exposed", M, sig_web_config),
        P("/.vscode/sftp.json", "Editor SFTP credentials file exposed", H, sig_vscode_sftp),
        P("/sftp-config.json", "Editor SFTP credentials file exposed", H, sig_vscode_sftp),
        P("/.aws/credentials", "AWS credentials file exposed", C, sig_all(r"aws_access_key_id\s*=")),
        P("/.git-credentials", "Git credentials file exposed", C, sig_regex(r"^https?://[^:\s/]+:[^@\s]+@", re.M)),
        P("/id_rsa", "Private key exposed", C, key, "key"),
        P("/.ssh/id_rsa", "Private key exposed", C, key, "key"),
        P("/server.key", "Private key exposed", C, key, "key"),
        P("/privatekey.pem", "Private key exposed", C, key, "key"),
        P("/.htpasswd", "Password hash file (.htpasswd) exposed", H,
          sig_regex(r"^[\w.@-]{1,64}:(\$(apr1|2[aby]|1|5|6)\$|\{SHA\}|[./0-9A-Za-z]{13}$)", re.M)),
        P("/.npmrc", "npm credentials file exposed", H, sig_regex(r"_(authToken|auth|password)\s*=")),
        P("/.pypirc", "PyPI credentials file exposed", H, sig_all(r"^\[(distutils|pypi)\]", r"password\s*[=:]")),
        P("/docker-compose.yml", "docker-compose file exposed", L,
          lambda b, t: (M if re.search(r"(PASSWORD|SECRET)\w{0,64}[ \t]*[:=][ \t]*\S", t) else L)
          if re.search(r"^services:\s*$", t, re.M) else None),
        # Leading comment/blank lines, then FROM. Each line alternative is unambiguous, so this is linear
        # on hostile input (the old "(?:#.*\n|\s*\n)*" backtracked exponentially on runs of newlines).
        P("/Dockerfile", "Dockerfile exposed", L,
          sig_regex(r"\A(?:[ \t]*#[^\n]*\n|[ \t]*\r?\n)*[ \t]*FROM[ \t]+\S+", re.M)),
        P("/.idea/workspace.xml", "JetBrains project files exposed", L, sig_all(r"<project version=", r"<component")),
        P("/phpinfo.php", "phpinfo() page exposed", M, sig_all(r"PHP Version", r"phpinfo\(\)"), "phpinfo", True),
        P("/info.php", "phpinfo() page exposed", M, sig_all(r"PHP Version", r"phpinfo\(\)"), "phpinfo", True),
        P("/server-status", "Apache server-status exposed", M, sig_all(r"Apache Server Status for"), html_ok=True),
        P("/server-info", "Apache server-info exposed", M, sig_all(r"Apache Server Information"), html_ok=True),
        P("/elmah.axd", "ELMAH error log exposed", M, sig_all(r"Error Log for"), html_ok=True),
        P("/trace.axd", "ASP.NET trace viewer exposed", M, sig_all(r"Application Trace"), html_ok=True),
        P("/nginx_status", "nginx stub_status exposed", L,
          sig_all(r"\AActive connections:\s*\d+", r"server accepts handled requests")),
        P("/_profiler/empty/search/results?limit=10", "Symfony profiler exposed", H,
          sig_regex(r"Symfony Profiler|<title>Profiler</title>|sf-toolbar|Symfony-Debug-Toolbar"), "debug", True),
        P("/telescope/requests", "Laravel Telescope exposed", M,
          sig_all(r"<title>[^<]{0,100}Telescope[^<]{0,100}</title>"), "debug", True),
        P("/debug/pprof/", "Go pprof debug endpoint exposed", M,
          sig_all(r"Types of profiles available", r"goroutine"), "debug", True),
        P("/console", "Werkzeug interactive debugger console exposed", H,
          sig_all(r"Werkzeug", r"(__debugger__|Interactive Console)"), "debug", True),
        P("/rails/info/properties", "Rails info page exposed", M, sig_all(r"Rails version"), "debug", True),
        P("/actuator", "Spring Boot Actuator exposed", L, sig_json_keys("_links"), "actuator"),
        P("/actuator/env", "Spring Boot Actuator /env exposed", M,
          lambda b, t: True if re.search(r'"(propertySources|activeProfiles)"\s*:', t) else None, "actuator"),
        P("/actuator/health", "Spring Boot Actuator health endpoint", I,
          sig_regex(r'\A\s*\{\s*"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"'), "actuator"),
        P("/swagger.json", "API specification (Swagger/OpenAPI) exposed", L,
          lambda b, t: True if t.lstrip().startswith("{") and re.search(r'"(swagger|openapi)"\s*:\s*"\d', t) else None, "api"),
        P("/openapi.json", "API specification (Swagger/OpenAPI) exposed", L,
          lambda b, t: True if t.lstrip().startswith("{") and re.search(r'"(swagger|openapi)"\s*:\s*"\d', t) else None, "api"),
        P("/v2/api-docs", "API specification (Swagger/OpenAPI) exposed", L,
          lambda b, t: True if t.lstrip().startswith("{") and re.search(r'"(swagger|openapi)"\s*:\s*"\d', t) else None, "api"),
        P("/v3/api-docs", "API specification (Swagger/OpenAPI) exposed", L,
          lambda b, t: True if t.lstrip().startswith("{") and re.search(r'"(swagger|openapi)"\s*:\s*"\d', t) else None, "api"),
        P("/swagger-ui.html", "Swagger UI exposed", L,
          sig_regex(r"swagger-ui(?:-bundle|-standalone-preset)?\.(?:js|css)|SwaggerUIBundle|id=[\"']swagger-ui[\"']"),
          "api", True),
        P("/crossdomain.xml", "Permissive crossdomain.xml", L, sig_all(r"<cross-domain-policy", r'domain="\*"')),
        P("/clientaccesspolicy.xml", "Permissive clientaccesspolicy.xml", L, sig_all(r"<access-policy", r'uri="\*"')),
        P("/debug.log", "Log file exposed", M, log, "logs"),
        P("/error.log", "Log file exposed", M, log, "logs"),
        P("/wp-content/debug.log", "WordPress debug log exposed", M, log, "logs"),
        P("/storage/logs/laravel.log", "Laravel log exposed", M,
          sig_regex(r"^\[\d{4}-\d{2}-\d{2} [\d:]+\] \w+\.(ERROR|WARNING|INFO|DEBUG|CRITICAL|NOTICE)"), "logs"),
        P("/composer.json", "composer.json exposed (dependency list)", I, sig_json_keys("require")),
        P("/package.json", "package.json exposed (dependency list)", I,
          lambda b, t: True if t.lstrip().startswith("{") and re.search(r'"(dependencies|devDependencies|scripts)"\s*:', t) else None),
        P("/admin/", "Admin login page found", I, sig_admin, html_ok=True),
        P("/.well-known/openid-configuration", "OpenID Connect discovery document", I,
          sig_json_keys("issuer", "authorization_endpoint")),
    ]


# ----------------------------------------------------------------------- soft-404 (pure) --
@dataclass
class Baseline:
    status: int
    text: str
    length: int
    content: bytes = b""
    path: str = ""            # the random path that produced it (stripped from the body like probe paths)


def path_key(path: str) -> tuple[str, str]:
    """(directory, extension) of a probe path; used to pick per-extension / per-directory calibration paths."""
    p = urllib.parse.urlsplit(path).path or "/"
    d, name = posixpath.split(p)
    ext = ""
    if name and "." in name.lstrip("."):
        ext = "." + name.rsplit(".", 1)[1].lower()[:10]
    return (d if d != "/" else "/"), ext


def strip_reflection(text: str, path: str) -> str:
    """Remove the requested path in its raw, URL-encoded and HTML-escaped forms (soft-404 pages echo it)."""
    if not path or not text:
        return text
    forms = {path, urllib.parse.quote(path), urllib.parse.quote(path, safe=""), html.escape(path),
             html.escape(urllib.parse.quote(path))}
    name = posixpath.basename(urllib.parse.urlsplit(path).path)
    if len(name) >= 4:
        forms |= {name, urllib.parse.quote(name), html.escape(name)}
    for f in sorted(forms, key=len, reverse=True):
        if f:
            text = text.replace(f, " ")
    return text


def _similar(a: str, b: str) -> bool:
    a, b = a[:5000], b[:5000]
    if not a and not b:
        return True
    sm = difflib.SequenceMatcher(None, a, b)
    return sm.real_quick_ratio() > 0.9 and sm.quick_ratio() > 0.9 and sm.ratio() > 0.9


def looks_like_baseline(status: int, text: str, baselines: list[Baseline], path: str = "",
                        weak: bool = True) -> bool:
    """True if a response is indistinguishable from the random-path (soft-404) responses.

    Reflected paths are removed from both sides before comparing. ``weak`` signatures (HTML pages such
    as phpinfo or an admin login) also treat a near-equal length as a match; strong signatures (magic
    bytes, file structure) only near-identical content, so a tiny genuine file such as .git/HEAD is not
    discarded just because the soft-404 page happens to be about as short."""
    body = strip_reflection(text, path)
    for b in baselines:
        if b.status != status:
            continue
        btext = strip_reflection(b.text, b.path)
        if weak and b.length and abs(len(body) - len(btext)) <= max(16, len(btext) * 0.05):
            return True
        if _similar(btext, body):
            return True
    return False


def _fires(probe: Probe, content: bytes, text: str) -> object:
    try:
        return probe.check(content, strip_reflection(text, probe.path))
    except Exception:  # noqa: BLE001 - a signature must never crash the module
        return None


def evaluate(probe: Probe, status: int, ctype: str, content: bytes, text: str,
             baselines: list[Baseline]) -> Severity | None:
    """Pure decision function: returns the severity of a confirmed hit or None."""
    if status not in (200, 206):
        return None
    if not probe.html_ok and "text/html" in (ctype or "").lower():
        # some servers mislabel plain files; only accept if the body clearly is not HTML
        if re.search(r"<(html|body|head|!doctype)", text[:1024], re.I):
            return None
    res = _fires(probe, content, text)
    if not res:
        return None
    # catch-all: the same signature also matches what the server returns for a random path
    for b in baselines:
        twin = Probe(b.path, probe.title, probe.severity, probe.check)
        if b.status in (200, 206) and _fires(twin, b.content, b.text):
            return None
    if looks_like_baseline(status, text, baselines, probe.path, weak=probe.html_ok):
        return None
    return res if isinstance(res, Severity) else probe.severity


def calibration_paths(probes: list[Probe], limit: int = 18) -> list[str]:
    """Random paths for soft-404 calibration: generic file, directory and dot-file, then one per probed
    sub-directory (up to 6) and one per probed extension (most frequent first), capped at ``limit``."""
    out = [f"/wcp-{rand_token(12)}.txt", f"/wcp-{rand_token(12)}/", f"/.wcp-{rand_token(12)}"]
    exts: dict[str, int] = {}
    dirs: dict[str, int] = {}
    for p in probes:
        d, ext = path_key(p.path)
        if ext and ext != ".txt":
            exts[ext] = exts.get(ext, 0) + 1
        if d != "/":
            dirs[d] = dirs.get(d, 0) + 1
    for d in sorted((d for d in dirs if dirs[d] >= 2), key=lambda x: -dirs[x])[:6]:
        out.append(f"{d}/wcp-{rand_token(12)}")
    for ext in sorted(exts, key=lambda e: -exts[e]):
        out.append(f"/wcp-{rand_token(12)}{ext}")
    return out[:limit]


@register
class SensitiveFiles(BaseModule):
    name = "sensitive_files"
    label = "Sensitive Files"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Checks ~100 well-known paths (.git/.svn/.hg, .env, backups, swap files, keys, phpinfo, "
                   "debug endpoints, actuator, logs, API docs) with content signatures and per-extension "
                   "soft-404 calibration.")
    order = 50

    def run(self):
        ctx = self.ctx
        probes = build_probes(ctx.target.host)
        baselines = []
        for path in calibration_paths(probes):
            r = safe_request(ctx, "GET", ctx.url(path), follow_redirects=False, max_body=MAX_BODY)
            if r is not None:
                baselines.append(Baseline(r.status, r.text, len(r.text), r.content, path))
            elif not baselines:
                break       # first calibration request failed: the target is down, do not hammer it
        if not baselines:
            raise RuntimeError("target unreachable (baseline requests failed)")
        soft404 = any(b.status in (200, 206) for b in baselines)

        def check(p: Probe):
            resp = safe_request(ctx, "GET", ctx.url(p.path), follow_redirects=False, max_body=MAX_BODY)
            if resp is None:
                return p, None, None
            sev = evaluate(p, resp.status, resp.headers.get("content-type", ""), resp.content, resp.text, baselines)
            return p, resp, sev

        hits = []
        with ThreadPoolExecutor(6) as pool:
            for p, resp, sev in pool.map(check, probes):
                if sev is not None:
                    hits.append((p, resp, sev))

        groups: dict[str, list] = {}
        for p, resp, sev in hits:
            groups.setdefault(p.group or p.path, []).append((p, resp, sev))
        for items in groups.values():
            items.sort(key=lambda x: -int(x[2]))
            p, resp, sev = items[0]
            paths = [x[0].path for x in items]
            title = p.title + (f" ({paths[0].rsplit('/', 1)[0] or '/'}/)" if p.group == "git"
                               else f": {', '.join(paths)}")
            ev = "\n\n".join(f"GET {x[1].url} -> {x[1].status} ({x[1].headers.get('content-type', '?')}, "
                             f"{len(x[1].content)} bytes)\n{_snippet(x[1])}" for x in items[:3])
            self.add(title, sev,
                     f"{p.title} at {', '.join(paths)}. The content matched the expected file signature, so this "
                     "is very unlikely to be a false positive." + _impact(p),
                     evidence=ev,
                     recommendation=_recommend(p),
                     references=list(p.refs))
        return {
            "checked": len(probes),
            "soft_404": soft404,
            "baseline_status": [b.status for b in baselines],
            "calibration": [{"path": b.path, "status": b.status, "bytes": len(b.content)} for b in baselines],
            "found": [{"path": p.path, "title": p.title, "severity": s.name, "status": r.status,
                       "bytes": len(r.content)} for p, r, s in hits],
        }


def _snippet(resp) -> str:
    if resp.content[:4] in (b"PK\x03\x04",) or resp.content[:2] == b"\x1f\x8b" or b"\x00" in resp.content[:64]:
        return f"[binary, first bytes: {resp.content[:16].hex()}]"
    return redact(resp.text, 200)


def _impact(p: Probe) -> str:
    if p.group in ("git", "svn", "hg", "bzr"):
        return " Attackers can usually reconstruct the full source code and history, including committed secrets."
    if p.severity >= Severity.CRITICAL or "credentials" in p.title.lower() or "key" in p.title.lower():
        return " Exposed secrets must be considered compromised."
    return ""


def _recommend(p: Probe) -> str:
    if p.group in ("git", "svn", "hg", "bzr"):
        return ("Block access to VCS directories in the web server (e.g. nginx: location ~ /\\.(git|svn|hg) "
                "{ deny all; }), remove them from the web root and rotate any secrets in the history.")
    if p.severity >= Severity.HIGH:
        return "Remove the file from the web root, deny access to dotfiles/backups, and rotate any exposed secrets."
    if p.severity == Severity.INFO:
        return "Confirm this resource is intended to be public."
    return "Restrict access (authentication / IP allow-list) or disable the endpoint in production."
