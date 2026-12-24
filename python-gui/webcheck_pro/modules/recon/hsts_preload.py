"""HSTS header analysis and HSTS preload-list status/eligibility (hstspreload.org).

Header parsing follows RFC 6797 section 6.1 and the checks of Chromium's preload tooling
(github.com/chromium/hstspreload, BSD-3-Clause; issue codes below reuse its identifiers so results can be
compared with hstspreload.org). The rules are re-implemented, no code is copied:

* only the first Strict-Transport-Security header counts (RFC 6797 8.1);
* each directive may appear once; a repeated directive makes the header invalid for browsers;
* ``max-age`` is required and must be ASCII digits (a quoted value is allowed by RFC 6797);
* preload eligibility: ``max-age >= 31536000``, ``includeSubDomains`` and ``preload`` on the response for
  ``https://<registrable domain>/`` itself — if that response redirects, the redirect must carry the
  header — and ``http://<registrable domain>/`` must redirect to HTTPS on the same host first.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json

PRELOAD_MIN_AGE = 31_536_000            # 1 year (hstspreload "Bulk1Year" policy)
TEN_YEARS = 10 * PRELOAD_MIN_AGE
MAX_HEADER = 1024
_DIGITS = re.compile(r"[0-9]{1,20}")
REFS = ["https://hstspreload.org/", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        "https://datatracker.ietf.org/doc/html/rfc6797"]
STATUS_VALUES = ("unknown", "pending", "preloaded", "rejected", "removed", "pending-removal",
                 "pending-automated-removal")


def _issue(kind: str, code: str, text: str) -> dict[str, str]:
    return {"level": kind, "code": code, "message": text}


def parse_hsts(value: str | None, header_count: int | None = None) -> dict | None:
    """Parse a Strict-Transport-Security value. ``header_count`` > 1 (or a comma-joined value) means several
    headers were sent; only the first one is used, as browsers do."""
    if value is None:
        return None
    raw = value[:MAX_HEADER]
    issues: list[dict[str, str]] = []
    if (header_count or 0) > 1 or "," in raw:
        issues.append(_issue("warning", "header.multiple", "Several Strict-Transport-Security headers were sent; "
                                                           "browsers only use the first one."))
        raw = raw.split(",", 1)[0]
    out: dict[str, Any] = {"raw": value[:500], "max_age": None, "include_subdomains": False, "preload": False,
                           "valid": True, "issues": issues}
    if not raw.strip():
        issues.append(_issue("error", "header.parse.empty", "The HSTS header is empty."))
        out["valid"] = False
    seen: set[str] = set()
    for part in raw.split(";"):
        token = part.strip()
        if not token:
            if raw.strip():
                issues.append(_issue("warning", "header.parse.empty_directive", "Empty directive or extra semicolon."))
            continue
        name, eq, val = token.partition("=")
        name = name.strip().lower()
        if name in seen:
            issues.append(_issue("error", f"header.parse.repeated.{name.replace('-', '_')}",
                                 f"Repeated directive `{name}`: browsers ignore the whole header (RFC 6797 6.1)."))
            out["valid"] = False
            continue
        seen.add(name)
        if name == "max-age":
            v = val.strip()
            if len(v) >= 2 and v[0] == v[-1] == '"':
                v = v[1:-1]
                issues.append(_issue("warning", "header.parse.max_age.quoted",
                                     "Quoted max-age value (valid per RFC 6797 but rejected by hstspreload.org)."))
            if not eq or not v:
                issues.append(_issue("error", "header.parse.invalid.max_age.no_value", "max-age has no value."))
                out["valid"] = False
            elif not _DIGITS.fullmatch(v):
                issues.append(_issue("error", "header.parse.max_age.non_digit_characters",
                                     f"max-age value is not a number: `{v[:40]}`."))
                out["valid"] = False
            else:
                out["max_age"] = int(v)
                if len(v) > 1 and v[0] == "0":
                    issues.append(_issue("warning", "header.parse.max_age.leading_zero", "max-age has a leading 0."))
        elif name == "includesubdomains":
            out["include_subdomains"] = True
            if eq:
                issues.append(_issue("warning", "header.parse.invalid.include_sub_domains",
                                     "includeSubDomains must not have a value."))
        elif name == "preload":
            out["preload"] = True
            if eq:
                issues.append(_issue("warning", "header.parse.invalid.preload", "preload must not have a value."))
        else:
            issues.append(_issue("warning", "header.parse.unknown_directive", f"Unknown directive `{name[:40]}`."))
    if out["max_age"] is None and out["valid"]:
        issues.append(_issue("error", "header.preloadable.max_age.missing", "No max-age directive."))
        out["valid"] = False
    if out["valid"] and out["max_age"] == 0:
        issues.append(_issue("warning", "header.max_age.zero", "max-age=0 tells browsers to forget the HSTS policy."))
    out["preload_eligible"] = bool(out["valid"] and (out["max_age"] or 0) >= PRELOAD_MIN_AGE
                                   and out["include_subdomains"] and out["preload"])
    return out


def preload_requirements(hsts: dict | None) -> list[str]:
    """Missing header requirements for preloading (empty list = header is eligible)."""
    if not hsts:
        return ["a Strict-Transport-Security header"]
    missing = []
    if not hsts["valid"]:
        missing.append("a valid header (" + "; ".join(i["message"] for i in hsts["issues"] if i["level"] == "error")
                       + ")")
    if (hsts["max_age"] or 0) < PRELOAD_MIN_AGE:
        missing.append(f"max-age >= {PRELOAD_MIN_AGE}")
    if not hsts["include_subdomains"]:
        missing.append("includeSubDomains")
    if not hsts["preload"]:
        missing.append("preload")
    return missing


def _host(url: str | None) -> str:
    try:
        return (urllib.parse.urlsplit(url or "").hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def check_http_redirect(location: str | None, status: int | None, apex: str) -> str | None:
    """Return a problem description for the first response of ``http://apex/`` (None = fine)."""
    if status is None:
        return None
    if status not in (301, 302, 303, 307, 308) or not location:
        return f"http://{apex}/ does not redirect to HTTPS"
    if not location.lower().startswith("https://"):
        return f"http://{apex}/ redirects to a non-HTTPS URL first ({location[:120]})"
    if _host(location) != apex:
        return f"http://{apex}/ must redirect to https://{apex}/ before any other host ({location[:120]})"
    return None


@register
class HstsPreload(BaseModule):
    name = "hsts_preload"
    label = "HSTS Preload"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Parses the Strict-Transport-Security header, checks the registrable domain against the "
                   "hstspreload.org requirements and looks up its preload-list status.")
    third_party = True
    order = 50

    def run(self):
        t = self.ctx.target
        if t.is_ip or t.is_private or "." not in t.host:
            raise Skip("HSTS preloading applies to public domain names only")
        apex = t.apex
        hsts, final_url = None, None
        try:
            r = self.ctx.main_page()
            final_url = r.url
            if r.url.startswith("https://"):
                hsts = parse_hsts(r.headers.get("strict-transport-security"),
                                  len(r.headers.get_list("strict-transport-security")))
        except Exception as e:  # noqa: BLE001
            self.log(f"main page unavailable: {e}")

        apex_check = self._apex_check(apex, hsts if _host(final_url) == apex else None)

        api_error, status = None, None
        try:
            data = fetch_json(self.ctx, f"https://hstspreload.org/api/v2/status?domain={urllib.parse.quote(apex)}",
                              tries=2)
            if isinstance(data, dict):
                st = data.get("status")
                status = {"status": st if st in STATUS_VALUES else "unknown",
                          "domain": str(data.get("name") or apex)[:253],
                          "message": str(data.get("message") or "")[:500] or None}
                if isinstance(data.get("bulk"), bool):
                    status["bulk"] = data["bulk"]
        except Exception as e:  # noqa: BLE001
            api_error = str(e)[:200]
        if api_error and final_url is None and apex_check.get("error"):
            raise RuntimeError(f"hstspreload.org lookup failed ({api_error}) and the site is unreachable")

        st = (status or {}).get("status")
        preloaded = st == "preloaded"
        self._findings(apex, hsts, apex_check, st, status)
        return {
            "domain": apex,
            "final_url": final_url,
            "https": bool(final_url and final_url.startswith("https://")),
            "header": hsts,
            "apex": apex_check,
            "preload_eligible": apex_check.get("eligible"),
            "preload_status": status,
            "preloaded": preloaded,
            "api_error": api_error,
            "note": "The status API reports the registrable domain only; subdomains are covered when it is "
                    "preloaded with includeSubDomains (not exposed by the API).",
        }

    def _apex_check(self, apex: str, known: dict | None) -> dict[str, Any]:
        """Check https://apex/ (no redirects followed: a redirect must carry the header itself) and the first
        hop of http://apex/. Uses the scan's HTTP client, so the scope/SSRF guard applies."""
        out: dict[str, Any] = {"url": f"https://{apex}/", "header": None, "status": None, "error": None,
                               "http_redirect_problem": None}
        try:
            r = self.ctx.get(f"https://{apex}/", follow_redirects=False, max_body=65_536)
            out["status"] = r.status
            out["header"] = parse_hsts(r.headers.get("strict-transport-security"),
                                       len(r.headers.get_list("strict-transport-security")))
        except Exception as e:  # noqa: BLE001
            out["error"] = f"{type(e).__name__}: {e}"[:200]
            out["header"] = known
        try:
            h = self.ctx.get(f"http://{apex}/", follow_redirects=False, max_body=16_384)
            out["http_status"] = h.status
            out["http_redirect_problem"] = check_http_redirect(h.headers.get("location"), h.status, apex)
            if h.headers.get("strict-transport-security"):
                out["http_header_ignored"] = True      # HSTS over plain HTTP is ignored (RFC 6797 8.1)
        except Exception as e:  # noqa: BLE001
            out["http_error"] = f"{type(e).__name__}: {e}"[:200]   # port 80 closed is fine for preloading
        out["missing"] = preload_requirements(out["header"]) if out["error"] is None or out["header"] else None
        out["eligible"] = (None if out["missing"] is None
                           else not out["missing"] and not out["http_redirect_problem"])
        return out

    def _findings(self, apex, hsts, apex_check, st, status):
        missing = apex_check.get("missing")
        problems = list(missing or [])
        if apex_check.get("http_redirect_problem"):
            problems.append(apex_check["http_redirect_problem"])
        header = apex_check.get("header")
        evidence = f"https://{apex}/ (HTTP {apex_check.get('status')}): Strict-Transport-Security: " + (
            header["raw"] if header else "(missing)")
        manual_entry = st == "preloaded" and (status or {}).get("bulk") is False
        if st in ("preloaded", "pending") and missing is not None and problems and not manual_entry:
            self.add("Preloaded domain no longer meets HSTS preload requirements"
                     if st == "preloaded" else "Pending HSTS preload submission does not meet requirements",
                     Severity.INFO if st == "preloaded" else Severity.LOW,
                     "Entries submitted through hstspreload.org that stop meeting the requirements can be removed "
                     "from the preload list, which silently drops first-visit HTTPS protection for the domain and "
                     "its subdomains (entries added manually by browser vendors are not subject to this).",
                     evidence=evidence + "; missing: " + ", ".join(problems),
                     recommendation="Restore: " + ", ".join(problems) + ".", references=REFS)
        elif st == "pending-automated-removal":
            self.add("Domain is scheduled for automated removal from the HSTS preload list", Severity.LOW,
                     "hstspreload.org flagged the domain because it no longer meets the requirements.",
                     evidence=f"status: {st}; {evidence}",
                     recommendation="Serve a preload-eligible header on https://" + apex + "/ again.",
                     references=REFS)
        elif header and header.get("preload") and missing and st not in ("preloaded", "pending"):
            self.add("HSTS preload directive does not meet preload requirements", Severity.LOW,
                     "The header asks for preloading but the preload list will reject it, so first visits "
                     "remain unprotected.", evidence=evidence,
                     recommendation="Add: " + ", ".join(problems) + ".", references=REFS)
        if hsts and not hsts["valid"] and any(i["code"].startswith("header.parse.repeated") for i in hsts["issues"]):
            self.add("Strict-Transport-Security header is ignored by browsers (repeated directive)", Severity.LOW,
                     "RFC 6797 requires each directive to appear once; browsers discard the whole header otherwise, "
                     "so HSTS is not in effect.", evidence=f"Strict-Transport-Security: {hsts['raw']}",
                     recommendation="Send a single header with each directive once, e.g. "
                                    "max-age=63072000; includeSubDomains; preload.", references=REFS)
        if status and status.get("message") and st in ("rejected", "removed", "pending-removal"):
            self.add(f"HSTS preload status: {st}", Severity.INFO, "Message from the preload list maintainers.",
                     evidence=status["message"], recommendation="See hstspreload.org for details.", references=REFS)
