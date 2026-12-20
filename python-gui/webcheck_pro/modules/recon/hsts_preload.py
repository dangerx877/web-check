"""HSTS header analysis and HSTS preload-list status (hstspreload.org)."""

from __future__ import annotations

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json

PRELOAD_MIN_AGE = 31_536_000
REFS = ["https://hstspreload.org/", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]


def parse_hsts(value: str | None) -> dict | None:
    if not value:
        return None
    out = {"raw": value[:500], "max_age": None, "include_subdomains": False, "preload": False, "valid": True}
    for part in value[:500].split(";"):
        k, _, v = part.strip().partition("=")
        k = k.strip().lower()
        if k == "max-age":
            v = v.strip().strip('"')
            if v.isdigit():
                out["max_age"] = int(v)
            else:
                out["valid"] = False
        elif k == "includesubdomains":
            out["include_subdomains"] = True
        elif k == "preload":
            out["preload"] = True
    if out["max_age"] is None:
        out["valid"] = False
    out["preload_eligible"] = bool(out["valid"] and (out["max_age"] or 0) >= PRELOAD_MIN_AGE
                                   and out["include_subdomains"] and out["preload"])
    return out


@register
class HstsPreload(BaseModule):
    name = "hsts_preload"
    label = "HSTS Preload"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Parses the Strict-Transport-Security header and checks the domain's HSTS preload-list status."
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
                hsts = parse_hsts(r.headers.get("strict-transport-security"))
        except Exception as e:  # noqa: BLE001
            self.log(f"main page unavailable: {e}")
        api_error, status = None, None
        try:
            data = fetch_json(self.ctx, f"https://hstspreload.org/api/v2/status?domain={apex}", tries=2)
            if isinstance(data, dict):
                status = {"status": data.get("status"), "domain": data.get("name") or apex,
                          "include_subdomains": data.get("include_subdomains"),
                          "bulk": data.get("bulk")}
        except Exception as e:  # noqa: BLE001
            api_error = str(e)[:200]
        if api_error and final_url is None:
            raise RuntimeError(f"hstspreload.org lookup failed ({api_error}) and the site is unreachable")

        preloaded = bool(status and status["status"] == "preloaded")
        if hsts and hsts["preload"] and not hsts["preload_eligible"] and not preloaded:
            missing = []
            if (hsts["max_age"] or 0) < PRELOAD_MIN_AGE:
                missing.append(f"max-age >= {PRELOAD_MIN_AGE}")
            if not hsts["include_subdomains"]:
                missing.append("includeSubDomains")
            self.add("HSTS preload directive does not meet preload requirements", Severity.LOW,
                     "The header asks for preloading but the preload list will reject it, so first visits "
                     "remain unprotected.", evidence=f"Strict-Transport-Security: {hsts['raw']}",
                     recommendation="Add: " + ", ".join(missing) + " (and redirect HTTP to HTTPS on the apex).",
                     references=REFS)
        return {
            "domain": apex,
            "final_url": final_url,
            "https": bool(final_url and final_url.startswith("https://")),
            "header": hsts,
            "preload_status": status,
            "preloaded": preloaded,
            "api_error": api_error,
        }
