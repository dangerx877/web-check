"""IANA RDAP bootstrap registry for domain names (RFC 9224) – bundled snapshot with a refresh path.

The bootstrap file maps TLDs to the base URL of the authoritative registry RDAP server. Using it (instead
of only the rdap.org redirector) means queries go straight to the registry and keep working when rdap.org
is down or rate-limits.

Data: ``data/rdap_dns.json`` is a verbatim (re-serialised, compact) copy of
https://data.iana.org/rdap/dns.json (publication date inside the file). IANA publishes its protocol
registries under the Creative Commons CC0 1.0 public-domain dedication (joint IANA/IETF statement of
10 Nov 2021, https://www.iana.org/help/licensing-terms): no conditions, no attribution required. The snapshot was
taken from two independent GitHub mirrors of the IANA file that agreed entry for entry, because
data.iana.org is not reachable from the build sandbox; run the ``--update`` command below to replace it
with a copy fetched directly from IANA.

Refresh path, in order of preference:
1. ``python -m webcheck_pro.modules.recon._rdap_bootstrap --update [FILE]`` (maintainers: rewrites the
   bundled snapshot, or FILE, from data.iana.org after validating it).
2. At scan time, when the bundled snapshot is older than :data:`MAX_AGE_DAYS`, :func:`maybe_refresh` fetches
   the live file once per process (through ``ctx`` so the scope/TLS rules apply) and keeps it in memory,
   and caches it in the user cache directory (``AppPaths.cache_dir``) when that is available.
A broken or unreachable live file never replaces the snapshot.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import threading
from pathlib import Path
from typing import Any

IANA_URL = "https://data.iana.org/rdap/dns.json"
BUNDLED = Path(__file__).with_name("data") / "rdap_dns.json"
CACHE_NAME = "rdap_dns.json"
MAX_AGE_DAYS = 120
MAX_BYTES = 2_000_000

_lock = threading.Lock()
_state: dict[str, Any] = {"data": None, "source": "", "refresh_tried": False}


def validate(data: Any) -> dict:
    """Return the bootstrap dict if it has the RFC 9224 shape, else raise ValueError."""
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise ValueError("not an RDAP bootstrap file")
    good = 0
    for svc in data["services"][:5000]:
        if (isinstance(svc, list) and len(svc) >= 2 and isinstance(svc[0], list) and isinstance(svc[1], list)
                and all(isinstance(x, str) for x in svc[0] + svc[1])):
            good += 1
    if good < 100:          # the real file has hundreds of services; anything tiny is suspicious
        raise ValueError(f"bootstrap file has only {good} valid services")
    return data


def build_index(data: dict) -> dict[str, list[str]]:
    """TLD (lower-case, IDNA A-label) -> list of base URLs, https first (RFC 9224 section 3)."""
    idx: dict[str, list[str]] = {}
    for svc in data.get("services", [])[:5000]:
        try:
            tlds, urls = svc[0], svc[1]
        except (IndexError, TypeError, KeyError):
            continue
        clean = [u.strip() for u in urls if isinstance(u, str) and u.lower().startswith(("https://", "http://"))]
        clean.sort(key=lambda u: not u.lower().startswith("https://"))
        if not clean:
            continue
        for t in tlds:
            if isinstance(t, str) and t:
                idx[t.lower().strip(".")] = [u if u.endswith("/") else u + "/" for u in clean[:5]]
    return idx


def publication(data: dict | None) -> dt.datetime | None:
    try:
        s = str((data or {}).get("publication", "")).replace("Z", "+00:00")
        d = dt.datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except (ValueError, TypeError):
        return None


def _read(path: Path) -> dict | None:
    try:
        if path.is_file() and path.stat().st_size <= MAX_BYTES:
            return validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, RecursionError):
        pass
    return None


def _cache_path() -> Path | None:
    try:
        from webcheck_pro.platform.paths import AppPaths
        return Path(AppPaths.default().cache_dir) / CACHE_NAME
    except Exception:  # noqa: BLE001 - platformdirs missing, read-only home, ...
        return None


def _newest(*cands: tuple[dict | None, str]) -> tuple[dict | None, str]:
    best: tuple[dict | None, str] = (None, "")
    for data, src in cands:
        if data is None:
            continue
        if best[0] is None or (publication(data) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)) > \
                (publication(best[0]) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)):
            best = (data, src)
    return best


def load() -> tuple[dict, str]:
    """The newest valid bootstrap data available offline: (data, source description)."""
    with _lock:
        if _state["data"] is None:
            cp = _cache_path()
            data, src = _newest((_read(BUNDLED), "bundled snapshot"),
                                (_read(cp) if cp else None, "user cache"))
            _state["data"], _state["source"] = (data or {"services": []}), (src or "none")
        return _state["data"], _state["source"]


def set_data(data: dict, source: str) -> None:
    with _lock:
        _state["data"], _state["source"] = validate(data), source


def reset() -> None:
    """Forget the in-memory copy (tests)."""
    with _lock:
        _state.update(data=None, source="", refresh_tried=False)


def is_stale(data: dict, now: dt.datetime | None = None, max_age_days: int = MAX_AGE_DAYS) -> bool:
    pub = publication(data)
    now = now or dt.datetime.now(dt.timezone.utc)
    return pub is None or (now - pub).days > max_age_days


def maybe_refresh(ctx, now: dt.datetime | None = None) -> str:
    """Refresh from IANA once per process when the offline copy is stale. Returns a short status string."""
    data, _src = load()
    if not is_stale(data, now):
        return "fresh"
    with _lock:
        if _state["refresh_tried"]:
            return "stale (refresh already attempted)"
        _state["refresh_tried"] = True
    try:
        r = ctx.get(IANA_URL, headers={"Accept": "application/json"}, max_body=MAX_BYTES, verify=True)
        if r.status != 200:
            return f"stale (IANA HTTP {r.status})"
        live = validate(json.loads(r.text))
    except Exception as e:  # noqa: BLE001
        return f"stale (refresh failed: {type(e).__name__})"
    if (publication(live) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)) <= \
            (publication(data) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)):
        return "stale (IANA file not newer)"
    set_data(live, "IANA (live)")
    cp = _cache_path()
    if cp:
        try:
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps(live, separators=(",", ":")), encoding="utf-8", newline="\n")
        except OSError:
            pass
    return "refreshed"


def base_urls(domain: str, data: dict | None = None) -> list[str]:
    """RDAP base URLs for a domain: longest matching label suffix (RFC 9224 section 4)."""
    data = data if data is not None else load()[0]
    idx = build_index(data)
    labels = domain.lower().strip(".").split(".")
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in idx:
            return idx[cand]
    return []


def update_file(path: Path = BUNDLED, timeout: float = 30.0) -> str:
    """Maintainer helper: download the live file from IANA, validate it and write it to ``path``."""
    import httpx
    r = httpx.get(IANA_URL, timeout=timeout, follow_redirects=True, headers={"Accept": "application/json"})
    r.raise_for_status()
    if len(r.content) > MAX_BYTES:
        raise ValueError("bootstrap file unexpectedly large")
    data = validate(r.json())
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8", newline="\n")
    return str(data.get("publication", "?"))


if __name__ == "__main__":  # pragma: no cover - maintainer tool
    if len(sys.argv) >= 2 and sys.argv[1] == "--update":
        target = Path(sys.argv[2]) if len(sys.argv) > 2 else BUNDLED
        print(f"updated {target} (publication {update_file(target)})")
    else:
        d, s = load()
        print(f"{s}: publication {d.get('publication')}, {len(build_index(d))} TLDs")
