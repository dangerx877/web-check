"""Input validation and limits for every query parameter the API accepts."""
from __future__ import annotations

import datetime as dt
import re
import unicodedata

from . import timeutil
from .errors import invalid

ID_RE = re.compile(r"^[A-Z]{4}:[A-Z0-9.\-]{1,12}$")
STORY_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
SOURCE_RE = re.compile(r"^[A-Za-z0-9 ._\-&']{1,64}$")
KINDS = {"company_announcement", "filing", "earnings", "economic_release", "world_event", "general"}
SESSIONS = {"pre", "regular", "post"}
ADJUSTMENTS = {"raw", "split"}


def instrument_id(v: str | None, name: str = "id") -> str:
    if not v or not ID_RE.match(v):
        raise invalid(f"'{name}' must look like XNAS:AAPL (MIC:SYMBOL, upper case).")
    return v


def id_list(v: str | None, max_ids: int, *, required: bool = True, name: str = "ids") -> list[str]:
    if v is None or v.strip() == "":
        if required:
            raise invalid(f"'{name}' is required.")
        return []
    if len(v) > max_ids * 18 + 10:
        raise invalid(f"'{name}' is too long.")
    parts = [p.strip() for p in v.split(",") if p.strip()]
    if len(parts) > max_ids:
        raise invalid(f"At most {max_ids} ids per request.")
    out: list[str] = []
    for p in parts:
        instrument_id(p, name)
        if p not in out:
            out.append(p)
    return out


def text_query(v: str | None, max_len: int, *, required: bool = False, name: str = "q") -> str | None:
    if v is None:
        if required:
            raise invalid(f"'{name}' is required.")
        return None
    if len(v) > max_len:
        raise invalid(f"'{name}' must be at most {max_len} characters.")
    v = unicodedata.normalize("NFKC", v)
    if any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co") for c in v):
        raise invalid(f"'{name}' contains control characters.")
    v = " ".join(v.split())
    if required and not v:
        raise invalid(f"'{name}' is required.")
    return v or None


def limit(v: int | None, default: int, cap: int) -> int:
    if v is None:
        return default
    if v < 1 or v > cap:
        raise invalid(f"'limit' must be between 1 and {cap}.")
    return v


def timestamp(v: str | None, name: str) -> dt.datetime | None:
    if v is None or v == "":
        return None
    try:
        return timeutil.parse(v)
    except (ValueError, TypeError):
        raise invalid(f"'{name}' must be an RFC 3339 timestamp with Z or an offset, or YYYY-MM-DD.") from None


def time_range(frm: str | None, to: str | None, *, max_days: float, required: bool = True,
               default_span: dt.timedelta | None = None, now: dt.datetime | None = None,
               too_long: str | None = None) -> tuple[dt.datetime, dt.datetime]:
    f = timestamp(frm, "from")
    t = timestamp(to, "to")
    now = now or timeutil.utcnow()
    if f is None or t is None:
        if required and default_span is None:
            raise invalid("'from' and 'to' are required.")
        span = default_span or dt.timedelta(days=1)
        if t is None:
            t = now + dt.timedelta(seconds=1) if f is None else f + span
        if f is None:
            f = t - span
    if t <= f:
        raise invalid("'to' must be after 'from'.")
    if t - f > dt.timedelta(days=max_days):
        raise invalid(too_long or f"The range may span at most {max_days:g} days.")
    lo = dt.datetime(1990, 1, 1, tzinfo=timeutil.UTC)
    if f < lo or t > now + dt.timedelta(days=400):
        raise invalid("The range is out of bounds.")
    return f, t


def csv_enum(v: str | None, allowed: set[str], name: str, default: list[str] | None = None) -> list[str]:
    if v is None or v.strip() == "":
        return list(default or [])
    if len(v) > 400:
        raise invalid(f"'{name}' is too long.")
    parts = [p.strip() for p in v.split(",") if p.strip()]
    bad = [p for p in parts if p not in allowed]
    if bad:
        raise invalid(f"'{name}' accepts only: {', '.join(sorted(allowed))}.")
    return list(dict.fromkeys(parts))


def sources(v: str | None) -> list[str]:
    if v is None or v.strip() == "":
        return []
    if len(v) > 400:
        raise invalid("'sources' is too long.")
    parts = [p.strip() for p in v.split(",") if p.strip()]
    if len(parts) > 20 or any(not SOURCE_RE.match(p) for p in parts):
        raise invalid("'sources' must be up to 20 publisher or provider names.")
    return parts


def relevance(v: float | None) -> float:
    if v is None:
        return 0.0
    if not (0.0 <= v <= 1.0):
        raise invalid("'min_relevance' must be between 0 and 1.")
    return v


def story_id(v: str) -> str:
    if not STORY_ID_RE.match(v or ""):
        raise invalid("Malformed story id.")
    return v
