"""Geographic helpers: haversine distance, bounding boxes, ISO 3166 country/subdivision normalisation.

The ISO tables come from the Debian *iso-codes* project (ISO 3166-1 + ISO 3166-2, LGPL-2.1; licence in
``data/ISO_CODES_LICENSE.txt``), vendored as a trimmed JSON (``data/iso3166.json``). They are reference
data only (no records are derived from them).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from .text import fold

EARTH_RADIUS_KM = 6371.0088
_DATA = Path(__file__).with_name("data") / "iso3166.json"


# ---------------------------------------------------------------- distance --
def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometres (mean Earth radius, IUGG)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


@dataclass(frozen=True)
class BBox:
    """``min_lat, min_lon, max_lat, max_lon``; ``min_lon > max_lon`` means it crosses the antimeridian."""
    min_lat: float
    min_lon: float
    max_lat: float
    max_lon: float

    def __post_init__(self) -> None:
        for v, lim, nm in ((self.min_lat, 90, "lat"), (self.max_lat, 90, "lat"),
                           (self.min_lon, 180, "lon"), (self.max_lon, 180, "lon")):
            if not -lim <= v <= lim:
                raise ValueError(f"{nm} {v} out of range")
        if self.min_lat > self.max_lat:
            raise ValueError("bbox min_lat > max_lat")

    def contains(self, lat: float, lon: float) -> bool:
        if not self.min_lat <= lat <= self.max_lat:
            return False
        if self.min_lon <= self.max_lon:
            return self.min_lon <= lon <= self.max_lon
        return lon >= self.min_lon or lon <= self.max_lon

    @classmethod
    def around(cls, lat: float, lon: float, radius_km: float) -> "BBox":
        """Bounding box enclosing a circle (pre-filter for radius queries)."""
        dlat = math.degrees(radius_km / EARTH_RADIUS_KM)
        if abs(lat) + dlat >= 90 or radius_km >= EARTH_RADIUS_KM * math.pi / 2:
            return cls(max(-90.0, lat - dlat), -180.0, min(90.0, lat + dlat), 180.0)
        dlon = math.degrees(radius_km / (EARTH_RADIUS_KM * math.cos(math.radians(lat))))
        lo, hi = lon - dlon, lon + dlon
        lo = lo + 360 if lo < -180 else lo
        hi = hi - 360 if hi > 180 else hi
        return cls(lat - dlat, lo, lat + dlat, hi)


_UNITS = {"km": 1.0, "m": 0.001, "mi": 1.609344, "nm": 1.852}


def parse_distance(text: str) -> float:
    """``"10km"``, ``"500m"``, ``"3mi"``, ``"2.5"`` (km) → kilometres."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(km|m|mi|nm)?\s*", text or "", re.I)
    if not m:
        raise ValueError(f"invalid distance {text!r} (use e.g. 10km, 500m, 3mi)")
    return float(m.group(1)) * _UNITS[(m.group(2) or "km").lower()]


def parse_point(text: str) -> tuple[float, float]:
    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*", text or "")
    if not m:
        raise ValueError(f"invalid coordinates {text!r} (use lat,lon)")
    lat, lon = float(m.group(1)), float(m.group(2))
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError(f"coordinates out of range: {text!r}")
    return lat, lon


def parse_near(text: str) -> tuple[float, float, float]:
    """``"lat,lon,10km"`` → (lat, lon, radius_km)."""
    parts = [p.strip() for p in (text or "").split(",")]
    if len(parts) != 3:
        raise ValueError("near: expects \"lat,lon,radius\" e.g. near:\"51.5,-0.12,10km\"")
    lat, lon = parse_point(f"{parts[0]},{parts[1]}")
    return lat, lon, parse_distance(parts[2])


def parse_bbox(text: str) -> BBox:
    """``"min_lat,min_lon,max_lat,max_lon"``."""
    parts = [p.strip() for p in (text or "").split(",")]
    if len(parts) != 4:
        raise ValueError("bbox: expects \"min_lat,min_lon,max_lat,max_lon\"")
    try:
        vals = [float(p) for p in parts]
    except ValueError as e:
        raise ValueError(f"invalid bbox {text!r}") from e
    return BBox(*vals)


# --------------------------------------------------------------- ISO tables --
@dataclass(frozen=True)
class Country:
    alpha_2: str
    alpha_3: str
    numeric: str
    name: str
    official_name: str = ""
    common_name: str = ""


@dataclass(frozen=True)
class Subdivision:
    code: str            # "US-CA"
    name: str
    type: str
    parent: str = ""

    @property
    def country(self) -> str:
        return self.code.split("-", 1)[0]

    @property
    def short(self) -> str:
        return self.code.split("-", 1)[1]


#: Frequently used names that are not in ISO 3166-1.
_COUNTRY_ALIASES = {
    "usa": "US", "us": "US", "u s a": "US", "united states of america": "US", "america": "US",
    "uk": "GB", "u k": "GB", "great britain": "GB", "britain": "GB", "england": "GB", "scotland": "GB",
    "wales": "GB", "northern ireland": "GB", "south korea": "KR", "korea": "KR", "north korea": "KP",
    "russia": "RU", "iran": "IR", "syria": "SY", "vietnam": "VN", "laos": "LA", "bolivia": "BO",
    "venezuela": "VE", "tanzania": "TZ", "moldova": "MD", "czech republic": "CZ", "czechia": "CZ",
    "holland": "NL", "the netherlands": "NL", "ivory coast": "CI", "cape verde": "CV", "swaziland": "SZ",
    "macedonia": "MK", "burma": "MM", "taiwan": "TW", "palestine": "PS", "vatican": "VA",
    "deutschland": "DE", "osterreich": "AT", "schweiz": "CH", "suisse": "CH", "espana": "ES",
    "brasil": "BR", "turkey": "TR", "turkiye": "TR", "uae": "AE", "micronesia": "FM", "brunei": "BN",
    "east timor": "TL", "kosovo": "XK",
}


def _key(s: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", fold(s or "")))


@lru_cache(maxsize=1)
def _tables() -> tuple[dict[str, Country], dict[str, str], dict[str, Subdivision], dict[tuple[str, str], str]]:
    data = json.loads(_DATA.read_text(encoding="utf-8"))
    by_a2: dict[str, Country] = {}
    lookup: dict[str, str] = {}
    for c in data["countries"]:
        co = Country(c["alpha_2"], c["alpha_3"], c.get("numeric", ""), c["name"], c.get("official_name", ""),
                     c.get("common_name", ""))
        by_a2[co.alpha_2] = co
        for v in (co.alpha_2, co.alpha_3, co.numeric, co.name, co.official_name, co.common_name):
            if v:
                lookup.setdefault(_key(v), co.alpha_2)
        # "Korea, Republic of" -> "republic of korea"; "Bolivia, Plurinational State of" -> "bolivia"
        if "," in co.name:
            head, tail = [p.strip() for p in co.name.split(",", 1)]
            lookup.setdefault(_key(f"{tail} {head}"), co.alpha_2)
            lookup.setdefault(_key(head), co.alpha_2)
    by_a2.setdefault("XK", Country("XK", "XKX", "", "Kosovo"))   # user-assigned code in common use
    for k, v in _COUNTRY_ALIASES.items():
        lookup.setdefault(_key(k), v)
    subs: dict[str, Subdivision] = {}
    sub_lookup: dict[tuple[str, str], str] = {}
    for row in data["subdivisions"]:
        sd = Subdivision(row[0], row[1], row[2], row[3] if len(row) > 3 else "")
        subs[sd.code] = sd
        cc = sd.country
        for v in (sd.code, sd.short, sd.name):
            sub_lookup.setdefault((cc, _key(v)), sd.code)
        # names with a bracketed alternative "Bayern (de)"/"Wien" etc.
        base = re.sub(r"\s*[\[(].*?[\])]\s*", " ", sd.name).strip()
        if base and base != sd.name:
            sub_lookup.setdefault((cc, _key(base)), sd.code)
    return by_a2, lookup, subs, sub_lookup


def countries() -> list[Country]:
    return sorted(_tables()[0].values(), key=lambda c: c.name)


def get_country(value: str | None) -> Country | None:
    """Look up a country by alpha-2, alpha-3, numeric code, ISO name, official/common name or a
    frequent alias (``UK``, ``USA``, ``Deutschland``…). Case/diacritics insensitive."""
    if not value:
        return None
    by_a2, lookup, _, _ = _tables()
    code = lookup.get(_key(str(value)))
    return by_a2.get(code) if code else None


def normalize_country(value: str | None) -> str | None:
    """→ ISO 3166-1 alpha-2 code or ``None``."""
    c = get_country(value)
    return c.alpha_2 if c else None


def subdivisions(country: str) -> list[Subdivision]:
    cc = normalize_country(country) or ""
    return sorted((s for s in _tables()[2].values() if s.country == cc), key=lambda s: s.code)


def get_subdivision(value: str | None, country: str | None = None) -> Subdivision | None:
    """Look up an ISO 3166-2 subdivision: ``"US-CA"``, ``("CA", country="US")``, ``("California",
    country="United States")``, ``("Bavaria"/"Bayern", "DE")``. Without a country only full codes
    (``"GB-ENG"``) resolve."""
    if not value:
        return None
    _, _, subs, sub_lookup = _tables()
    v = str(value).strip()
    if re.fullmatch(r"[A-Za-z]{2}-[A-Za-z0-9]{1,3}", v):
        sd = subs.get(v.upper())
        if sd:
            return sd
    cc = normalize_country(country) if country else None
    if not cc:
        return None
    code = sub_lookup.get((cc, _key(v)))
    if code is None:
        code = sub_lookup.get((cc, _key(_SUBDIVISION_ALIASES.get((cc, _key(v)), ""))))
    return subs.get(code) if code else None


#: Common English exonyms of subdivisions whose ISO name is in the local language.
_SUBDIVISION_ALIASES = {
    ("DE", "bavaria"): "BY", ("DE", "lower saxony"): "NI", ("DE", "north rhine westphalia"): "NW",
    ("DE", "rhineland palatinate"): "RP", ("DE", "saxony"): "SN", ("DE", "saxony anhalt"): "ST",
    ("DE", "thuringia"): "TH", ("DE", "hesse"): "HE", ("DE", "mecklenburg western pomerania"): "MV",
    ("GB", "england"): "ENG", ("GB", "scotland"): "SCT", ("GB", "wales"): "WLS",
    ("GB", "northern ireland"): "NIR", ("CA", "quebec"): "QC",
}


def normalize_subdivision(value: str | None, country: str | None = None) -> str | None:
    sd = get_subdivision(value, country)
    return sd.code if sd else None


# ----------------------------------------------------------- record access --
def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def record_point(fields: Mapping[str, Any]) -> tuple[float, float] | None:
    """Extract coordinates from a field dict: ``lat``/``lon``, ``latitude``/``longitude``, ``lng``,
    ``geo`` / ``location`` / ``coordinates`` as dict, ``"lat,lon"`` string or GeoJSON ``[lon, lat]``."""
    for la, lo in (("lat", "lon"), ("latitude", "longitude"), ("lat", "lng")):
        if la in fields and lo in fields:
            a, b = _num(fields[la]), _num(fields[lo])
            if a is not None and b is not None and -90 <= a <= 90 and -180 <= b <= 180:
                return a, b
    for k in ("geo", "location", "coordinates", "point"):
        v = fields.get(k)
        if isinstance(v, Mapping):
            p = record_point(v)
            if p:
                return p
            if v.get("type") == "Point" and isinstance(v.get("coordinates"), (list, tuple)):
                c = v["coordinates"]
                a, b = _num(c[1]) if len(c) > 1 else None, _num(c[0]) if c else None
                if a is not None and b is not None:
                    return a, b
        elif isinstance(v, str):
            try:
                return parse_point(v)
            except ValueError:
                pass
    return None


def record_country(fields: Mapping[str, Any]) -> str | None:
    for k in ("country", "country_code", "jurisdiction_country", "address_country"):
        v = fields.get(k)
        if v:
            cc = normalize_country(str(v))
            if cc:
                return cc
    addr = fields.get("address")
    if isinstance(addr, Mapping):
        return record_country(addr)
    j = fields.get("jurisdiction")
    if isinstance(j, str) and j:
        return normalize_country(j.split("-", 1)[0].split("_", 1)[0])
    return None


def record_subdivision(fields: Mapping[str, Any]) -> str | None:
    cc = record_country(fields)
    for k in ("state", "region", "province", "subdivision", "county", "state_code"):
        v = fields.get(k)
        if v:
            code = normalize_subdivision(str(v), cc)
            if code:
                return code
    addr = fields.get("address")
    if isinstance(addr, Mapping):
        return record_subdivision({**addr, "country": addr.get("country") or cc})
    return None


def record_city(fields: Mapping[str, Any]) -> str | None:
    for k in ("city", "locality", "town"):
        v = fields.get(k)
        if v:
            return _key(str(v))
    addr = fields.get("address")
    if isinstance(addr, Mapping):
        return record_city(addr)
    return None


def city_key(value: str) -> str:
    return _key(value)
