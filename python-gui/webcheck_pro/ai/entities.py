"""Entity extraction: deterministic rules baseline + optional LLM extraction, merged with confidence.

People policy (PLATFORM_PLAN rule 5): a person is only extracted as ``person_role`` when the name
appears together with an organisational role (e.g. "Jane Doe, Chief Executive Officer of Acme Corp"),
and is flagged ``personal_data``. Personal e-mail addresses are never extracted – only role/organisational
mailboxes (info@, security@, press@...).
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

# All regexes: bounded quantifiers, no nested unbounded repetition (ReDoS-safe).
RX_CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
RX_CWE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)
RX_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
RX_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%\w{1,15})?(?![\w:])")
RX_URL = re.compile(r"\bhttps?://[^\s<>\"'()\[\]]{1,2000}", re.IGNORECASE)
RX_EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?![\w-])")
RX_DOMAIN = re.compile(r"(?<![\w@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24})(?![\w-])")
_LEGAL = (r"Inc\.?|Incorporated|LLC|L\.L\.C\.|Ltd\.?|Limited|GmbH|AG|S\.A\.|SA|PLC|plc|Corp\.?|Corporation|"
          r"Co\.|Company|B\.V\.|BV|N\.V\.|NV|S\.p\.A\.|SpA|SAS|SARL|S\.à r\.l\.|Pty Ltd|Pty\.? Ltd\.?|LLP|LP|KG|"
          r"GmbH & Co\. KG|Oy|AB|ASA|AS|K\.K\.|Group|Holdings")
_NOSUF = r"(?!(?:Inc|Incorporated|LLC|Ltd|Limited|GmbH|AG|PLC|plc|Corp|Corporation|Company|Group|Holdings|LLP)\b)"
_OTOK = r"(?:" + _NOSUF + r"[A-Z][A-Za-z0-9&'\-]{0,40}|&|and|of|de|du|van|der)"
RX_ORG = re.compile(r"\b(" + _OTOK + r"(?:[ ]" + _OTOK + r"){0,5}),?[ ](" + _LEGAL + r")(?![A-Za-z])")
_CUR = r"(?:USD|EUR|GBP|CHF|JPY|CAD|AUD|US\$|\$|€|£|¥)"
_MAG = r"(?:[ ]?(?:million|billion|trillion|thousand|mn|bn|m|k)\b)?"
RX_MONEY = re.compile(r"(?<![\w$€£¥])" + _CUR + r"[ ]?\d{1,3}(?:[,. ]\d{3}){0,5}(?:[.,]\d{1,2})?" + _MAG
                      + r"|\b\d{1,3}(?:[,. ]\d{3}){0,5}(?:[.,]\d{1,2})?" + _MAG + r"[ ]?(?:USD|EUR|GBP|CHF|JPY|CAD|AUD)\b")
_MONTHS = "January|February|March|April|May|June|July|August|September|October|November|December|" \
          "Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec"
RX_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}[ ](?:" + _MONTHS + r")\.?[ ]\d{4}\b|\b(?:" + _MONTHS
                     + r")\.?[ ]\d{1,2}(?:st|nd|rd|th)?,?[ ]\d{4}\b")
_ROLES = (r"Chief [A-Z][a-z]{2,20}(?: [A-Z][a-z]{2,20}){0,2} Officer|CEO|CTO|CFO|COO|CISO|CIO|CSO|CMO|"
          r"Founder|Co-[Ff]ounder|President|Vice President|VP(?: of [A-Z][a-z]{2,20}){0,1}|Chair(?:man|woman|person)?|"
          r"Director|Managing Director|Executive Director|Non-Executive Director|General Counsel|Secretary|"
          r"Company Secretary|Treasurer|Partner|Managing Partner|Head of [A-Z][A-Za-z]{2,20}|"
          r"Professor|Principal Investigator|Dean")
_NAME = r"([A-Z][a-z]{1,20}(?:[ \-][A-Z][a-z]{1,20}|[ ][A-Z]\.){0,2}[ ][A-Z][a-z]{1,25}(?:-[A-Z][a-z]{1,25})?)"
RX_PERSON_A = re.compile(_NAME + r",?[ ](?:the[ ])?(?:" + r"(" + _ROLES + r"))(?:[ ](?:of|at)[ ]([A-Z][\w&.\- ]{1,80}))?")
RX_PERSON_B = re.compile(r"(?:(" + _ROLES + r"))(?:[ ](?:of|at)[ ][A-Z][\w&.\-]{1,40}(?:[ ][A-Z][\w&.\-]{1,40}){0,3})?,?[ ]" + _NAME)

ROLE_MAILBOXES = frozenset("""info contact contacts sales support security press media pr admin hello office
enquiries enquiry inquiries abuse privacy legal hr careers jobs noc webmaster postmaster billing accounts help
helpdesk service customerservice marketing partners investor investors ir compliance dpo gdpr psirt cert csirt
vulnerability disclosure team mail general reception orders""".split())
FILE_TLDS = frozenset("""png jpg jpeg gif svg webp ico bmp tif tiff html htm php asp aspx jsp js mjs css json xml txt
pdf doc docx xls xlsx ppt pptx csv zip gz tgz tar rar exe dll so py rb pl sh md yml yaml toml ini cfg log bak tmp
mp3 mp4 avi mov wav ogg woff woff2 ttf eot map lock""".split())

ENTITY_TYPES = ("organization", "domain", "url", "ip", "cve", "cwe", "email", "money", "date", "person_role",
                "product", "location")
BASE_CONFIDENCE = {"cve": 0.99, "cwe": 0.98, "ip": 0.97, "url": 0.97, "email": 0.95, "domain": 0.85,
                   "organization": 0.75, "money": 0.85, "date": 0.85, "person_role": 0.6}


@dataclass
class Entity:
    type: str
    value: str
    normalized: str
    spans: list[tuple[int, int]] = field(default_factory=list)
    confidence: float = 0.0
    methods: list[str] = field(default_factory=list)
    personal_data: bool = False
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str]:
        return self.type, self.normalized

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "value": self.value, "normalized": self.normalized,
                "count": len(self.spans), "spans": [list(s) for s in self.spans[:20]],
                "confidence": round(self.confidence, 3), "methods": self.methods,
                "personal_data": self.personal_data, "attributes": self.attributes}


def _add(found: dict, typ: str, value: str, norm: str, span: tuple[int, int], method: str = "rules",
         personal: bool = False, conf: float | None = None, **attrs: Any) -> None:
    key = (typ, norm)
    e = found.get(key)
    if e is None:
        e = found[key] = Entity(typ, value, norm, [], conf if conf is not None else BASE_CONFIDENCE.get(typ, 0.6),
                                [method], personal, dict(attrs))
    if span not in e.spans:
        e.spans.append(span)


def _valid_date(s: str) -> str | None:
    s2 = re.sub(r"(\d)(st|nd|rd|th)", r"\1", s.replace(",", "").replace(".", ""))
    for fmt in ("%Y-%m-%d", "%d %B %Y", "%d %b %Y", "%B %d %Y", "%b %d %Y"):
        try:
            return _dt.datetime.strptime(s2.replace("Sept", "Sep"), fmt).date().isoformat()
        except ValueError:
            continue
    return None


def extract_rules(text: str, max_chars: int = 2_000_000) -> list[Entity]:
    """Deterministic extraction (same input -> same output)."""
    text = (text or "")[:max_chars]
    found: dict[tuple[str, str], Entity] = {}
    for m in RX_CVE.finditer(text):
        _add(found, "cve", m.group(0), f"CVE-{m.group(1)}-{m.group(2)}", m.span())
    for m in RX_CWE.finditer(text):
        _add(found, "cwe", m.group(0), f"CWE-{int(m.group(1))}", m.span())
    url_spans: list[tuple[int, int]] = []
    for m in RX_URL.finditer(text):
        u = m.group(0).rstrip(".,;:!?")
        url_spans.append((m.start(), m.start() + len(u)))
        _add(found, "url", u, u, (m.start(), m.start() + len(u)))
    email_spans: list[tuple[int, int]] = []
    for m in RX_EMAIL.finditer(text):
        email_spans.append(m.span())
        local, dom = m.group(1).lower(), m.group(2).lower()
        if local in ROLE_MAILBOXES or local.split("+")[0] in ROLE_MAILBOXES:
            _add(found, "email", m.group(0), f"{local}@{dom}", m.span(), organisational=True)
    for m in RX_IPV4.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        _add(found, "ip", m.group(0), str(ip), m.span(), version=4)
    for m in RX_IPV6.finditer(text):
        cand = m.group(0).split("%")[0]
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        _add(found, "ip", m.group(0), str(ip), m.span(), version=6)

    def inside(span: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
        return any(s <= span[0] and span[1] <= e for s, e in spans)
    for m in RX_DOMAIN.finditer(text):
        d = m.group(1).lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in FILE_TLDS or not tld.isalpha() or inside(m.span(1), email_spans):
            continue
        if re.fullmatch(r"[\d.]+", d):
            continue
        if inside(m.span(1), url_spans):
            continue
        _add(found, "domain", m.group(1), d, m.span(1))
    for m in RX_ORG.finditer(text):
        name = m.group(1).strip()
        words = name.split()
        cut = max((i for i, w in enumerate(words) if w in ROLE_WORDS), default=-1)
        words = words[cut + 1:]
        while words and words[0] in ("and", "of", "de", "du", "van", "der", "&", "The", "A", "An"):
            words = words[1:]
        if not words or not words[0][0].isupper():
            continue
        full = " ".join(words) + " " + m.group(2)
        norm = re.sub(r"[^a-z0-9& ]", "", full.lower()).strip()
        _add(found, "organization", full, norm, (m.start(1) + len(name) - len(" ".join(words)), m.end()),
             legal_form=m.group(2))
    for m in RX_MONEY.finditer(text):
        v = m.group(0).strip()
        if not re.search(r"\d", v):
            continue
        _add(found, "money", v, re.sub(r"\s+", " ", v), m.span())
    for m in RX_DATE.finditer(text):
        iso = _valid_date(m.group(0))
        if iso:
            _add(found, "date", m.group(0), iso, m.span())
    for rx, name_g, role_g, org_g in ((RX_PERSON_A, 1, 2, 3), (RX_PERSON_B, 2, 1, None)):
        for m in rx.finditer(text):
            name, role = m.group(name_g).strip(), m.group(role_g).strip()
            if any(w in ROLE_WORDS for w in name.split()):
                continue
            org = (m.group(org_g) or "").strip().rstrip(".,") if org_g else ""
            _add(found, "person_role", f"{name} ({role})", f"{name.lower()}|{role.lower()}", m.span(),
                 personal=True, name=name, role=role, **({"organization": org} if org else {}))
    return sorted(found.values(), key=lambda e: (e.spans[0][0] if e.spans else 0, e.type))


ROLE_WORDS = frozenset("Chief Officer Director President Founder Chair Chairman Secretary Partner Head Vice "
                       "Professor Dean Managing Executive The Inc Ltd Corp".split())

LLM_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["entities"],
    "properties": {"entities": {"type": "array", "maxItems": 200, "items": {
        "type": "object", "additionalProperties": False, "required": ["type", "value", "role"],
        "properties": {"type": {"type": "string", "enum": list(ENTITY_TYPES)},
                       "value": {"type": "string", "maxLength": 300},
                       "role": {"type": "string", "maxLength": 120}}}}},
}


def validate_llm_entities(items: list[dict], text: str) -> tuple[list[Entity], list[str]]:
    """Keep LLM entities only if their value literally occurs in the text (hallucination guard) and they
    respect the people policy. Returns (entities, rejected-reasons)."""
    low = text.lower()
    out: list[Entity] = []
    rejected: list[str] = []
    for it in items:
        typ, value, role = it.get("type"), str(it.get("value", "")).strip(), str(it.get("role", "")).strip()
        if not value:
            continue
        pos = low.find(value.lower())
        if pos < 0:
            rejected.append(f"{typ} {value!r}: not found in text")
            continue
        span = (pos, pos + len(value))
        if typ in ("person_role",):
            if not role or role.lower() not in low:
                rejected.append(f"person {value!r}: no organisational role in text")
                continue
            out.append(Entity("person_role", f"{value} ({role})", f"{value.lower()}|{role.lower()}", [span], 0.55,
                              ["llm"], True, {"name": value, "role": role}))
            continue
        if typ == "email":
            local = value.split("@")[0].lower()
            if local not in ROLE_MAILBOXES:
                rejected.append("personal e-mail address not extracted")
                continue
        norm = _normalize(typ, value)
        out.append(Entity(typ, value, norm, [span], 0.55, ["llm"], False, {}))
    return out, rejected


def _normalize(typ: str, value: str) -> str:
    v = value.strip()
    if typ in ("cve", "cwe"):
        return v.upper()
    if typ in ("domain", "email", "url"):
        return v.lower().rstrip(".") if typ != "url" else v
    if typ == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return v
    if typ == "date":
        return _valid_date(v) or v
    if typ == "organization":
        return re.sub(r"[^a-z0-9& ]", "", v.lower()).strip()
    return re.sub(r"\s+", " ", v.lower())


def merge_entities(rule_ents: list[Entity], llm_ents: list[Entity]) -> list[Entity]:
    """Union by (type, normalized); agreement raises confidence (noisy-OR), single-method keeps its own."""
    merged: dict[tuple[str, str], Entity] = {e.key: e for e in rule_ents}
    for e in llm_ents:
        cur = merged.get(e.key)
        if cur is None:
            merged[e.key] = e
            continue
        cur.confidence = min(0.995, 1 - (1 - cur.confidence) * (1 - e.confidence))
        if "llm" not in cur.methods:
            cur.methods.append("llm")
        for s in e.spans:
            if s not in cur.spans:
                cur.spans.append(s)
    return sorted(merged.values(), key=lambda e: (-e.confidence, e.type, e.normalized))
