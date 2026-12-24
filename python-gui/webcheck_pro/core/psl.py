"""Public Suffix List lookups (registrable domain / eTLD+1) without a third-party dependency.

Data: ``core/data/public_suffix_list.txt`` - the unmodified Public Suffix List
(https://publicsuffix.org/, MPL-2.0; source and hash in ``core/data/README.md``).
Algorithm: https://github.com/publicsuffix/list/wiki/Format#formal-algorithm (exception rules beat
wildcard rules, the longest matching rule wins, the implicit default rule is ``*``).

``include_private=True`` (the default, what browsers use for cookies and site isolation) honours the
PRIVATE section, so ``alice.github.io`` is its own registrable domain; ``include_private=False`` uses
only the ICANN section (``github.io`` for the same host), which is what registries/WHOIS see.
"""

from __future__ import annotations

import functools
import os
from typing import NamedTuple

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "public_suffix_list.txt")
_MAX_LABELS = 127


class _Rules(NamedTuple):
    normal: dict[str, bool]        # rule -> is_private  (wildcards stored as "*.suffix")
    exceptions: dict[str, bool]    # "www.ck" for "!www.ck"


def _to_ascii(rule: str) -> str | None:
    if rule.isascii():
        return rule.lower()
    out = []
    for label in rule.split("."):
        if label == "*" or label.isascii():
            out.append(label.lower())
            continue
        try:
            import idna  # transitive dependency of httpx (BSD-3-Clause)
            out.append(idna.encode(label, uts46=True, transitional=False).decode("ascii"))
        except Exception:  # noqa: BLE001
            try:
                out.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                return None
    return ".".join(out)


def parse_psl(text: str) -> _Rules:
    normal: dict[str, bool] = {}
    exceptions: dict[str, bool] = {}
    private = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("//"):
            if "===BEGIN PRIVATE DOMAINS===" in line:
                private = True
            elif "===END PRIVATE DOMAINS===" in line:
                private = False
            continue
        if not line:
            continue
        rule = line.split()[0]
        target = exceptions if rule.startswith("!") else normal
        ascii_rule = _to_ascii(rule.lstrip("!"))
        if ascii_rule:
            target[ascii_rule] = private
    return _Rules(normal, exceptions)


@functools.lru_cache(maxsize=1)
def _rules() -> _Rules:
    with open(_DATA, encoding="utf-8") as fh:
        return parse_psl(fh.read())


def public_suffix(host: str, include_private: bool = True, rules: _Rules | None = None) -> str:
    """Public suffix (eTLD) of a lower-case ASCII (punycode) host name."""
    rules = rules or _rules()
    labels = (host or "").strip().lower().rstrip(".").split(".")[-_MAX_LABELS:]
    if not labels or not labels[-1]:
        return ""

    def ok(table: dict[str, bool], key: str) -> bool:
        return key in table and (include_private or not table[key])

    for i in range(len(labels)):
        name = ".".join(labels[i:])
        if ok(rules.exceptions, name):
            return ".".join(labels[i + 1:])
        if ok(rules.normal, name):
            return name
        if i + 1 < len(labels) and ok(rules.normal, "*." + ".".join(labels[i + 1:])):
            return name
    return labels[-1]                                       # default rule "*"


def registrable_domain(host: str, include_private: bool = True, rules: _Rules | None = None) -> str | None:
    """eTLD+1 of host ('www.example.co.uk' -> 'example.co.uk'); None if host is itself a public suffix."""
    host = (host or "").strip().lower().rstrip(".")
    suffix = public_suffix(host, include_private, rules)
    if not suffix or host == suffix:
        return None
    rest = host[: -len(suffix) - 1]
    return rest.rsplit(".", 1)[-1] + "." + suffix
