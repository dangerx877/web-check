"""OpenAPI backwards-compatibility checker.

``breaking_changes(old, new)`` lists changes that would break existing clients:

* removed paths or operations (method),
* removed parameters, or parameters that became required / newly required parameters,
* request bodies that became required, new required request-body fields,
* removed response fields (properties of 2xx JSON responses, ``$ref``\\s resolved, nested objects and
  array items followed).

Additions are compatible. Regenerate the snapshot with
``python -m webcheck_pro.api.compat write tests/api/openapi_snapshot.json`` after intentional changes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


def _resolve(spec: dict, node: Any, depth: int = 0) -> Any:
    while isinstance(node, dict) and "$ref" in node and depth < 50:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        cur: Any = spec
        for part in ref[2:].split("/"):
            cur = cur.get(part, {}) if isinstance(cur, dict) else {}
        node = cur
        depth += 1
    return node


def _props(spec: dict, schema: Any, prefix: str = "", depth: int = 0, seen: frozenset = frozenset()) -> dict[str, Any]:
    """Flatten object properties: {"items[].id": schema, ...}."""
    out: dict[str, Any] = {}
    if depth > 6 or not isinstance(schema, dict):
        return out
    ref = schema.get("$ref")
    if ref in seen:
        return out
    seen = seen | ({ref} if ref else set())
    schema = _resolve(spec, schema)
    for key in ("allOf",):
        for sub in schema.get(key, []):
            out.update(_props(spec, sub, prefix, depth + 1, seen))
    variants = schema.get("anyOf") or schema.get("oneOf")
    if variants:
        for sub in variants:
            out.update(_props(spec, sub, prefix, depth + 1, seen))
    if schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        out.update(_props(spec, schema["items"], prefix + "[]", depth + 1, seen))
    for name, sub in (schema.get("properties") or {}).items():
        path = f"{prefix}.{name}" if prefix else name
        out[path] = sub
        out.update(_props(spec, sub, path, depth + 1, seen))
    return out


def _response_schema(op: dict) -> Any:
    for code, resp in (op.get("responses") or {}).items():
        if str(code).startswith("2"):
            content = (resp or {}).get("content") or {}
            for ctype, media in content.items():
                if "json" in ctype:
                    return media.get("schema")
    return None


def _body(spec: dict, op: dict) -> tuple[bool, set[str]]:
    rb = _resolve(spec, op.get("requestBody") or {})
    if not rb:
        return False, set()
    schema = None
    for ctype, media in (rb.get("content") or {}).items():
        if "json" in ctype:
            schema = _resolve(spec, media.get("schema"))
    req = set((schema or {}).get("required") or []) if isinstance(schema, dict) else set()
    return bool(rb.get("required")), req


def _params(spec: dict, op: dict) -> dict[tuple[str, str], bool]:
    out = {}
    for p in op.get("parameters") or []:
        p = _resolve(spec, p)
        out[(p.get("in", ""), p.get("name", ""))] = bool(p.get("required"))
    return out


def breaking_changes(old: dict, new: dict) -> list[str]:
    problems: list[str] = []
    old_paths, new_paths = old.get("paths") or {}, new.get("paths") or {}
    for path, old_item in old_paths.items():
        new_item = new_paths.get(path)
        if new_item is None:
            problems.append(f"removed path {path}")
            continue
        for m in METHODS:
            if m not in old_item:
                continue
            op_old, op_new = old_item[m], new_item.get(m)
            where = f"{m.upper()} {path}"
            if op_new is None:
                problems.append(f"removed operation {where}")
                continue
            po, pn = _params(old, op_old), _params(new, op_new)
            for key, req in po.items():
                if key not in pn:
                    problems.append(f"{where}: removed {key[0]} parameter {key[1]!r}")
                elif pn[key] and not req:
                    problems.append(f"{where}: {key[0]} parameter {key[1]!r} became required")
            for key, req in pn.items():
                if key not in po and req:
                    problems.append(f"{where}: new required {key[0]} parameter {key[1]!r}")
            bo_req, bo_fields = _body(old, op_old)
            bn_req, bn_fields = _body(new, op_new)
            if bn_req and not bo_req and op_old.get("requestBody") is None:
                problems.append(f"{where}: request body became required")
            for f in sorted(bn_fields - bo_fields):
                problems.append(f"{where}: new required request field {f!r}")
            ro, rn = _response_schema(op_old), _response_schema(op_new)
            if ro is not None:
                fo, fn = _props(old, ro), _props(new, rn) if rn is not None else {}
                for f in sorted(set(fo) - set(fn)):
                    problems.append(f"{where}: removed response field {f!r}")
    return problems


def generate(platform: Any = None) -> dict:
    """OpenAPI document of a freshly built app (in-memory SQLite platform if none given)."""
    if platform is not None:
        from .app import create_app
        return create_app(platform).openapi()
    import tempfile

    from webcheck_pro.platform.services import Platform

    from .app import create_app
    with tempfile.TemporaryDirectory() as d:
        p = Platform.for_testing(d, migrate=False)
        try:
            p.load_plugins(["webcheck_pro.api"])
            p.migrate()
            p.ready()
            return create_app(p).openapi()
        finally:
            p.close()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2 or argv[0] not in ("write", "check"):
        print("usage: python -m webcheck_pro.api.compat write|check <snapshot.json>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    spec = generate()
    if argv[0] == "write":
        path.write_text(json.dumps(spec, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {path}")
        return 0
    problems = breaking_changes(json.loads(path.read_text(encoding="utf-8")), spec)
    for pr in problems:
        print(pr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
