"""Strict JSON extraction from model output and a small JSON-Schema subset validator
(type, properties, required, additionalProperties, enum, items, minItems, maxItems, maxLength,
minimum, maximum). Used to reject malformed model output instead of guessing."""

from __future__ import annotations

import json
import re
from typing import Any

from .errors import AIInvalidOutput

_FENCE = re.compile(r"^\s*```(?:json|JSON)?\s*\n?(.*?)\n?```\s*$", re.DOTALL)
MAX_JSON_CHARS = 200_000


def parse_json_object(text: str) -> dict:
    """Parse a JSON object from model output. Accepts a bare object or one wrapped in a single code
    fence; anything else (prose around it, multiple objects, arrays) is rejected."""
    if text is None:
        raise AIInvalidOutput("empty model output", raw="")
    raw = text
    s = text.strip()
    if len(s) > MAX_JSON_CHARS:
        raise AIInvalidOutput("model output too large", raw=raw[:2000])
    m = _FENCE.match(s)
    if m:
        s = m.group(1).strip()
    if not s.startswith("{"):
        raise AIInvalidOutput("model output is not a JSON object", raw=raw[:2000])
    try:
        obj = json.loads(s)
    except ValueError as e:
        raise AIInvalidOutput(f"malformed JSON: {e}", raw=raw[:2000]) from None
    if not isinstance(obj, dict):
        raise AIInvalidOutput("model output is not a JSON object", raw=raw[:2000])
    return obj


_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _type_ok(v: Any, t: str) -> bool:
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES.get(t, object))


def validate(value: Any, schema: dict, path: str = "$") -> list[str]:
    """Return a list of problems (empty when valid)."""
    probs: list[str] = []
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_type_ok(value, x) for x in types):
            return [f"{path}: expected {'/'.join(types)}, got {type(value).__name__}"]
    if "enum" in schema and value not in schema["enum"]:
        probs.append(f"{path}: {value!r} not in {schema['enum']}")
    if isinstance(value, str):
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            probs.append(f"{path}: longer than {schema['maxLength']}")
        if "minLength" in schema and len(value) < schema["minLength"]:
            probs.append(f"{path}: shorter than {schema['minLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            probs.append(f"{path}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            probs.append(f"{path}: above {schema['maximum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in value:
                probs.append(f"{path}: missing required '{k}'")
        addl = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                probs += validate(v, props[k], f"{path}.{k}")
            elif addl is False:
                probs.append(f"{path}: unexpected property '{k}'")
            elif isinstance(addl, dict):
                probs += validate(v, addl, f"{path}.{k}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            probs.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            probs.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, v in enumerate(value):
                probs += validate(v, schema["items"], f"{path}[{i}]")
    if "anyOf" in schema:
        if all(validate(value, s, path) for s in schema["anyOf"]):
            probs.append(f"{path}: matches none of anyOf")
    return probs


def parse_and_validate(text: str, schema: dict) -> dict:
    obj = parse_json_object(text)
    probs = validate(obj, schema)
    if probs:
        raise AIInvalidOutput("model output does not match the schema: " + "; ".join(probs[:8]),
                              raw=text[:2000], problems=probs)
    return obj
