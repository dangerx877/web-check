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


_REASONING_TAGS = ("think", "thinking", "reasoning")


def strip_reasoning(text: str) -> str:
    """Remove *leading* reasoning blocks (``<think>…</think>``, ``<thinking>``, ``<reasoning>``) that local
    reasoning models (DeepSeek-R1, Qwen3, QwQ … served by Ollama / llama.cpp / vLLM) put before the
    answer. Only blocks at the very start are removed, so text inside the answer is never touched; an
    unclosed leading block means the model never reached its answer and yields ``""``. Linear-time
    (``str.find``), no regex."""
    if not text:
        return text or ""
    s = text
    for _ in range(8):
        t = s.lstrip()
        head = t[:16].lower()
        tag = next((g for g in _REASONING_TAGS if head.startswith(f"<{g}>")), None)
        if tag is None:
            return s
        end = t.lower().find(f"</{tag}>")
        if end < 0:
            return ""
        s = t[end + len(tag) + 3:]
    return s


def parse_json_object(text: str) -> dict:
    """Parse a JSON object from model output. Accepts a bare object or one wrapped in a single code
    fence (after any leading reasoning block, see :func:`strip_reasoning`); anything else (prose
    around it, multiple objects, arrays) is rejected."""
    if text is None:
        raise AIInvalidOutput("empty model output", raw="")
    raw = text
    if len(text) > 4 * MAX_JSON_CHARS:
        raise AIInvalidOutput("model output too large", raw=raw[:2000])
    s = strip_reasoning(text).strip()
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


#: Keywords the hosted structured-output engines (Anthropic ``output_config.format``, OpenAI
#: ``response_format`` strict mode) reject or ignore; they are still enforced locally by :func:`validate`.
_UNSUPPORTED_REMOTE = frozenset({"minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum",
                                 "exclusiveMaximum", "multipleOf", "minItems", "maxItems", "uniqueItems",
                                 "pattern", "minProperties", "maxProperties"})


def provider_schema(schema: dict, dialect: str) -> dict | None:
    """The schema to send to a hosted structured-output API, or ``None`` when it cannot be expressed.

    ``dialect`` is ``"anthropic"`` or ``"openai"`` (strict mode). Both require ``additionalProperties:
    false`` on every object and reject string/number/array constraints (removed here; :func:`validate`
    keeps enforcing them on the reply). An open map (``additionalProperties`` set to a schema) cannot
    be expressed – the API would return ``{}`` or a 400 – so ``None`` tells the provider to send no
    schema and rely on the prompt plus local validation. OpenAI strict mode also needs every property
    listed in ``required``. Ollama's ``format`` takes the full schema and does not use this."""
    def conv(node: Any) -> Any:
        if isinstance(node, list):
            return [conv(x) for x in node]
        if not isinstance(node, dict):
            return node
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k in _UNSUPPORTED_REMOTE:
                continue
            if k == "properties" and isinstance(v, dict):
                out[k] = {pk: conv(pv) for pk, pv in v.items()}
            elif k in ("items", "anyOf", "allOf", "oneOf", "$defs", "definitions"):
                out[k] = {dk: conv(dv) for dk, dv in v.items()} if isinstance(v, dict) and k in ("$defs", "definitions") \
                    else conv(v)
            else:
                out[k] = v
        types = out.get("type")
        is_obj = types == "object" or (isinstance(types, list) and "object" in types) or "properties" in out
        if is_obj:
            addl = out.get("additionalProperties", True)
            if addl not in (False, True) or (addl is True and "additionalProperties" in node):
                raise _Inexpressible
            out["additionalProperties"] = False
            if dialect == "openai":
                props = list((out.get("properties") or {}).keys())
                if set(out.get("required") or []) != set(props):
                    raise _Inexpressible
        return out
    try:
        return conv(schema)
    except _Inexpressible:
        return None


class _Inexpressible(Exception):
    pass


def parse_and_validate(text: str, schema: dict) -> dict:
    obj = parse_json_object(text)
    probs = validate(obj, schema)
    if probs:
        raise AIInvalidOutput("model output does not match the schema: " + "; ".join(probs[:8]),
                              raw=text[:2000], problems=probs)
    return obj
