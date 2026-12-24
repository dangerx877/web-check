"""Vector maths: uses numpy when installed, pure Python otherwise (identical results)."""

from __future__ import annotations

import math
from typing import Sequence

try:  # optional acceleration
    import numpy as _np  # type: ignore
except Exception:  # noqa: BLE001
    _np = None

HAVE_NUMPY = _np is not None


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    if _np is not None:
        va, vb = _np.asarray(a, dtype=float), _np.asarray(b, dtype=float)
        na, nb = float(_np.linalg.norm(va)), float(_np.linalg.norm(vb))
        return float(va @ vb / (na * nb)) if na and nb else 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def cosine_many(q: Sequence[float], mats: list[Sequence[float]]) -> list[float]:
    if _np is not None and mats and all(len(m) == len(q) for m in mats):
        m = _np.asarray(mats, dtype=float)
        v = _np.asarray(q, dtype=float)
        norms = _np.linalg.norm(m, axis=1) * (_np.linalg.norm(v) or 1.0)
        norms[norms == 0] = 1.0
        return [float(x) for x in (m @ v) / norms]
    return [cosine(q, m) for m in mats]
