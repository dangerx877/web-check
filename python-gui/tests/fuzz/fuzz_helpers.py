"""Stdlib-only fuzzing helpers (no hypothesis dependency): seeded generators, mutators, a crash
collector, a growth-based (linear vs quadratic) timing check and a memory bound.

Every generator takes a ``random.Random`` so a failing case is reproducible from the seed alone;
failures report the shortest offending input (``repr`` truncated) so they can be pasted into a
regression test.
"""

from __future__ import annotations

import random
import gc
import time
import tracemalloc
from collections.abc import Callable, Iterable, Sequence
from typing import Any

SEED = 20261224
ITERATIONS = 400          # per target; small enough for CI (< a few seconds per target)

# Hostile string fragments: markup / script injection, terminal escapes, bidi and zero-width, NUL,
# lone surrogates (cannot be UTF-8 encoded), spreadsheet formula prefixes, CRLF header injection,
# characters whose NFKC form is much longer, non-ASCII digits (str.isdigit() true, int() fails).
HOSTILE = [
    "", " ", "\x00", "\r\n", "\n\n\n", "\t", "\ufeff", "\u202e", "\u200b", "\u2028", "\x1b[2J", "\x1b]8;;http://e/\x07",
    "\x9b31m", "\ud800", "\udfff", "\U0010ffff", "<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
    "javascript:alert(1)", "\"'><svg/onload=1>", "=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(1)", "\t=1",
    "\r=1", "%0d%0aSet-Cookie:x=1", "../../../../etc/passwd", "..\\..\\windows\\win.ini", "\ufdfa", "\u0390",
    "²", "³", "¹", "٣", "①", "𝟗", "0x7f", "1e999", "-0", "NaN", "inf", "9" * 5000, "%", "%%", "%zz", "%00",
    "\\", "\\\\", "\"", "'", "`", "{", "}", "[", "]", "<", ">", "&", "&amp;", "&#0;", "&#x110000;", "&#99999999999;",
    "<!DOCTYPE x [<!ENTITY a \"b\">]>", "<![CDATA[", "]]>", "<!--", "-->", "*", "$", "?", "#", ";", ",", "=",
    ":", "/", "//", "@", "A" * 70_000, "é" * 1000, "\u0301" * 2000,
]


def rng(salt: int = 0) -> random.Random:
    return random.Random(SEED + salt)


def rand_text(r: random.Random, max_len: int = 200, alphabet: str | None = None) -> str:
    n = r.randint(0, max_len)
    if alphabet:
        return "".join(r.choice(alphabet) for _ in range(n))
    out = []
    for _ in range(n):
        k = r.random()
        if k < 0.6:
            out.append(chr(r.randint(0x20, 0x7e)))
        elif k < 0.75:
            out.append(chr(r.randint(0, 0x1f)))
        elif k < 0.9:
            out.append(chr(r.randint(0x80, 0xffff)))
        elif k < 0.95:
            out.append(chr(r.randint(0x10000, 0x10ffff)))
        else:
            out.append(r.choice(HOSTILE[:60]))
    return "".join(out)


def rand_bytes(r: random.Random, max_len: int = 300) -> bytes:
    return bytes(r.getrandbits(8) for _ in range(r.randint(0, max_len)))


def mutate_text(seed: str, r: random.Random, rounds: int = 4, tokens: Sequence[str] = ()) -> str:
    """Byte-level-ish mutations of a valid sample: delete, duplicate, insert hostile token,
    swap, truncate, repeat a slice."""
    s = seed
    pool = list(tokens) + HOSTILE[:70]
    for _ in range(r.randint(1, rounds)):
        if not s:
            s = r.choice(pool)
            continue
        i = r.randrange(len(s) + 1)
        j = min(len(s), i + r.randint(0, 40))
        op = r.randrange(7)
        if op == 0:
            s = s[:i] + s[j:]
        elif op == 1:
            s = s[:j] + s[i:j] + s[j:]
        elif op == 2:
            s = s[:i] + r.choice(pool) + s[i:]
        elif op == 3:
            s = s[:i]
        elif op == 4:
            s = s[:i] + s[i:j] * r.randint(2, 50) + s[j:]
        elif op == 5:
            s = s[:i] + chr(r.randint(0, 0x2fff)) + s[i + 1:]
        else:
            k = r.randrange(len(s) + 1)
            s = s[:min(i, k)] + s[max(i, k):] + s[min(i, k):max(i, k)]
    return s


def mutate_bytes(seed: bytes, r: random.Random, rounds: int = 6) -> bytes:
    b = bytearray(seed)
    for _ in range(r.randint(1, rounds)):
        if not b:
            b += rand_bytes(r, 16)
            continue
        i = r.randrange(len(b))
        op = r.randrange(5)
        if op == 0:
            b[i] ^= 1 << r.randrange(8)
        elif op == 1:
            b[i] = r.choice((0, 0xff, 0x7f, 0x80, r.getrandbits(8)))
        elif op == 2:
            del b[i:i + r.randint(1, 16)]
        elif op == 3:
            b[i:i] = rand_bytes(r, 16)
        else:
            j = min(len(b), i + r.randint(1, 32))
            b[i:i] = b[i:j] * r.randint(1, 8)
    return bytes(b)


def short(v: Any, n: int = 300) -> str:
    s = repr(v)
    return s if len(s) <= n else s[:n] + f"...<{len(s)} chars>"


def collect_crashes(fn: Callable[[Any], Any], inputs: Iterable[Any],
                    allowed: tuple[type[BaseException], ...] = (),
                    check: Callable[[Any, Any], None] | None = None,
                    max_seconds_per_call: float = 2.0) -> list[str]:
    """Run ``fn`` on every input; return a description of each unexpected exception, failed
    ``check(input, output)`` assertion, or call slower than ``max_seconds_per_call``. Deduplicated by
    (exception type, message prefix) and keeps the shortest reproducer for each."""
    found: dict[tuple, Any] = {}
    for x in inputs:
        t = time.perf_counter()
        try:
            out = fn(x)
            if check is not None:
                check(x, out)
        except allowed:
            continue
        except AssertionError as e:
            key = ("check", str(e)[:60])
            if key not in found or len(repr(x)) < len(repr(found[key][0])):
                found[key] = (x, f"check failed: {e}")
            continue
        except Exception as e:  # noqa: BLE001 - that's the point
            key = (type(e).__name__, str(e)[:40])
            if key not in found or len(repr(x)) < len(repr(found[key][0])):
                found[key] = (x, f"{type(e).__name__}: {str(e)[:200]}")
            continue
        el = time.perf_counter() - t
        if el > max_seconds_per_call:
            found[("slow", len(found))] = (x, f"slow: {el:.2f}s")
    return [f"{msg}  <- input {short(x)}" for x, msg in found.values()]


def timed(fn: Callable[[], Any]) -> float:
    """Wall time of fn() with the cyclic GC paused, as timeit does: a full collection scans every live object
    in the test process, so it would make the larger input look super-linear on a big heap (seen on 3.11)."""
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        t = time.perf_counter()
        fn()
        return time.perf_counter() - t
    finally:
        if was_enabled:
            gc.enable()


def assert_linear(fn: Callable[[Any], Any], make: Callable[[int], Any], n: int, *, factor: int = 4,
                  floor: float = 0.25, label: str = "") -> None:
    """Growth test, as in tests/test_hardening.py: ``factor``x the input must cost < 2*factor x the time
    (linear ~factor x, quadratic ~factor^2 x). Timings under ``floor`` seconds are treated as noise."""
    small_in, big_in = make(n), make(n * factor)
    small = min(timed(lambda: fn(small_in)) for _ in range(2))
    big = min(timed(lambda: fn(big_in)) for _ in range(2))      # best of two: one scheduler hiccup is noise
    assert big < floor or big < 2 * factor * max(small, 1e-4), \
        f"{label}: super-linear: n={n} took {small:.4f}s, n*{factor} took {big:.4f}s"


def peak_memory(fn: Callable[[], Any]) -> int:
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
