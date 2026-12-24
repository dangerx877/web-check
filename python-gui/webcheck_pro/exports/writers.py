"""CSV and JSON writers (streaming) + destination handling shared by all formats."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
from pathlib import Path
from typing import IO, Any, Iterable, Iterator, Mapping, Sequence

from .common import (GENERATOR, TABLE_SCHEMA, Column, csv_safe, json_default, now_utc, resolve_columns,
                     strip_controls, to_text, version)

@contextlib.contextmanager
def open_dest(dest: Any) -> Iterator[IO[bytes]]:
    """Yield a binary stream for ``dest`` (path, binary stream or None = in-memory buffer).
    Paths are written to a temporary sibling and atomically replaced on success."""
    if dest is None:
        buf = io.BytesIO()
        yield buf
        return
    if isinstance(dest, (str, os.PathLike)):
        p = Path(dest)
        tmp = p.with_name(p.name + ".part")
        try:
            with open(tmp, "wb") as fh:
                yield fh
            os.replace(tmp, p)
        finally:
            if tmp.exists():
                with contextlib.suppress(OSError):
                    tmp.unlink()
        return
    if not hasattr(dest, "write"):
        raise TypeError("dest must be a path, a binary stream or None")
    yield dest


class _TextOut(io.TextIOBase):
    """Minimal text adapter over a binary stream without taking ownership (no close on GC)."""

    def __init__(self, raw: IO[bytes]):
        self.raw = raw

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        self.raw.write(s.encode("utf-8"))
        return len(s)


def iter_csv(rows: Iterable[Mapping[str, Any]], columns: Sequence[Any] | None = None, *, bom: bool = False,
             header: bool = True, delimiter: str = ",", chunk_rows: int = 500) -> Iterator[bytes]:
    """Generate CSV bytes in chunks (for HTTP streaming). RFC 4180 quoting, CRLF line endings,
    formula-injection protection for every text cell."""
    cols, it = resolve_columns(columns, rows)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=delimiter, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    if bom:
        buf.write("\ufeff")
    if header:
        w.writerow([csv_safe(strip_controls(c.title)) for c in cols])
    n = 0
    for row in it:
        out = []
        for c in cols:
            v = row.get(c.key)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append(repr(v) if isinstance(v, float) else str(v))
            else:
                out.append(csv_safe(strip_controls(to_text(v))))
        w.writerow(out)
        n += 1
        if n % chunk_rows == 0:
            yield buf.getvalue().encode("utf-8")
            buf.seek(0)
            buf.truncate()
    data = buf.getvalue()
    if data:
        yield data.encode("utf-8")


def write_csv(rows: Iterable[Mapping[str, Any]], columns: Sequence[Any] | None, out: IO[bytes], *,
              bom: bool = False, delimiter: str = ",") -> int:
    n = 0
    for chunk in iter_csv(rows, columns, bom=bom, delimiter=delimiter):
        out.write(chunk)
        n += len(chunk)
    return n


def iter_json_table(rows: Iterable[Mapping[str, Any]], columns: Sequence[Any] | None = None, *, title: str = "",
                    metadata: Mapping[str, Any] | None = None, chunk_rows: int = 500) -> Iterator[bytes]:
    """Stable JSON table document, streamed::

        {"schema": "webcheck-pro/table@1", "generator", "version", "generated_at", "title", "metadata",
         "columns": [{key,title,type}], "rows": [{...}], "row_count": n}
    Rows contain only the selected columns (values JSON-normalised)."""
    cols, it = resolve_columns(columns, rows)
    head = {"schema": TABLE_SCHEMA, "generator": GENERATOR, "version": version(),
            "generated_at": now_utc().isoformat(), "title": title, "metadata": dict(metadata or {}),
            "columns": [c.to_dict() for c in cols]}
    first = json.dumps(head, ensure_ascii=False, default=json_default)[:-1] + ', "rows": ['
    parts = [first]
    n = 0
    for row in it:
        rec = {c.key: row.get(c.key) for c in cols}
        parts.append(("," if n else "") + "\n" + json.dumps(rec, ensure_ascii=False, default=json_default))
        n += 1
        if n % chunk_rows == 0:
            yield "".join(parts).encode("utf-8")
            parts = []
    parts.append(f'\n], "row_count": {n}}}\n')
    yield "".join(parts).encode("utf-8")


def write_json_table(rows: Iterable[Mapping[str, Any]], columns: Sequence[Any] | None, out: IO[bytes], *,
                     title: str = "", metadata: Mapping[str, Any] | None = None) -> int:
    n = 0
    for chunk in iter_json_table(rows, columns, title=title, metadata=metadata):
        out.write(chunk)
        n += len(chunk)
    return n


def column_list(columns: Sequence[Any] | None, rows: Iterable[Mapping[str, Any]]) -> tuple[list[Column], Iterator]:
    return resolve_columns(columns, rows)
