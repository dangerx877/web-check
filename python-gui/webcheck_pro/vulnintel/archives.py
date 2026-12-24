"""Bounded, extraction-free reading of downloaded archives (zip, gzip).

Feeds are untrusted input. We never extract to disk paths derived from archive member names (no
zip-slip); members are streamed into memory one at a time with hard caps on member count, per-member
and total *decompressed* size and the compression ratio (zip-bomb defence). Archives with absolute or
parent-relative member names, symlinks, or encrypted members are rejected outright.
"""

from __future__ import annotations

import gzip
import io
import os
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Callable, Iterator


class UnsafeArchive(ValueError):
    pass


@dataclass(frozen=True)
class ArchiveLimits:
    max_members: int = 2_000_000
    max_member_bytes: int = 64 * 1024 * 1024        # one advisory / CVE record is a few KB
    max_total_bytes: int = 20 * 1024 * 1024 * 1024
    max_ratio: float = 200.0                         # decompressed / compressed per member
    ratio_floor_bytes: int = 1024 * 1024             # ratio only enforced above this decompressed size
    max_nested_bytes: int = 4 * 1024 * 1024 * 1024   # an inner zip spooled to a temp file


DEFAULT_LIMITS = ArchiveLimits()
_CHUNK = 1024 * 256


def check_member_name(name: str) -> None:
    if not name or "\x00" in name:
        raise UnsafeArchive("archive member with empty name or NUL byte")
    n = name.replace("\\", "/")
    p = PurePosixPath(n)
    if n.startswith("/") or (len(n) > 1 and n[1] == ":") or ".." in p.parts:
        raise UnsafeArchive(f"unsafe archive member path {name!r} (absolute or parent-relative)")


def _read_bounded(fh: IO[bytes], limit: int, name: str, compressed: int, limits: ArchiveLimits) -> bytes:
    buf = bytearray()
    while True:
        chunk = fh.read(_CHUNK)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            raise UnsafeArchive(f"archive member {name!r} exceeds {limit} bytes when decompressed")
        if len(buf) > limits.ratio_floor_bytes and compressed > 0 and len(buf) / compressed > limits.max_ratio:
            raise UnsafeArchive(f"archive member {name!r} has a suspicious compression ratio (zip bomb?)")
    return bytes(buf)


def _open_zip(src: str | Path | bytes | IO[bytes]) -> zipfile.ZipFile:
    try:
        if isinstance(src, (bytes, bytearray)):
            return zipfile.ZipFile(io.BytesIO(src))
        return zipfile.ZipFile(src)
    except zipfile.BadZipFile as e:
        raise UnsafeArchive(f"not a valid zip archive: {e}") from None


def iter_zip(src: str | Path | bytes | IO[bytes], *, limits: ArchiveLimits = DEFAULT_LIMITS,
             name_filter: Callable[[str], bool] | None = None) -> Iterator[tuple[str, bytes]]:
    """Yield ``(member_name, data)`` for regular-file members (directories skipped)."""
    zf = _open_zip(src)
    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_members:
            raise UnsafeArchive(f"archive has {len(infos)} members (limit {limits.max_members})")
        for info in infos:      # validate every name before yielding anything
            check_member_name(info.filename)
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise UnsafeArchive(f"archive member {info.filename!r} is a symlink")
            if info.flag_bits & 0x1:
                raise UnsafeArchive(f"archive member {info.filename!r} is encrypted")
        total = 0
        for info in infos:
            if info.is_dir():
                continue
            if name_filter and not name_filter(info.filename):
                continue
            if info.file_size > limits.max_member_bytes:
                raise UnsafeArchive(f"archive member {info.filename!r} declares {info.file_size} bytes "
                                    f"(limit {limits.max_member_bytes})")
            remaining = limits.max_total_bytes - total
            with zf.open(info) as fh:
                data = _read_bounded(fh, min(limits.max_member_bytes, remaining), info.filename,
                                     info.compress_size, limits)
            total += len(data)
            if total > limits.max_total_bytes:
                raise UnsafeArchive("archive exceeds the total decompressed size limit")
            yield info.filename, data


def spool_member(src: str | Path | bytes, member_filter: Callable[[str], bool], *,
                 limits: ArchiveLimits = DEFAULT_LIMITS, tmp_dir: Path | None = None) -> Path | None:
    """Copy one (nested) member – e.g. the inner zip of the CVE List V5 release – to a private temp file
    (name chosen by us, never by the archive), bounded by ``max_nested_bytes``. Caller deletes it."""
    zf = _open_zip(src)
    with zf:
        for info in zf.infolist():
            check_member_name(info.filename)
            if info.is_dir() or not member_filter(info.filename):
                continue
            if info.file_size > limits.max_nested_bytes:
                raise UnsafeArchive(f"nested archive {info.filename!r} too large")
            fd, tmp = tempfile.mkstemp(prefix="wcp-vuln-", suffix=".zip", dir=str(tmp_dir) if tmp_dir else None)
            written = 0
            out_fh = None
            try:
                # the fd is wrapped first so it is always closed before any cleanup delete
                # (Windows cannot delete open files)
                out_fh = os.fdopen(fd, "wb")
                with out_fh as out:
                    with zf.open(info) as src_fh:
                        while True:
                            chunk = src_fh.read(_CHUNK)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > limits.max_nested_bytes:
                                raise UnsafeArchive(f"nested archive {info.filename!r} exceeds size limit")
                            out.write(chunk)
            except BaseException:
                if out_fh is None:      # fdopen itself failed: close the raw descriptor
                    os.close(fd)
                Path(tmp).unlink(missing_ok=True)
                raise
            return Path(tmp)
    return None


def gunzip_bounded(data: bytes, limit: int = 512 * 1024 * 1024) -> bytes:
    """Decompress gzip data with a hard output cap (gzip-bomb safe)."""
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        try:
            return _read_bounded(gz, limit, "gzip", 0, DEFAULT_LIMITS)
        except (OSError, EOFError) as e:
            raise UnsafeArchive(f"invalid gzip data: {e}") from None


def maybe_gunzip(data: bytes, limit: int = 512 * 1024 * 1024) -> bytes:
    return gunzip_bounded(data, limit) if data[:2] == b"\x1f\x8b" else data


def copy_stream(src: IO[bytes], dst: IO[bytes], limit: int) -> int:
    n = 0
    while True:
        chunk = src.read(_CHUNK)
        if not chunk:
            return n
        n += len(chunk)
        if n > limit:
            raise UnsafeArchive("stream exceeds size limit")
        dst.write(chunk)


__all__ = ["UnsafeArchive", "ArchiveLimits", "DEFAULT_LIMITS", "iter_zip", "spool_member", "gunzip_bounded",
           "maybe_gunzip", "check_member_name", "copy_stream"]
