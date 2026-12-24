"""Install manifest (``<location>/install.json``) and file hashing via the wheel ``RECORD``."""

from __future__ import annotations

import base64
import csv
import datetime as _dt
import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any

from . import MANIFEST_NAME, MANIFEST_SCHEMA, PACKAGE, PRODUCT


class ManifestError(ValueError):
    pass


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def manifest_path(location: str | os.PathLike) -> Path:
    return Path(location) / MANIFEST_NAME


def new_manifest(location: str | os.PathLike, version: str) -> dict[str, Any]:
    ts = now_iso()
    return {"schema": MANIFEST_SCHEMA, "product": PRODUCT, "version": version, "installed_at": ts,
            "updated_at": ts, "install_location": str(location), "components": [], "options": {},
            "python": {}, "paths": {}, "source": {}, "launchers": [], "registry": [], "created": [],
            "data_paths": {}, "site_packages": "", "files": {}, "history": []}


def load_manifest(location: str | os.PathLike) -> dict[str, Any]:
    p = manifest_path(location)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ManifestError(f"no WebCheck Pro installation in {location} ({MANIFEST_NAME} missing)") from None
    except (OSError, ValueError) as e:
        raise ManifestError(f"{p} cannot be read: {e}") from None
    if not isinstance(data, dict) or data.get("product") != PRODUCT or "install_location" not in data:
        raise ManifestError(f"{p} is not a WebCheck Pro install manifest")
    if int(data.get("schema", 0)) > MANIFEST_SCHEMA:
        raise ManifestError(f"{p} was written by a newer installer (schema {data.get('schema')})")
    return data


def save_manifest(location: str | os.PathLike, data: dict[str, Any]) -> Path:
    """Atomic write: temp file in the same folder, fsync, ``os.replace``."""
    p = manifest_path(location)
    p.parent.mkdir(parents=True, exist_ok=True)
    data["updated_at"] = now_iso()
    tmp = p.with_name(p.name + ".tmp")
    payload = json.dumps(data, indent=2, sort_keys=False, default=str).encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)
    return p


# ------------------------------------------------------------------ hashing --
def sha256_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def record_digest_to_hex(digest: str) -> str | None:
    """``sha256=<urlsafe-b64 without padding>`` (RECORD format) -> hex digest."""
    algo, _, b64 = digest.partition("=")
    if algo != "sha256" or not b64:
        return None
    return base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).hex()


def find_dist_info(site_packages: str | os.PathLike, package: str = PACKAGE) -> Path | None:
    sp = Path(site_packages)
    hits = sorted(sp.glob(f"{package}-*.dist-info"))
    return hits[-1] if hits else None


def parse_record(record_text: str) -> list[tuple[str, str | None, int | None]]:
    """RECORD rows -> ``(path, sha256-hex or None, size or None)``."""
    rows = []
    for row in csv.reader(io.StringIO(record_text)):
        if not row:
            continue
        path = row[0]
        digest = record_digest_to_hex(row[1]) if len(row) > 1 and row[1] else None
        size = int(row[2]) if len(row) > 2 and row[2].strip().isdigit() else None
        rows.append((path, digest, size))
    return rows


def package_files(site_packages: str | os.PathLike, package: str = PACKAGE) -> dict[str, str]:
    """``{relative path: sha256}`` of the installed package files listed in the ``RECORD`` of
    ``<package>-*.dist-info``. Each file is hashed from disk and must match its RECORD entry (otherwise
    the installation itself is already inconsistent)."""
    sp = Path(site_packages)
    di = find_dist_info(sp, package)
    if di is None:
        raise ManifestError(f"{package} is not installed in {sp} (no .dist-info)")
    rec = di / "RECORD"
    try:
        rows = parse_record(rec.read_text(encoding="utf-8"))
    except OSError as e:
        raise ManifestError(f"cannot read {rec}: {e}") from None
    files: dict[str, str] = {}
    mismatched = []
    for path, digest, _size in rows:
        norm = path.replace("\\", "/")
        if not norm.startswith(package + "/") or "/__pycache__/" in norm or norm.endswith(".pyc"):
            continue
        f = sp / norm
        if not f.is_file():
            mismatched.append(f"missing {norm}")
            continue
        actual = sha256_file(f)
        if digest and actual != digest:
            mismatched.append(f"modified {norm}")
        files[norm] = actual
    if mismatched:
        raise ManifestError("installed files do not match the wheel RECORD: " + ", ".join(mismatched[:10]))
    if not files:
        raise ManifestError(f"RECORD of {di.name} lists no {package} files")
    return files


def verify_files(site_packages: str | os.PathLike, files: dict[str, str]) -> tuple[list[str], list[str]]:
    """Compare installed files against the manifest -> ``(modified, missing)``."""
    sp = Path(site_packages)
    modified, missing = [], []
    for rel, digest in sorted(files.items()):
        f = sp / rel
        if not f.is_file():
            missing.append(rel)
        elif sha256_file(f) != digest:
            modified.append(rel)
    return modified, missing
