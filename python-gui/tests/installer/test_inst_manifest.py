"""Install manifest (atomic writes, validation) and RECORD-based file hashing."""

from __future__ import annotations

import hashlib
import json
import os

import pytest
from inst_helpers import make_site_packages, record_hash

from installer import MANIFEST_NAME
from installer import manifest as M


def test_save_load_roundtrip_atomic(tmp_path, monkeypatch):
    m = M.new_manifest(tmp_path, "3.0.0")
    m["components"] = ["server"]
    calls = []
    real = os.replace
    monkeypatch.setattr(M.os, "replace", lambda a, b: (calls.append((str(a), str(b))), real(a, b)))
    p = M.save_manifest(tmp_path, m)
    assert p == tmp_path / MANIFEST_NAME
    assert calls and calls[0][0].endswith(".tmp") and calls[0][1] == str(p)
    assert not (tmp_path / (MANIFEST_NAME + ".tmp")).exists()
    back = M.load_manifest(tmp_path)
    assert back["components"] == ["server"] and back["version"] == "3.0.0"


def test_failed_write_keeps_previous_manifest(tmp_path, monkeypatch):
    M.save_manifest(tmp_path, M.new_manifest(tmp_path, "1.0"))

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(M.os, "replace", boom)
    with pytest.raises(OSError):
        M.save_manifest(tmp_path, M.new_manifest(tmp_path, "2.0"))
    assert M.load_manifest(tmp_path)["version"] == "1.0"


@pytest.mark.parametrize("content,needle", [
    (None, "missing"), ("{not json", "cannot be read"), (json.dumps({"product": "Other"}), "not a WebCheck Pro"),
    (json.dumps({"product": "WebCheck Pro", "install_location": "/x", "schema": 99}), "newer installer"),
])
def test_load_errors(tmp_path, content, needle):
    if content is not None:
        (tmp_path / MANIFEST_NAME).write_text(content)
    with pytest.raises(M.ManifestError, match=needle):
        M.load_manifest(tmp_path)


def test_record_digest_and_parse():
    data = b"hello"
    assert M.record_digest_to_hex(record_hash(data)) == hashlib.sha256(data).hexdigest()
    assert M.record_digest_to_hex("md5=abc") is None
    rows = M.parse_record('a/b.py,sha256=LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ,5\n"x,y.txt",,\n\n')
    assert rows[0] == ("a/b.py", hashlib.sha256(b"hello").hexdigest(), 5)
    assert rows[1] == ("x,y.txt", None, None)


def test_package_files_and_verify(tmp_path):
    sp = make_site_packages(tmp_path, {"webcheck_pro/__init__.py": b"v=1\n", "webcheck_pro/x/data.json": b"{}",
                                       "otherpkg/mod.py": b"no"})
    files = M.package_files(sp)
    assert set(files) == {"webcheck_pro/__init__.py", "webcheck_pro/x/data.json"}       # only our package, no pyc
    assert files["webcheck_pro/x/data.json"] == hashlib.sha256(b"{}").hexdigest()
    assert M.verify_files(sp, files) == ([], [])
    (sp / "webcheck_pro/__init__.py").write_bytes(b"v=2\n")
    (sp / "webcheck_pro/x/data.json").unlink()
    assert M.verify_files(sp, files) == (["webcheck_pro/__init__.py"], ["webcheck_pro/x/data.json"])


def test_package_files_detects_inconsistent_install(tmp_path):
    sp = make_site_packages(tmp_path, {"webcheck_pro/__init__.py": b"v=1\n"})
    (sp / "webcheck_pro/__init__.py").write_bytes(b"changed")
    with pytest.raises(M.ManifestError, match="do not match the wheel RECORD"):
        M.package_files(sp)
    with pytest.raises(M.ManifestError, match="not installed"):
        M.package_files(tmp_path / "empty")
