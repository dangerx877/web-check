"""Server admin CLI (the only admin interface; there are no admin HTTP endpoints).
Run on the server, e.g. `docker compose exec api python -m minutelens_api.admin enroll --name "Galaxy S24"`.

  enroll --name <device>       print a one-time enrollment string (valid 10 min, single use, stored only as SHA-256).
                               It is printed to this terminal only and never logged. At most 3 outstanding codes.
  codes revoke                 invalidate all outstanding (unused) enrollment codes
  list                         list enrolled devices
  revoke <device_id>           revoke one device (lost phone); effective on its next request, streams within 60 s
  revoke --all                 revoke every device
  purge                        apply the retention policy now
  purge --device <device_id>   delete a device record and its token hashes
  purge --all-caches           delete all cached news/price/coverage data (devices kept)
  wipe --all                   delete the whole database file (devices, tokens, data)
"""
from __future__ import annotations

import argparse
import os
import sys

from . import timeutil
from .auth import CODE_PREFIX, AuthService
from .config import Settings
from .db import Database
from .errors import ApiError


def safe(s: object) -> str:
    """Escape non-printables (ANSI/OSC sequences etc.) before printing to an operator terminal (SR-24)."""
    text = str(s)
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)


def _fmt(ms: int | None) -> str:
    return timeutil.fmt(timeutil.from_ms(ms)) if ms else "-"


def _confirm(prompt: str, yes: bool) -> bool:
    return yes or input(prompt).strip().lower() == "y"


def main(argv: list[str] | None = None, settings: Settings | None = None, out=None) -> int:
    out = out or sys.stdout
    s = settings or Settings.from_env()
    p = argparse.ArgumentParser(prog="python -m minutelens_api.admin", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--name", required=True)
    c = sub.add_parser("codes")
    c.add_argument("action", choices=["revoke"])
    sub.add_parser("list")
    r = sub.add_parser("revoke")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("device_id", nargs="?")
    g.add_argument("--all", action="store_true")
    r.add_argument("--yes", action="store_true")
    pu = sub.add_parser("purge")
    pg = pu.add_mutually_exclusive_group()
    pg.add_argument("--device")
    pg.add_argument("--all-caches", action="store_true")
    pu.add_argument("--yes", action="store_true")
    w = sub.add_parser("wipe")
    w.add_argument("--all", action="store_true", required=True)
    w.add_argument("--yes", action="store_true")
    a = p.parse_args(argv)

    if a.cmd == "wipe":
        if not _confirm(f"Delete {s.db_path} and its WAL files? [y/N] ", a.yes):
            print("aborted", file=out)
            return 1
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(s.db_path + suffix)
            except FileNotFoundError:
                pass
        print("database deleted", file=out)
        return 0

    db = Database(s.db_path)
    auth = AuthService(db, access_ttl_s=s.access_ttl_s, refresh_ttl_s=s.refresh_ttl_s, enroll_ttl_s=s.enroll_ttl_s)
    now = timeutil.to_ms(timeutil.utcnow())
    try:
        if a.cmd == "enroll":
            try:
                code, exp = auth.create_enrollment_code(a.name, now)
            except ApiError as err:
                print(f"error: {safe(err.message)}", file=out)
                return 2
            print(f"Enrollment for '{safe(a.name)}' (single use, expires {_fmt(exp)}).", file=out)
            if s.public_url:
                print(f"Enrollment string: {s.public_url.rstrip('/')}/#{CODE_PREFIX}-{code}", file=out)
            print(f"Code: {code}", file=out)
            print("In the app: Settings > Connect to server, paste the enrollment string (or URL + code) and confirm "
                  "the host shown.", file=out)
        elif a.cmd == "codes":
            print(f"revoked {auth.revoke_codes(now)} outstanding code(s)", file=out)
        elif a.cmd == "list":
            rows = auth.list_devices()
            if not rows:
                print("no devices", file=out)
            for row in rows:
                state = f"revoked {_fmt(row['revoked_ms'])} ({row['revoke_reason']})" if row["revoked_ms"] else "active"
                print(f"{row['device_id']}\t{safe(row['name'])}\tcreated {_fmt(row['created_ms'])}\t"
                      f"last seen {_fmt(row['last_seen_ms'])}\t{state}", file=out)
        elif a.cmd == "revoke":
            if a.all:
                if not _confirm("Revoke ALL devices? [y/N] ", a.yes):
                    print("aborted", file=out)
                    return 1
                print(f"revoked {auth.revoke_all(now)} device(s)", file=out)
            else:
                ok = auth.revoke_device(a.device_id, now, reason="admin")
                print("revoked" if ok else "no such active device", file=out)
                return 0 if ok else 2
        elif a.cmd == "purge":
            if a.device:
                n = db.purge_device(a.device)
                print(f"deleted {n} device record(s)", file=out)
            elif a.all_caches:
                if not _confirm("Delete all cached news/price/coverage data? [y/N] ", a.yes):
                    print("aborted", file=out)
                    return 1
                db.wipe_market_data()
                db.execute("VACUUM")
                print("caches deleted", file=out)
            else:
                res = db.purge(now, stories_days=s.retention_stories_days, coverage_days=s.retention_coverage_days,
                               bars_days=s.retention_bars_days, quotes_days=s.retention_quotes_days, watch_days=s.retention_watch_days,
                               revoked_device_days=s.retention_revoked_devices_days)
                print(" ".join(f"{k}={v}" for k, v in res.items()), file=out)
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
