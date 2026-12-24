# Bundled CPython HTML parser

| File | Source | Licence |
|---|---|---|
| `parser.py` | CPython `Lib/html/parser.py`, branch 3.13, commit c71055169118 | PSF License Version 2 (`LICENSE.txt`) |
| `_markupbase.py` | CPython `Lib/_markupbase.py`, same commit | PSF License Version 2 |

**Why:** python.org stopped publishing binary installers for 3.11 at 3.11.9 and for 3.12 at 3.12.10, so
Windows and macOS users (and GitHub's setup-python on those runners) get a standard-library HTML parser
without the fix for CVE-2025-6069 and related issues: malformed markup such as `"<a " * 10000` takes
about 10 s (quadratic) instead of milliseconds. WebCheck Pro parses hostile pages, so every module uses
this copy on every interpreter, which keeps behaviour identical across platforms.

**Only change:** `import _markupbase` became `from . import _markupbase` in `parser.py`.

**Refresh:** copy both files again from the newest CPython maintenance branch, re-apply the one-line
change, update the commit above, and run `tests/test_hardening.py`, `tests/fuzz` and `tests/improve`.
