# Bundled data (webcheck_pro/core/data)

## public_suffix_list.txt

* Content: the Public Suffix List, **unmodified** (only the file extension was changed from `.dat` to
  `.txt` so the existing package-data globs ship it in wheels and PyInstaller builds).
* Source: https://publicsuffix.org/list/public_suffix_list.dat, fetched 2026-12-24 from the
  official mirror https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat
* SHA-256: `7ecd6f01abce58910eafb7c4c6995ef2110c2bb1c492e25744cc0c9f4546d041`
* Licence: Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/), see the header of the file.
* Used by `webcheck_pro/core/psl.py` (`Target.apex`, `Target.public_suffix`).
* Update: replace the file with a fresh copy from the URL above, update the date and hash here, run
  `tests/improve/test_engine_psl.py`.
