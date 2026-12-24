# CI, security tooling and releases

All of this uses free GitHub features and open-source tools (public repository).

## On every push / pull request (`.github/workflows/python-gui.yml`)

| Job | What it proves |
|---|---|
| `test` | full suite on Ubuntu (Python 3.11, 3.13, 3.15) and Windows (3.11, 3.15) |
| `test-macos` | the same on macOS (3.11, 3.15); runs separately so a macOS runner shortage never blocks the Windows build |
| `lowest-deps` | the **oldest** dependency versions allowed by `requirements*.txt` (uv `--resolution lowest-direct`) still pass |
| `postgres` | PostgreSQL 15 (oldest supported), 18 (docker-compose default) and 19 (newest) |
| `lint` | bandit (code) + pip-audit (known vulnerabilities in the resolved dependencies) |
| `dependency-review` | pull requests: blocks newly added dependencies with high/critical advisories |
| `build` | PyInstaller builds (Windows, Linux) and the native **Setup.exe** (Inno Setup), as artifacts |
| `docker` | image build + smoke test, SPDX SBOM artifact, Grype scan (fails on fixable criticals), results in the Security tab |

Also: `codeql.yml` (CodeQL, `security-extended`, Python and the workflow files), `scorecard.yml` (OpenSSF
Scorecard), `.github/dependabot.yml` (weekly update PRs for pip, the pinned actions and the Docker base image).
All actions are pinned to full commit SHAs (`tests/deploy` checks this); Dependabot updates the pins.

Minimum dependency versions are security floors: they were raised to the first releases without known
advisories (pip-audit), e.g. cryptography 50, PyJWT 2.15, python-multipart 0.0.31, starlette 1.3.1.
One advisory is ignored with a documented reason in the `lint` job (Pillow ImageMath, unused here).

## Making a release (`.github/workflows/python-gui-release.yml`)

1. Set `version` in `pyproject.toml` (and `webcheck_pro/__init__.py`), commit, push.
2. Tag and push: `git tag webcheck-pro-v3.1.0 && git push origin webcheck-pro-v3.1.0`.
3. The workflow builds `WebCheckPro-<ver>-Setup.exe`, the portable zips, the source zip (contains
   `setup_gui.py`), wheel, sdist and `SHA256SUMS`, attaches a signed build-provenance attestation to each
   file and creates a **draft** GitHub Release. Review it on the Releases page and publish.

Users can check that a download was built by this repository's workflow:

```bash
gh attestation verify WebCheckPro-3.1.0-Setup.exe -R <owner>/<repo>
```

Code signing (removes the Windows SmartScreen "unknown publisher" warning) needs a certificate; free
options for open-source projects exist (e.g. SignPath Foundation), but require an application.
