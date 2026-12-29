# security-review agent log

## Phase 1: design review (2026-12-28)

**What I did:** I read REQUIREMENTS.md, contract/CONTRACT.md, providers/base.py, docs/agents/README.md, the root
Gradle files and .gitignore. When I reviewed, no implementation code existed in `android/` or `backend/` beyond
`base.py` and a local `.venv`. I wrote a STRIDE threat model and findings SR-01 to SR-32 in `docs/security-review.md`.

**Commands and tools used:**
- `cat` and `find` over the repo. This was read-only. I wrote no code, made no commits and edited no files other than
  these two.
- Fetched live on 2026-12-28:
  - developer.android.com security-crypto release notes. Result: all APIs deprecated since 1.1.0-alpha07, stable
    1.1.0 shipped 2025-07-30.
  - Backup best-practices page.
  - Network Security Configuration page. Result: CT is opt-in on API 36 and on by default for apps targeting 37;
    pinning guidance.
- Failed: `mas.owasp.org` and `owasp.org` returned ENOTFOUND, because the sandbox network policy blocks them. I cited
  MASVS v2.1 and ASVS 5.0.0 at chapter level from memory. They were not re-fetched.

**Result:**
- 5 High: SR-01, SR-02, SR-05, SR-06, SR-07.
- 15 Medium: SR-03, SR-04, SR-08 to SR-20.
- 8 Low and 4 Info.

**Open:**
- The lead needs to apply the contract changes and route each finding to its owner.
- Phase 2 (code review) is pending.
- The OWASP citations should be re-verified if the host gets allowed.

## Phase 2: code review (2026-12-28)

**What I did:** I verified SR-01 to SR-32 against the code, not the agents' notes, and looked for new issues across the
backend, the Finnhub websocket path, deploy, Android sources, the merged release manifest, release APK dex strings and
git history. The results are in `docs/security-review.md`, section "Phase 2". This was read-only: no Gradle runs
(release-qa was building), no commits, and only these two files edited.

**Commands:**
- `backend/.venv/bin/python -m pytest -q`: 298 passed.
- `pip-audit --no-deps --disable-pip -r backend/requirements.lock`: no known vulnerabilities.
- `bandit -q -r minutelens_api`: only false positives; triaged in the review.
- A `logsafe.redact` probe on Finnhub token forms, and `Registry.load({}).allowed_hosts()`.
- `git log -p --all -- minutelens` grepped for key shapes: clean.
- `unzip` + `strings` on `app-release-unsigned.apk`.

**Blocked:** `api.osv.dev` (HTTP 403 from the sandbox policy). `osv-scanner`, `gitleaks` and `trufflehog` are not
installed. So I could not check the Android dependency CVEs with a tool.

**Result:**
- Phase 1: 28 Fixed, 4 Partially (SR-10, SR-19, SR-20, SR-29), 0 Open.
- New: 1 Medium (SR-33, Finnhub call budget and shared rate limit), 9 Low (SR-34 to SR-42), 3 Info (SR-43 to SR-45).
- No High.

**Open:** route SR-33 (service-api, price-feed), SR-19 CT (android-app), and SR-19 signature/hashes plus SR-20 Gradle
verification and locking (release-qa, android-app, lead).
