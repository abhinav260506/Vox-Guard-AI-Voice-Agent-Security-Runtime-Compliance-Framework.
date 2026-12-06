# Security testing

Results of security checks, recorded when they are run. Dependency audits follow item 3 of the policy in [dependencies.md](dependencies.md), section 7.

## Dependency audit

| Date | Phase | Command | Scope | Result |
|------|-------|---------|-------|--------|
| 2026-12-06 | 5 (before the policy item 4 remediation) | `backend\.venv\Scripts\pip-audit.exe -r backend\requirements.lock.txt --no-deps --disable-pip --progress-spinner off` (run from the repository root) | All 77 pinned entries in `backend\requirements.lock.txt`, including scikit-learn 1.9.1, scipy, joblib, threadpoolctl, narwhals, cloudpickle and numpy | No known vulnerabilities found (exit 0) |
| 2026-12-06 | 5 (after the policy item 4 remediation) | `backend\.venv\Scripts\pip-audit.exe -r backend\requirements.lock.txt --no-deps --disable-pip --progress-spinner off` (run from the repository root) | All 72 pinned entries in the hashed `backend\requirements.lock.txt`. scikit-learn, joblib, cloudpickle, narwhals and threadpoolctl are no longer pinned | No known vulnerabilities found (exit 0) |

Notes on the run:

- The default `pip-audit -r` run, without `--no-deps --disable-pip`, failed in this environment. It builds a temporary virtual environment with `ensurepip`, and that step exited with an error. The audit above checks the pinned versions in the lock file directly. Every entry in the lock is pinned with `==`, so the result covers the same versions.
- `pip-audit` prints two advisory lines on every `--no-deps` run, whatever the lock contains: that `--no-deps` is supported but users are encouraged to fully hash their pins, and a `pip-compile` suggestion (`backend\.venv\Lib\site-packages\pip_audit\_cli.py` lines 490-498). They are not findings. The first run used a lock file without hashes. Since the remediation, `backend\requirements.lock.txt` has a sha256 hash for every pin, which `test_every_locked_package_is_pinned_with_sha256_hashes` checks.
- Not yet recorded here: `bandit`, `npm audit` and secret scanning (R-09, R-10).
