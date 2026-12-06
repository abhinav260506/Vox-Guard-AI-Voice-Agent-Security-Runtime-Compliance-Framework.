# Dependencies and licences

Status: Phase 0 list. Exact versions are pinned in `backend/requirements*.txt` and `frontend/package-lock.json` during Phase 2, after each package has installed and imported successfully on this machine. Until then, no version below is a claim about what is installed.

Environment: Windows 11, Python 3.12.10 (`py -3.12`), Node.js 22.11.0, Docker Desktop 28.4.0. Python 3.13 is also installed on this machine and is not used for VoxGuard.

## 1. Runtime (backend)

| Package | Purpose | Licence (to confirm from installed metadata in Phase 2) |
|---------|---------|-------------------------------------------------------|
| fastapi | HTTP API | MIT |
| starlette | Pulled in by FastAPI | BSD-3-Clause |
| pydantic, pydantic-settings | Schemas and settings | MIT |
| uvicorn | ASGI server (no uvloop on Windows) | BSD-3-Clause |
| sqlalchemy (2.x) | ORM and connection pooling | MIT |
| asyncpg | Async PostgreSQL driver | Apache-2.0 |
| alembic | Migrations | MIT |
| redis (redis-py) | Rate limiting and revocation | MIT |
| argon2-cffi | argon2id password hashing | MIT |
| pyjwt | JWT encode and decode (HS256 only) | MIT |
| httpx | OPA client and tests | BSD-3-Clause |
| python-multipart | Audio upload parsing | Apache-2.0 |
| prometheus-client | Metrics | Apache-2.0 |
| presidio-analyzer | PII recognition framework | MIT |
| presidio-anonymizer | Redaction operators (optional use) | MIT |
| spacy | NLP pipeline used by Presidio | MIT |
| en_core_web_sm | spaCy English model used by Presidio (see section 4) | MIT (wheel metadata to confirm) |
| phonenumbers | Phone number parsing for Presidio | Apache-2.0 |
| numpy 2.5.5 | Used by the training script (`scripts/train_detector.py`) and required by scipy. VoxGuard runtime code does not import it: classifier inference is plain Python. Phase 6 spaCy also depends on numpy (to confirm when spaCy is installed) | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 (installed metadata) |

Runtime inference for the TF-IDF classifier and the semantic fallback is written in plain Python over JSON weights, so neither numpy, scipy nor scikit-learn is needed at runtime.

## 2. Training and development (not deployed in the runtime image)

| Package | Purpose | Licence |
|---------|---------|---------|
| scipy 1.18.1 (direct pin) | Training only: the L-BFGS-B optimiser (`scipy.optimize.minimize`) that fits the logistic regression. The `scipy.datasets` package is never imported | BSD (installed metadata gives only the classifier "BSD License") |

| pytest, pytest-asyncio, pytest-cov | Tests | MIT, Apache-2.0, MIT |
| ruff | Lint and format | MIT |
| bandit | Python static security analysis | Apache-2.0 |
| pip-audit | Dependency vulnerability scan (PyPI advisories) | Apache-2.0 |
| locust | Load testing | MIT |
| faker (optional) | Not required. Synthetic data is generated without it | MIT |

scikit-learn 1.9.1, joblib 1.6.0, cloudpickle 3.1.3, narwhals 2.30.0 and threadpoolctl 3.8.0 were training-only dependencies until Phase 5 removed them (see the policy item 4 status below).

**Policy item 4 (section 7): remediated, not closed.** Item 4 says not to add packages that load pickled or executable model formats. Phase 5 removed the packages item 4 was raised for: scikit-learn 1.9.1, joblib 1.6.0, cloudpickle 3.1.3, narwhals 2.30.0 and threadpoolctl 3.8.0. They were pulled in only by scikit-learn, which only the training script used. The training script now fits the vectoriser and the logistic regression with numpy and scipy, and the model is still written as JSON. `backend/tests/unit/test_detection_model_artefact.py` fails if any of the five is pinned again. Its source checks walk the syntax tree and flag pickle-family, joblib, cloudpickle, sklearn and dill imports, `eval` and `exec`, unsafe yaml loaders, `allow_pickle=True` and `scipy.datasets`. Every pin in `backend/requirements.lock.txt` has sha256 hashes (72 pins).

numpy 2.5.5 and scipy 1.18.1 remain as the training stack. Neither loads pickles unless code asks it to: `numpy.load` unpickles only with `allow_pickle=True`, and the `scipy.datasets` fetchers call `pickle.load` on downloaded files. VoxGuard calls neither (risk R-38). Whether numpy and scipy satisfy item 4 is for the project owner to decide. A strict reading of item 4 would also exclude numpy, so the owner may need to narrow the wording. Until the owner records the decision here, item 4 stays open. Phase 6 must check spaCy and `en_core_web_sm` under item 4 before they are added.

## 3. Optional heavy components

| Component | Purpose | Size (approximate, to measure) | Licence | Default state |
|-----------|---------|--------------------------------|---------|---------------|
| faster-whisper (and CTranslate2) | Speech-to-text | Package tens of MB; model `tiny.en` about 75 MB, downloaded on first use | MIT | Not installed. Audio endpoints return 503 |
| torch (CPU build) | Required by sentence-transformers | Roughly 200 MB wheel | BSD-3-Clause | Not installed |
| sentence-transformers | Semantic embeddings | Package small; needs torch | Apache-2.0 | Not installed. Semantic detector uses the TF-IDF fallback |
| all-MiniLM-L6-v2 model | Sentence embedding model | About 90 MB (to measure) | Apache-2.0 (model card to confirm) | Not downloaded |
| transformers | Only if a transformer classifier is added | Large | Apache-2.0 | Not used |

Whisper, PyTorch and Transformers are large. The brief requires that text-mode testing works without them. This is the default, and every test that needs them is marked and reports its skip reason.

## 4. spaCy model choice for Presidio

Choice: `en_core_web_sm` (spaCy 3.8 series).

- Licence: MIT, according to the published metadata of the model. The installed wheel's `METADATA` file will be checked in Phase 6 and the result recorded there.
- Size: about 12.8 MB for the wheel (from a third-party mirror; to be confirmed from the wheel that is installed).
- Why this one: it is free, small enough for the backend image and for test runs, and works with Presidio's default NER configuration when set explicitly.
- Trade-off: PERSON recall is lower than with `en_core_web_lg` (about 560 MB). Phase 6 measures PERSON recall on a labelled synthetic set and reports it. Structured identifiers (cards, PAN, Aadhaar, IBAN, email, phone) rely on pattern and checksum recognisers and are not affected by the model choice.

## 5. Infrastructure containers

| Image | Tag (planned) | Purpose | Licence note |
|-------|---------------|---------|--------------|
| `postgres` | `16-alpine` | System of record | PostgreSQL License |
| `redis` | `7.2-alpine` | Rate limits, revocation | Redis 7.2 is BSD-3-Clause. Redis 7.4 and later are source-available under other licences, so 7.2 is pinned on purpose |
| `openpolicyagent/opa` | Exact version with `-static` suffix, verified by `docker pull` in Phase 8 | Policy decision point | Apache-2.0 |
| `prom/prometheus` | Exact version, verified in Phase 16 | Metrics | Apache-2.0 |
| `grafana/grafana` | Exact version, verified in Phase 16 | Dashboards | AGPL-3.0 (open source). Used locally, not distributed |
| `ghcr.io/zaproxy/zaproxy` | `stable`, pinned by digest when used | DAST baseline scan | Apache-2.0 |
| `node` (build stage) | `22-alpine` | Frontend build | MIT |
| `nginx` | `alpine` (verified) | Frontend static server | BSD-2-Clause |
| `python` | `3.12-slim` | Backend image base | PSF |

Note on `openpolicyagent/opa` tags: the tag search in Phase 0 did not confirm a `latest-static` tag. Phase 8 checks the actual tags with `docker pull` and pins the version that exists.

## 6. Frontend

| Package | Purpose | Licence |
|---------|---------|---------|
| react, react-dom | UI | MIT |
| typescript | Types | Apache-2.0 |
| vite | Build and dev server | MIT |
| tailwindcss | Styling | MIT |
| recharts | Charts | MIT |
| react-router-dom | Routing | MIT |
| vitest (dev) | Unit tests for pure functions | MIT |
| eslint and typescript-eslint (dev) | Lint | MIT |

## 7. Policy for adding dependencies

1. Justify the package in this file before adding it.
2. Pin the exact version, add it to the lock file, and record the licence.
3. Run `pip-audit` or `npm audit` and record the result in `docs/security_testing.md`.
4. Do not add packages that load pickled or executable model formats.
