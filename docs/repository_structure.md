# Repository structure

This is the planned layout. It follows the brief and adds a small number of folders where a responsibility would otherwise have nowhere to live. Each addition is justified in the table at the end. Folders marked **(planned)** do not exist yet.

```
VoxGuard/
├── .env.example                    template with placeholders only (no secrets)
├── .gitignore
├── CLAUDE.md                       project conventions for Claude Code
├── README.md                       what is implemented, tested, and not
├── backend/
│   ├── main.py                     ASGI entry point: exposes `app`
│   ├── alembic.ini
│   ├── requirements.txt            pinned runtime dependencies
│   ├── requirements-dev.txt        pinned test, lint and security tools
│   ├── requirements-speech.txt     optional: faster-whisper (pinned)
│   ├── migrations/                 Alembic environment and versions (planned)
│   ├── app/
│   │   ├── core/                   settings, structured logging, error handling, security headers
│   │   ├── api/                    routers, middleware, application factory
│   │   ├── auth/                   argon2id passwords, JWT, RBAC, dependencies, rate limits, revocation
│   │   ├── database/               engine and session management, declarative base
│   │   │   └── models/             SQLAlchemy ORM models, one module per domain
│   │   ├── schemas/                Pydantic request and response models
│   │   ├── services/               ingestion, simulator, simulated bank, speech, audit, SIEM exporter, retention, seeding
│   │   ├── monitoring/             monitoring engine (stages A to F), context analyser, metrics
│   │   ├── detection/              normaliser, rule catalogue, classifier, semantic, fusion
│   │   ├── privacy/                Presidio wrapper, custom recognisers, sensitivity, fingerprints, redaction
│   │   ├── policies/               OPA client, Python guard, input builder, version manager, reconciliation
│   │   ├── risk_engine/            explainable scoring
│   │   ├── enforcement/            tool registry, enforcement gate, quarantine
│   │   └── incidents/              incident service, correlation, status workflow
│   └── tests/
│       ├── unit/                   pure logic, no network
│       ├── integration/            PostgreSQL, Redis and OPA containers
│       ├── security/               authorisation matrix, BOLA, authentication bypass, leakage checks
│       ├── load/                   Locust file (planned)
│       └── conftest.py
├── datasets/
│   ├── benign/                     train.jsonl, dev.jsonl (classifier training and tuning only)
│   ├── malicious/                  train.jsonl, dev.jsonl (classifier training and tuning only)
│   └── evaluation/                 held-out adversarial, benign hold-out, labelled PII, scenarios (never used for training)
├── deployment/
│   ├── docker-compose.yml
│   ├── Dockerfile                  backend image, non-root
│   ├── Dockerfile.frontend         multi-stage build served by nginx
│   ├── nginx.conf
│   ├── prometheus/prometheus.yml
│   └── grafana/provisioning/       datasource and dashboard provisioning
├── docs/                           architecture, threat model, invariants, database, API, testing, performance
├── frontend/
│   ├── package.json, package-lock.json, tsconfig.json, vite.config.ts, tailwind.config.ts, index.html
│   └── src/
│       ├── components/             shared UI, charts, badges, tables
│       ├── pages/                  nine pages named in the brief
│       ├── dashboards/             composed analytics views
│       ├── incidents/              incident list, detail and workflow components
│       ├── policies/               policy list, editor and evaluator components
│       ├── services/               typed API client
│       ├── hooks/                  polling and authentication hooks
│       └── types/                  API types
├── opa-policies/
│   ├── authentication.rego
│   ├── privacy.rego
│   ├── authorization.rego
│   ├── tool_execution.rego
│   ├── decision.rego               aggregator with deny-overrides (addition, see below)
│   └── tests/                      `opa test` suites, one per package
├── reports/                        generated evaluation and load test output (git-ignored)
└── scripts/
    ├── generate_datasets.py        deterministic synthetic data generation
    ├── train_detector.py           trains the classifier and exports JSON weights
    ├── seed_demo.py                labelled demonstration data
    ├── run_evaluation.py           adversarial and benign evaluation, writes reports
    ├── verify_traceability.py      checks invariant IDs across docs, Rego and tests
    ├── retention.py                dry-run by default retention purge
    └── check_secrets.py            pattern scan for committed secrets
```

## Additions to the brief's structure and why

| Addition | Reason |
|----------|--------|
| `backend/migrations/` | Alembic needs a home for the migration environment. The brief requires migrations. |
| `backend/app/core/` | Settings, logging and error handling are shared by every module. Putting them in `api/` would invert the dependency. |
| `backend/app/auth/` (also in brief) | Kept separate from `api/` so that authorisation logic can be tested without HTTP. |
| `backend/app/database/` | Engine, session and base are used by every module. The brief lists `database/models` only. |
| `backend/app/enforcement/` | The brief names enforcement as a separate stage. It has its own tool registry and gate. |
| `datasets/evaluation/` | The brief asks for a separate evaluation dataset. Its location makes the separation visible. |
| `opa-policies/decision.rego` | The aggregator makes the deny-overrides rule visible in one file. The brief's four files stay as they are. |
| `opa-policies/tests/` | `opa test` runs on this folder. Keeping the tests apart from the policy source keeps packages clean. |
| `backend/tests/load/` | The brief places Locust under testing. It is a Python file that imports the same test helpers. |
| `reports/` | Generated outputs must not be mixed with source. Git-ignored. |
| `scripts/check_secrets.py` | Supports the secrets requirement (SI-04) with a repeatable check. |

## Responsibilities and dependency direction

Dependencies point inward:

```
api -> services, auth, schemas
services -> monitoring, enforcement, incidents, policies, risk_engine, privacy, detection, database
monitoring -> detection, privacy, policies, risk_engine, enforcement, incidents, database
enforcement -> policies, risk_engine, database, services.bank (through a port)
detection, privacy, risk_engine -> core only (no database, no HTTP)
policies -> core (OPA client uses httpx; guard uses plain data)
```

Detection, privacy and risk scoring are pure functions over data. They do not touch the database or the network. This keeps them unit-testable and makes their latency easy to measure.
