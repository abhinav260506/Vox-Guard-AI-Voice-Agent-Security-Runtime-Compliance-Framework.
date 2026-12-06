# tests/

The challenge layout asks for `tests/`. VoxGuard's automated suites:

| Suite | Path | Run |
|---|---|---|
| Unit, edge-case and invariant tests (no database) | [`../backend/tests/unit/`](../backend/tests/unit/) | `docker build -t voxguard . && docker run --rm voxguard` |
| Integration tests (PostgreSQL and Redis) | [`../backend/tests/integration/`](../backend/tests/integration/) | see the README, "Full stack" |
| Dashboard tests | [`../frontend/src/dashboard.test.ts`](../frontend/src/dashboard.test.ts) | `cd frontend && npm test` |

The invariants covered include:
- Agent isolation (BOLA): another agent's session returns 404.
- Fail closed: a detector failure blocks the message, and Redis being down refuses writes.
- No raw PII in storage.
- Append-only audit log.
- No stack traces in errors.
- Weak or reused secrets are refused at startup.
