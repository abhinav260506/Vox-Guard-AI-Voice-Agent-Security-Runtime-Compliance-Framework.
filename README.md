# VoxGuard

VoxGuard is a defensive security platform for autonomous AI voice agents. It watches conversations, detects security violations, decides whether sensitive operations may proceed, records tamper-evident evidence, raises incidents, and exports events to a SIEM.

> **Status: in development.** This README is an interim version. The final README, written in Phase 16, will state exactly what is implemented, what is tested, and what is not. Phase status is in [docs/implementation_plan.md](docs/implementation_plan.md).

## What this project is not

- It is not a voice agent. The bundled simulator is a deterministic test double.
- It is not a banking system. The bank is a synthetic, database-backed simulation with no network calls and no real money.
- It is not production-ready. No production-scale performance is claimed without load-test evidence.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat_model.md)
- [Security invariants](docs/security_invariants.md)
- [Database design](docs/database_design.md)
- [Repository structure](docs/repository_structure.md)
- [Dependencies and licences](docs/dependencies.md)
- [Implementation plan and status](docs/implementation_plan.md)
- [Risk register](docs/risk_register.md)
- [Requirements traceability](docs/requirements_traceability.md)

## Setup

Setup instructions are written during Phase 2 and verified then. Until then, the documents above describe the design.
