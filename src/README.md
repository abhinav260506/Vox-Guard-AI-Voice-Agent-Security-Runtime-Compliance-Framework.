# src/

The challenge layout asks for `src/`. VoxGuard's source code lives in two packages:

| Package | Path | Contents |
|---|---|---|
| Backend (Python) | [`../backend/app/`](../backend/app/) | API, detection, privacy, monitoring, security, services, database models |
| Dashboard (TypeScript) | [`../frontend/src/`](../frontend/src/) | React SOC console |

They stay in place because the import paths, Alembic migrations and pytest configuration depend on
`backend/app`. Moving them would risk breaking verified tests.
