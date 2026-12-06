#!/bin/sh
# First-start initialisation for the local PostgreSQL container. Docker runs this once, when the data volume is
# created. It creates the least-privileged application role (voxguard_app) and the integration-test database.
# Schema changes are made later by the owner role (voxguard) through Alembic, never by voxguard_app.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
\set app_password `printf '%s' "$VOXGUARD_APP_DB_PASSWORD"`
CREATE ROLE voxguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'app_password';
CREATE DATABASE voxguard_test OWNER voxguard;
EOSQL
