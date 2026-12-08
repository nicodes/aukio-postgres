#!/usr/bin/env bash
# Prepares a disposable PostgreSQL for the integration tests: one role per password method the client supports, a
# database, and pg_hba.conf rules that ask md5_user for an md5 password and clear_user for a cleartext one. The official
# image runs this from /docker-entrypoint-initdb.d while it initialises; a server started by hand runs it with PGDATA set
# and psql on the PATH, then reloads its configuration. The passwords are test values for a throwaway server.
set -euo pipefail
psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname postgres <<'SQL'
SET password_encryption = 'scram-sha-256';
CREATE ROLE scram_user LOGIN PASSWORD 'scram-secret';
SET password_encryption = 'md5';
CREATE ROLE md5_user LOGIN PASSWORD 'md5-secret';
SET password_encryption = 'scram-sha-256';
CREATE ROLE clear_user LOGIN PASSWORD 'clear-secret';
CREATE DATABASE shop OWNER scram_user;
SQL
{
  echo "host all md5_user all md5"
  echo "host all clear_user all password"
  cat "$PGDATA/pg_hba.conf"
} > "$PGDATA/pg_hba.conf.new"
mv "$PGDATA/pg_hba.conf.new" "$PGDATA/pg_hba.conf"
