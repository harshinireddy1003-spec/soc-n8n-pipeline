#!/bin/bash
# Runs once, when the database is first created.
# Creates the least-privilege login that n8n uses. Its password comes from a Docker secret file.
set -euo pipefail

N8N_PW="$(tr -d '\r\n' < /run/secrets/pg_n8n_password)"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v n8n_pw="$N8N_PW" <<'EOSQL'
CREATE ROLE soc_n8n LOGIN PASSWORD :'n8n_pw' CONNECTION LIMIT 20;
COMMENT ON ROLE soc_n8n IS 'n8n workflows: read/insert/update the SOC buffer, no DDL, deletes only through soc.run_retention()';
ALTER ROLE soc_n8n SET statement_timeout = '120s';
ALTER ROLE soc_n8n SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE soc_n8n SET timezone = 'UTC';
REVOKE ALL ON DATABASE soc FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE soc TO soc_n8n;
EOSQL
