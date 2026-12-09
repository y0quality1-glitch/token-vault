#!/bin/sh
# Creates one role and one database per Token Vault service, on first start of the volume.
# Passwords come from the environment (deploy/compose/.env), never from this file.
# Like production, each service can reach only its own database.
# The control plane has two roles (hardening H4a): token_vault owns the tables and runs the
# migrations (DATABASE_MIGRATION_URL); token_vault_app is what the server queries with
# (DATABASE_URL), so row-level security applies to it. The server grants it table rights.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v cp_pw="$CONTROL_PLANE_DB_PASSWORD" -v app_pw="$CONTROL_PLANE_APP_DB_PASSWORD" \
  -v wh_pw="$WEBHOOK_DB_PASSWORD" -v cms_pw="$CMS_DB_PASSWORD" <<'SQL'
CREATE ROLE token_vault LOGIN PASSWORD :'cp_pw';
CREATE ROLE token_vault_app LOGIN PASSWORD :'app_pw' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE token_vault_customer LOGIN PASSWORD :'wh_pw';
CREATE ROLE token_vault_cms LOGIN PASSWORD :'cms_pw';
CREATE DATABASE token_vault OWNER token_vault;
CREATE DATABASE token_vault_customer OWNER token_vault_customer;
CREATE DATABASE token_vault_cms OWNER token_vault_cms;
REVOKE CONNECT ON DATABASE token_vault, token_vault_customer, token_vault_cms FROM PUBLIC;
GRANT CONNECT ON DATABASE token_vault TO token_vault, token_vault_app;
GRANT CONNECT ON DATABASE token_vault_customer TO token_vault_customer;
GRANT CONNECT ON DATABASE token_vault_cms TO token_vault_cms;
SQL
