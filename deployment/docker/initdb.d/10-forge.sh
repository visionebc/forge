#!/bin/bash
# FORGE connects as an ordinary role that owns its database, never as the PostgreSQL superuser.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -v pw="$(cat /run/secrets/db_password)" -U postgres <<'SQL'
CREATE ROLE forge LOGIN PASSWORD :'pw';
CREATE DATABASE forge OWNER forge;
SQL
