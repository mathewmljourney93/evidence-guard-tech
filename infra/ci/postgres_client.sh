#!/usr/bin/env bash
# Matching PostgreSQL 17 client tools for real backup/restore acceptance.
set -euo pipefail
if [ ! -x /usr/lib/postgresql/17/bin/pg_dump ]; then
  sudo apt-get update
  sudo apt-get install -y postgresql-common
  sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
  sudo apt-get install -y postgresql-client-17
fi
/usr/lib/postgresql/17/bin/pg_dump --version
printf '%s\n' 'EG_POSTGRES_BIN=/usr/lib/postgresql/17/bin' >> "${GITHUB_ENV}"
