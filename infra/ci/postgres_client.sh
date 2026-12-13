#!/usr/bin/env bash
# Matching client tools, using only signed Ubuntu/PGDG sources for this installation.
set -euo pipefail
if [ ! -x /usr/lib/postgresql/17/bin/pg_dump ]; then
  client_setup=$(mktemp -d)
  trap 'rm -rf "$client_setup"' EXIT
  chmod 755 "$client_setup"
  mkdir -m 755 "$client_setup/sources"
  cp /etc/apt/sources.list.d/ubuntu.sources "$client_setup/sources/ubuntu.sources"
  curl -fsSL --retry 3 https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    -o "$client_setup/postgresql.asc"
  chmod 644 "$client_setup/postgresql.asc"
  cat > "$client_setup/sources/pgdg.sources" <<SOURCES
Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: noble-pgdg
Components: main
Signed-By: $client_setup/postgresql.asc
SOURCES
  apt_scope=(-o Dir::Etc::sourcelist=/dev/null -o "Dir::Etc::sourceparts=$client_setup/sources")
  sudo apt-get "${apt_scope[@]}" update
  sudo apt-get "${apt_scope[@]}" install -y postgresql-client-17
fi
/usr/lib/postgresql/17/bin/pg_dump --version
printf '%s\n' 'EG_POSTGRES_BIN=/usr/lib/postgresql/17/bin' >> "${GITHUB_ENV}"
