#!/usr/bin/env bash
# Run the middleware on your Mac against the dev or the prod-copy database.
#
#   ./scripts/run-local.sh dev     database: agentdna       (settings from .env)
#   ./scripts/run-local.sh prod    database: agentdna_prod  (email turned off)
#
# .env is never changed. Both databases live in the local Postgres that
# DATABASE_URL in .env points to.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  dev)  db=agentdna ;;
  prod) db=agentdna_prod ;;
  *)    echo "usage: $0 dev|prod" >&2; exit 1 ;;
esac

url=$(sed -nE 's/^DATABASE_URL=//p' .env | tail -1 | tr -d '"'\''' )
if [[ ! "$url" =~ @(localhost|127\.0\.0\.1)(:[0-9]+)?/ ]]; then
  echo "DATABASE_URL in .env is not on localhost. Stopping." >&2
  exit 1
fi
DATABASE_URL=$(printf '%s' "$url" | sed -E "s#(@[^/]+/)[^?]+#\1${db}#")
export DATABASE_URL

if [[ "$db" == agentdna_prod ]]; then
  # The copy holds real people's addresses. An empty key disables the mailer;
  # godotenv does not overwrite a variable that is already set, even to "".
  export RESEND_API_KEY=""
fi

echo "Starting on database: ${db}"
exec go run .
