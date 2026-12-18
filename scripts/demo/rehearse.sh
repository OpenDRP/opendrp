#!/usr/bin/env bash
# Only on a disposable GitHub-hosted runner. No VPS credentials.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
version=$1
source_dir=$(realpath "$2")
work=$(mktemp -d)/demo-test
mkdir "$work"
cd "$work"
umask 077
cp "$source_dir"/docker-compose*.yml .
mkdir -p .demo/demo-1-1
cp "$source_dir"/* .demo/demo-1-1/
cat > .env <<EOF
APP_ENV=test
POSTGRES_USER=opendrp
POSTGRES_DB=opendrp
POSTGRES_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
JWT_SECRET_KEY=$(openssl rand -hex 48)
ENCRYPTION_KEY=$(openssl rand -base64 32 | tr '+/' '-_')
CORS_ORIGINS=["http://localhost:3000"]
AUTH_COOKIE_SECURE=false
TRUSTED_PROXY_IPS=127.0.0.1,::1
UVICORN_FORWARDED_ALLOW_IPS=127.0.0.1
OPENDRP_NETWORK_SUBNET=172.18.0.0/16
OPENDRP_VERSION=$version
DEMO_MODE=true
EOF
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --no-build -d --wait postgres redis backend frontend
printf '{"email":"demo-owner@example.org","password":"Aa9!%s"}\n' "$(openssl rand -hex 16)" | \
  bash .demo/demo-1-1/deploy.sh demo-1-1 "$version" "${3:-}"
test -s .demo/current/previous/database.dump
docker volume inspect opendrp-postgres-data >/dev/null
# Prove the retained backup is restorable before the runner is discarded.
cd .demo/current
compose=(docker compose -f docker-compose.yml -f docker-compose.demo.yml -f showcase.yml)
"${compose[@]}" exec -T postgres sh -ec 'createdb -U "$POSTGRES_USER" demo_restore'
"${compose[@]}" exec -T postgres sh -ec 'pg_restore -U "$POSTGRES_USER" --exit-on-error -d demo_restore' < previous/database.dump
"${compose[@]}" exec -T postgres sh -ec 'psql -U "$POSTGRES_USER" -d demo_restore -Atc "select version_num from alembic_version"' | grep -q .
# Return to the original project and check that its own database comes back.
"${compose[@]}" down
cd "$work"
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --no-build --pull never -d --wait postgres redis backend frontend
curl -fsS http://127.0.0.1:3000/api/v1/ready >/dev/null
