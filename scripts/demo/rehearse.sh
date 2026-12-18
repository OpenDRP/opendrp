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
  bash .demo/demo-1-1/deploy.sh demo-1-1 "$version"
test -s .demo/current/previous/database.dump
docker volume inspect opendrp-postgres-data >/dev/null
