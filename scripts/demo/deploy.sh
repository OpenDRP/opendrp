#!/usr/bin/env bash
# Run only on the dedicated demo VPS, from the active installation's root.
set -euo pipefail
umask 077
slot=$1
version=$2
[[ $slot =~ ^demo-[0-9]+-[0-9]+$ && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
root=$(pwd -P)
dir="$root/.demo/$slot"
test -s "$root/.env"
test -s "$dir/docker-compose.yml"
IFS= read -r credentials
test -n "$credentials"
exec 9>"$root/.demo/lock"
flock -n 9
previous=$root
if [[ -L .demo/current ]]; then
  previous=$(realpath .demo/current)
  [[ $previous == "$root"/.demo/demo-* ]]
fi

old() (
  trap - ERR
  cd "$previous"
  files=(-f docker-compose.yml -f docker-compose.demo.yml)
  if [[ $previous != "$root" ]]; then
    files+=(-f showcase.yml)
  fi
  docker compose "${files[@]}" "$@" </dev/null
)
next() (
  trap - ERR
  cd "$dir"
  docker compose -f docker-compose.yml -f docker-compose.demo.yml -f showcase.yml "$@"
)
# Require an already provisioned public demo. Never reset an ordinary install.
url=http://127.0.0.1:3000
curl -fsS "$url/api/v1/auth/demo-status" | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin).get("enabled") is not True)'
running=$(old ps --services --status running)
grep -qx postgres <<<"$running"
grep -qx backend <<<"$running"
mapfile -t services <<<"$running"
test ! -e "$dir/.env"
cp "$previous/.env" "$dir/.env"
chmod 600 "$dir/.env"
sed -i -E '/^(OPENDRP_VERSION|COMPOSE_PROJECT_NAME|DEMO_SLOT|DEMO_ADMIN_PASSWORD|DEMO_ADMIN_EMAIL|OPENDRP_IMAGE_PREFIX|COMPOSE_PROFILES|JWT_SECRET_KEY)=/d' "$dir/.env"
printf '\nOPENDRP_VERSION=%s\nCOMPOSE_PROJECT_NAME=%s\nDEMO_SLOT=%s\nJWT_SECRET_KEY=%s\n' \
  "$version" "$slot" "$slot" "$(openssl rand -hex 48)" >> "$dir/.env"
touch "$dir/index.html"
next config --quiet
front=$(next config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["frontend"]["image"])')
verify_args=()
if [[ ${3:-} == --candidate ]]; then
  [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
  [[ "$front" == "localhost/opendrp-ci/frontend:$version" ]]
  verify_args+=(--candidate)
else
  [[ "$front" =~ ^ghcr.io/opendrp/opendrp/frontend@sha256:[0-9a-f]{64}$ ]]
  next pull postgres redis backend frontend celery-worker </dev/null
fi
docker run --rm --network none --entrypoint cat "$front" /usr/share/nginx/html/index.html \
  | sed 's|<div id="root">|<aside role="note" class="bg-primary text-primary-foreground text-center text-sm py-1">Synthetic demo data · No live monitoring</aside><div id="root">|' > "$dir/index.html"
grep -q 'Synthetic demo data' "$dir/index.html"
chmod 644 "$dir/"*.py "$dir/index.html"
# Keep old images and volumes. Reserve space for the database snapshot and new data.
test "$(df -Pk "$dir" | awk 'NR==2 {print $4}')" -gt 1048576
backup="$dir/previous"
mkdir -m 700 "$backup"
cp "$previous"/{.env,docker-compose.yml,docker-compose.demo.yml} "$backup/"
old images -q > "$backup/image-ids"
printf '%s\n' "$previous" > "$backup/directory"
printf '%s\n' "${services[@]}" > "$backup/services"
rollback() {
  trap - ERR
  echo 'Demo rollout failed. Restoring the previous project with its original volumes.' >&2
  next down --remove-orphans </dev/null || true
  old up -d --no-build --pull never --wait "${services[@]}"
  curl -fsS "$url/api/v1/ready" >/dev/null
  exit 1
}
trap rollback ERR
# Stop writers first. A failure before cutover leaves the old volumes available.
for service in "${services[@]}"; do
  if [[ $service != postgres && $service != redis ]]; then
    old stop "$service"
  fi
done
old exec -T postgres sh -ec 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > "$backup/database.dump"
docker exec -i "$(old ps -q postgres)" pg_restore --list < "$backup/database.dump" > "$backup/contents"
test -s "$backup/contents"
old down --remove-orphans
next up -d --no-build --pull never --wait postgres redis backend </dev/null
printf '%s\n' "$credentials" | next exec -T backend python -c '
import asyncio, json, os, sys
from scripts.seed_showcase import main
account = json.load(sys.stdin)
os.environ.update(DEMO_ADMIN_EMAIL=account["email"], DEMO_ADMIN_PASSWORD=account["password"])
asyncio.run(main())'
next up -d --no-build --pull never --wait celery-worker frontend </dev/null
printf '%s\n' "$credentials" | python3 "$dir/verify.py" "$url" "$version" "${verify_args[@]}"
unset credentials
ln -s "$dir" "$dir/accepted"
mv -Tf "$dir/accepted" "$root/.demo/current"
trap - ERR
echo "Verified $slot. Previous database and offline volumes retained."
