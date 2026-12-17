# Public Demo Deployment & Continuous Delivery (`demo.opendrp.dev`)

This guide configures a small single-node VPS (**1 vCPU, 1 GB RAM, 20 GB SSD**) to host the public OpenDRP demo using [docker-compose.demo.yml](../docker-compose.demo.yml) and deploy new releases automatically via [deploy-demo.yml](../.github/workflows/deploy-demo.yml).

## Why a dedicated overlay is used

The default SMB Compose file caps 8 containers at ~5.88 GiB aggregate limits and runs
two Celery processes (`celery-worker` and `celery-beat`). On a 1 GB RAM VPS, `docker-compose.demo.yml` layers on top of `docker-compose.yml` to:

- consolidate Celery Beat + `default,reports,alerts` queues into a single `celery-worker` process (saving ~205 MiB RAM);
- tune PostgreSQL (`shared_buffers=32MB`, `max_connections=40`, `192m` cap) and Redis (`--maxmemory 48mb`, `64m` cap);
- enable `DEMO_MODE=true` for one-click read-only sign-in (`demo@opendrp.dev` with role `viewer`) while blocking password changes, MFA enrolment, and session revocation on that shared account;
- provision seven keyless workers in `connector-core` and `connector-phishing-dnstwist`, plus Shodan and HIBP in `connector-pro` (profile `pro`). Check provider credentials and account approval before enabling collection.

## 1. Provision the VPS (Ubuntu/Debian)

Run these steps once as `root` on the server:

```bash
# 1) Create a 2 GB swapfile (safety margin for dnstwist/PDF bursts)
fallocate -l 2G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab
echo 'vm.swappiness=10' >> /etc/sysctl.conf
sysctl -p

# 2) Install Docker Engine + Compose plugin
curl -fsSL https://get.docker.com | sh

# 3) Create the dedicated SSH deployment user
adduser --disabled-password --gecos "" deploy
usermod -aG docker deploy
install -d -m 755 -o deploy -g deploy /opt/opendrp
```

## 2. Install Caddy for HTTPS (`demo.opendrp.dev`)

Point the `demo.opendrp.dev` DNS `A`/`AAAA` record at the VPS IP, then install Caddy (~20 MiB RAM, automatic Let's Encrypt TLS):

```bash
apt-get update && apt-get install -y caddy
```

Configure `/etc/caddy/Caddyfile`:

```caddyfile
demo.opendrp.dev {
    encode zstd gzip
    reverse_proxy 127.0.0.1:3000 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

Reload Caddy:

```bash
systemctl enable --now caddy
systemctl reload caddy
```

Ensure `APP_ENV=production`, `CORS_ORIGINS=["https://demo.opendrp.dev"]`, `CANONICAL_ORIGIN=https://demo.opendrp.dev`, `HSTS_ENABLED=true`, and `AUTH_COOKIE_SECURE=true` are set in `/opt/opendrp/.env`.

## 3. Initial Stack Setup & Demo Viewer Account

Switch to `deploy`, copy `.env.example` to `/opt/opendrp/.env`, fill in secrets (`POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET_KEY`, `ENCRYPTION_KEY`, plus optional `SHODAN_API_KEY` and `HIBP_API_KEY`), and start the stack once:

```bash
su - deploy
cd /opt/opendrp
# Copy docker-compose.yml, docker-compose.demo.yml, scripts/bootstrap_connectors.py from the repo
docker compose -f docker-compose.yml -f docker-compose.demo.yml pull
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --wait

# Bootstrap connector tokens into .env and recreate connector containers
python3 scripts/bootstrap_connectors.py --connectors phishing-dnstwist,dns-rdap,dns-resolver,dns-tlsprobe,threat-feeds-open,phishing-ctlogs,brand-appstore,phishing-shodan,breaches-hibp --apply
```

Create the admin, read-only demo viewer, and starter demo assets in one command (`DEMO_MODE=true` is required):

```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml exec -T backend python -m scripts.seed_demo
```

Note: every run of `Deploy Demo` performs a full hard reset (`docker compose down -v --remove-orphans`) on the demo VPS, re-bootstraps the 9 connector tokens (`--rotate --apply`), runs `python -m scripts.seed_demo` to recreate `demo@opendrp.dev` plus the starter demo assets (`hibp-integration-tests.com`, `pwned`, `Have I Been Pwned`), and prunes unused images (`docker image prune -f`). Optional `DEMO_ADMIN_EMAIL` and `DEMO_ADMIN_PASSWORD` entries in `.env` will automatically recreate the private admin account on every deploy.

## 4. Configure GitHub Actions SSH CD

Generate a dedicated `ed25519` key pair for GitHub Actions (from your workstation):

```bash
ssh-keygen -t ed25519 -C "opendrp-github-cd" -f opendrp_demo_cd -N ""
```

Append the public key `opendrp_demo_cd.pub` to `/home/deploy/.ssh/authorized_keys` (`chmod 600`) on the VPS, and capture the host fingerprint from your workstation (replace `22222` with your SSH port if different):

```bash
ssh-keyscan -p 22222 -H demo.opendrp.dev
```

Create a GitHub Environment named **`demo`** in **Settings → Environments** with the following secrets:

| Secret | Value |
|---|---|
| `DEMO_SSH_HOST` | `demo.opendrp.dev` (or the VPS IPv4) |
| `DEMO_SSH_PORT` | SSH port (e.g. `22` or `22222`) |
| `DEMO_SSH_USER` | `deploy` (or your dedicated deploy user) |
| `DEMO_DEPLOY_DIR` | `/opt/opendrp` |
| `DEMO_SSH_KEY` | Full contents of private key `opendrp_demo_cd` |
| `DEMO_SSH_KNOWN_HOSTS` | Output of `ssh-keyscan -p <PORT> -H <HOST>` |
| `DEMO_ADMIN_EMAIL` | *(Optional)* Private admin account email provisioned by `seed_demo` on every deploy (overrides `.env` on the VPS) |
| `DEMO_ADMIN_PASSWORD` | *(Optional)* Private admin account password provisioned by `seed_demo` on every deploy (overrides `.env` on the VPS) |

Remove the local private key `opendrp_demo_cd` once saved in GitHub Secrets. For each published regular release, the workflow checks out its exact tag before copying files. A manual `latest` request resolves to the latest published release. The smoke check reports provider failures as warnings and fails on application errors, version drift, degraded audit, or silent connectors. This workflow resets demo volumes and must only target the disposable demo host. Every successful `Release` tag run will now automatically deploy `docker-compose.yml` + `docker-compose.demo.yml` to the VPS and prune unused images (`docker image prune -f`) to stay within the 20 GB SSD budget.
