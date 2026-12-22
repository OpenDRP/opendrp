# Public Demo Deployment & Continuous Delivery (`demo.opendrp.dev`)

This guide configures a small single-node VPS (**1 vCPU, 1 GB RAM, 20 GB SSD**) to host the public OpenDRP demo using [docker-compose.demo.yml](../docker-compose.demo.yml) and deploy new releases automatically via [deploy-demo.yml](../.github/workflows/deploy-demo.yml).

## Why a dedicated overlay is used

The [public showcase overlay](../scripts/demo/showcase.yml) adds isolated volumes and a synthetic dataset to the small VPS configuration. Only the web application, database, broker and report worker run. There are no scheduled scans or live provider calls. A visible notice distinguishes simulated findings from real monitoring. The shared viewer receives empty session and security histories. Only administrators can open audit logs or the user directory.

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

## 3. Prepare the dedicated host

The workflow updates an **existing** demo. It requires Linux, Docker Compose v2, Bash, flock, OpenSSL, curl, Python 3 and enough disk for both installations. On a new host, provision the release Compose files and a private production `.env` as described above. Set `DEMO_MODE=true`, pin the version and start only PostgreSQL, Redis, the backend and frontend. Keep public traffic closed until the first successful showcase deployment. The host must answer the local demo-status check on port 3000.

Do not use the development seed command or enable external providers. The v0.11.1 demo creates two users, 24 assets, 40 DNS observations, 45 phishing findings, 24 breach records and 12 exposure observations. It also includes 10 brand findings, 6 code leak examples and 12 threat feed entries. The five job histories contain 90 completed jobs over 30 days, including three downloadable PDF reports. The v0.11.0 demo keeps its original dataset. Dates move with the deployment day. No previous visitors or accounts are imported.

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
| `DEMO_ADMIN_EMAIL` | Private demo administrator, distinct from the viewer |
| `DEMO_ADMIN_PASSWORD` | Private administrator password |

## 5. Release, verification and recovery

Deploy Demo runs after a successful platform Release push, or manually from main for a supported version. The GitHub runner resolves the image digests once, rehearses the switch with generated credentials and restores the database dump into a separate database before reaching the VPS. Only for a published v0.11.0 deployment, the demo mounts the reviewed guest privacy handlers and showcase seeder read-only over the original tagged backend. Later releases must include these files. The published images and tags stay unchanged.

The script pulls images before downtime, stops writers and checks the PostgreSQL dump inventory. It retains the previous volumes, images and private configuration. It switches to new volumes and tests both roles, including two independent guest sign-ins and PDF downloads. Starting with v0.11.1, the checks require showcase mode for both roles and `is_demo_guest` only for the guest. They also verify all five job histories, sample findings and links between jobs and reports. The local v0.12.1 candidate uses these bundled checks and handlers. Review the [new terms](../LICENSING.md) before switching the public demo and keep the previous pinned deployment available for rollback. A failed switch stops the candidate and attempts to start the previous services. On success, `.demo/current` points to the active directory under the deployment root. Use all three Compose files there, in order — docker-compose.yml, docker-compose.demo.yml and showcase.yml.

Keep the private `previous/` directory restricted to the deployment account. It contains the dump, the old configuration, the previous directory and the list of running services. Treat these files and retired volumes as sensitive. Check free space before deployments and remove obsolete backups and unused volumes under your retention policy after acceptance. The workflow does not prune unrelated Docker resources. Verify a full restore separately before relying on the dump.
