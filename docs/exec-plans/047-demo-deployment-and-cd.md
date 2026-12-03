# Plan 047 — Small-VPS Demo Overlay, One-Click Viewer Demo, and SSH CD

**State:** done — implemented and locally verified on `feat/plan-047-demo-and-cd`.

## Goal

Package OpenDRP so it runs reliably on a small VPS (**1 vCPU, 1 GB RAM, 20 GB SSD**) for `https://demo.opendrp.dev` with one-click read-only viewer access and automated GitHub Actions CD over SSH:

1. **Small-footprint Compose overlay (`docker-compose.demo.yml`):** Consolidate Celery Beat + `default,reports,alerts` into one worker process, shrink PostgreSQL/Redis memory budgets and log rotation, and enable the 4 keyless connectors plus `connector-phishing-shodan` and `connector-breaches-hibp`.
2. **One-click read-only demo viewer (`DEMO_MODE`):** Add opt-in `DEMO_MODE` and `DEMO_VIEWER_EMAIL` settings (disabled by default in production), `GET /api/v1/auth/demo-status`, `POST /api/v1/auth/demo-login`, mutation guards blocking password/MFA/session changes on the shared demo viewer account, and a login-page button **`Explore Live Demo (Read-only Viewer)`**.
3. **SSH CD & VPS runbook:** Add `.github/workflows/deploy-demo.yml` (triggered on successful `Release` workflow runs or `workflow_dispatch`) and `docs/demo-deployment.md` covering swap, Caddy HTTPS termination, demo account setup, and GitHub Environment secrets.

## Plan of Work

| Area | Files | Change |
|---|---|---|
| Demo auth config & routes | `backend/app/core/config.py`, `backend/app/schemas/user.py`, `backend/app/api/v1/routers/auth.py` | Add `DEMO_MODE`, `DEMO_VIEWER_EMAIL`, `DemoStatusResponse`, `GET /demo-status`, `POST /demo-login`, and read-only mutation guards. |
| Frontend login | `frontend/src/types/api.ts`, `frontend/src/lib/api.ts`, `frontend/src/store/auth.ts`, `frontend/src/pages/LoginPage.tsx` | Fetch `/auth/demo-status` and render one-click demo viewer login when enabled. |
| Compose & env wiring | `docker-compose.demo.yml`, `docker-compose.yml`, `.env.example`, `scripts/check_env_template.py`, `docs/exec-plans/009-staged-audit.md` | Small-VPS resource caps + merged Celery worker + template/audit-map registration. |
| CD & docs | `.github/workflows/deploy-demo.yml`, `docs/demo-deployment.md`, `docs/deployment.md`, `docs/api.md`, `docs/configuration.md` | SSH CD workflow, Caddy + 2 GB swap runbook, API & settings reference sync. |
| Tests & gates | `backend/tests/test_demo_mode.py`, `backend/scripts/check_api_types.py`, `frontend/src/lib/endpoints.test.ts`, `frontend/src/pages/LoginPage.test.tsx` | Full unit/contract tests for demo endpoints, read-only guards, OpenAPI type parity, and login UI. |

## Concrete Steps

1. Add `DEMO_MODE`, `DEMO_VIEWER_EMAIL`, `DemoStatusResponse`, `/auth/demo-status`, `/auth/demo-login`, and mutation guards in backend + tests (`test_demo_mode.py`).
2. Add frontend `demoStatus`/`demoLogin` helpers, auth store action, `LoginPage` button, and Vitest specs (`LoginPage.test.tsx`, `endpoints.test.ts`).
3. Author `docker-compose.demo.yml`, wire settings through `docker-compose.yml` / `.env.example`, regenerate `docs/configuration.md`, and register new files in `docs/exec-plans/009-staged-audit.md`, `docs/api.md`, and `backend/scripts/check_api_types.py`.
4. Add `.github/workflows/deploy-demo.yml` and `docs/demo-deployment.md`.
5. Run backend/frontend/docs/env/compose verification gates locally.

## Validation and Acceptance

- [x] `DEMO_MODE=false` keeps `/auth/demo-login` disabled (`404`) and hides the demo button in `LoginPage`.
- [x] `DEMO_MODE=true` allows one-click sign-in exclusively for an active `viewer` matching `DEMO_VIEWER_EMAIL` and blocks password, MFA, and session mutations (`403`) on that shared account while leaving admin self-service untouched.
- [x] `docker compose --env-file .env.example -f docker-compose.yml -f docker-compose.demo.yml config --quiet` resolves cleanly and `check_env_template.py` passes.
- [x] All backend tests/gates (`test_demo_mode.py`, `check_api_types.py`, `test_api_docs_contract.py`, `test_audit_map_gate.py`, `settings_reference --check`, `ruff`), frontend tests/build (`vitest`, `tsc -b`, `vite build`), and `check_docs_consistency.py` pass locally.

## Progress and Handoff

- **2026-12-03:** Implemented Plan 047 on `feat/plan-047-demo-and-cd`. All backend, frontend, Compose, template, OpenAPI-contract, and docs consistency checks pass locally; ready to commit, open PR, and configure VPS + `demo` Environment secrets on GitHub.
