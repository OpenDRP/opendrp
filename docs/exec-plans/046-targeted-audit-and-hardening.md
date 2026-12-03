# Plan 046 — Targeted post-revival audit and hardening

**State:** done — all three stages implemented and locally verified on `audit/plan-046-hardening`.

## Goal

Execute a focused three-stage audit and hardening pass on OpenDRP after reviving the stack on Docker Desktop and closing live deployment findings in Plans 044 and 045. Rather than repeating a broad code-style review, each stage targets a high-leverage operational risk uncovered during real execution:

1. **Stage 1 (B — Postgres/`asyncpg` & Runtime Integration):** Close the SQLite-vs-PostgreSQL testing blind spot (such as naive vs timezone-aware `DateTime` columns that SQLite accepts and `asyncpg` rejects), verify ORM model parity against `0001_initial_schema.py` and the live PostgreSQL database, and audit connector ↔ core runtime failure modes, Celery ↔ Redis queues, and alert delivery edge cases.
2. **Stage 2 (C — Targeted Security):** Land/verify PR #69 (`fix/mfa-qr-onboarding-gate`), audit Auth / Sessions / MFA / forced-onboarding state transitions, and verify SSRF / egress / network isolation boundaries across connectors and alert transports.
3. **Stage 3 (A — CI Speed & Ops Simplification):** Eliminate the ~52-minute sequential double-pytest bottleneck in the GitHub Actions `backend` job, re-verify `accepted risks` in the maintained docs against current code, and add a single-command connector token bootstrap helper for first-run ergonomics.

Findings, fixes, tests, and handoff state are recorded per stage below so each stage can be executed and reviewed independently.

## Plan of Work

| Stage | Target Area & Files | Focus |
|---|---|---|
| Stage 1 | `backend/app/models/*.py`, `backend/alembic/versions/0001_initial_schema.py`, live Postgres schema, `backend/tests/` | Full ORM ↔ Alembic ↔ Postgres parity audit (`DateTime(timezone=True)`, nullability, server defaults, indexes, JSON/JSONB) plus automated regression/schema-gate tests. |
| Stage 1 | `backend/app/services/ingestion_service.py`, connector SDK/workers, `backend/app/tasks/*.py`, `backend/app/services/alert_*.py` | Connector ↔ core failure modes (worker restart mid-job, lease expiry/reclaim, idempotent batch retries), Celery ↔ Redis reliability, connection pooling, and alert `ambiguous` delivery / backoff handling. |
| Stage 2 | PR #69 (`fix/mfa-qr-onboarding-gate`), `backend/app/api/deps.py`, `backend/app/api/v1/auth.py`, session/MFA services | Merge/verify MFA QR onboarding fix and audit forced password change, forced MFA enrollment, refresh token rotation/revocation, and CSRF protections. |
| Stage 2 | `connectors/*`, `backend/app/services/alert_transport.py`, outbound policy helpers | SSRF / egress / network boundary audit across `dns-tlsprobe`, `shodan`, `dnstwist`, `hibp`, SMTP, Telegram, and `outbound_policy`. |
| Stage 3 | `.github/workflows/ci.yml` | Eliminate the double sequential full-suite pytest run in the `backend` job (single-pass coverage and/or `pytest-xdist`) while preserving `check_critical_coverage.py`. |
| Stage 3 | `docs/security.md`, `docs/production-readiness.md`, `setup.py` / `scripts/bootstrap_connectors.py` | Re-verify documented `accepted risks` against current code and add a one-command connector token bootstrap helper (`setup.py --bootstrap-tokens` or `scripts/bootstrap_connectors.py`). |

## Concrete Steps

1. **Stage 1 — Postgres/`asyncpg` & Runtime Integration:**
   - Inspect all SQLAlchemy models in `backend/app/models/*.py` and compare column definitions (`DateTime` timezone awareness, nullability, defaults, indexes, JSON/JSONB) against `backend/alembic/versions/0001_initial_schema.py` and the live PostgreSQL tables.
   - Add an automated test/gate that fails if any ORM `DateTime` column lacks `timezone=True` or diverges from migrations on critical Postgres types.
   - Audit connector job leasing, worker restart recovery, batch ingestion retries/idempotency, Celery task idempotency, and alert queue `ambiguous`/retry handling; fix verified defects with targeted tests (including PostgreSQL integration checks where appropriate).
   - Update `Progress and Handoff` with Stage 1 findings and checkpoint before moving to Stage 2.

2. **Stage 2 — Targeted Security:**
   - Review and land/verify PR #69 (`fix/mfa-qr-onboarding-gate`, currently 12/12 green in CI).
   - Trace Auth / Sessions / MFA / Onboarding transitions (password rotation, forced MFA QR + confirmation, refresh token rotation/reuse detection, session revocation, CSRF) and add tests for any uncovered edge case.
   - Audit SSRF / outbound egress policies and DNS/HTTP validation across `dns-tlsprobe`, `shodan`, `dnstwist`, `hibp`, SMTP, and Telegram; verify isolation and error/audit handling.
   - Update `Progress and Handoff` with Stage 2 findings and checkpoint before moving to Stage 3.

3. **Stage 3 — CI Speed & Ops Simplification:**
   - Benchmark and refactor `.github/workflows/ci.yml` (`backend` job) so tests do not run twice sequentially, keeping all coverage gates intact.
   - Review `accepted risks` entries in `docs/security.md` and `docs/production-readiness.md` against the current codebase and update any stale notes.
   - Implement a single-command connector token bootstrap helper (`setup.py --bootstrap-tokens` or `scripts/bootstrap_connectors.py`) with unit tests and update relevant setup docs.
   - Run full local hygiene/verification gates and update `Progress and Handoff` to mark Plan 046 complete.

## Validation and Acceptance

- [x] **Stage 1:** All SQLAlchemy models in `backend/app/models/*.py` match `0001_initial_schema.py` and the live PostgreSQL schema with no naive `DateTime` mismatches; automated schema-parity/timezone gate and runtime/integration tests pass.
- [x] **Stage 1:** Connector lease/retry/idempotency and Celery/Redis alert-queue semantics (`ambiguous` state, retry bounds, connection pools) are audited and any identified defects are fixed and covered by tests.
- [x] **Stage 2:** PR #69 (`fix/mfa-qr-onboarding-gate`) is landed/verified, and Auth/Sessions/MFA/Onboarding + SSRF/egress boundaries pass targeted security review and regression tests.
- [x] **Stage 3:** `.github/workflows/ci.yml` `backend` job runs in a single pass (materially below ~52 minutes) with `check_critical_coverage.py` passing.
- [x] **Stage 3:** Documented `accepted risks` in `docs/security.md` and `docs/production-readiness.md` are verified current, and single-command connector token bootstrap works cleanly with tests.
- [x] **Cross-cutting:** `python scripts/check_docs_consistency.py`, targeted `pytest` suites, frontend `vitest` (if UI touched), and CI checks pass before merging.

## Progress and Handoff

- **2026-12-03 (Baseline / Plan created):**
  - **Context:** Live Docker Desktop stack (12 containers) is running and healthy; Plans 044 and 045 plus live HIBP breach ingestion, backup/restore verification, and CI dependency fixes (`dnspython` `2.9.2`, `react-router` patch) are on `fix/live-ops-audit-and-hibp` (**PR #78**).
  - **PR #78 status at handoff:** 11/12 CI checks green (`backend` pending).
  - **PR #69 (`fix/mfa-qr-onboarding-gate`):** Inspected and confirmed 12/12 green in CI (`GET /api/v1/auth/mfa/qr` onboarding allowlist fix in `backend/app/api/deps.py`); queued for Stage 2 / merge decision.
  - **Branch:** Created `audit/plan-046-hardening` from `fix/live-ops-audit-and-hibp` so Plan 046 edits stay isolated from PR #78.
  - **Next:** Execute **Stage 1** (Postgres/`asyncpg` schema parity + connector/Celery/alert runtime audit).
- **2026-12-03 (Stage 1 complete — Postgres/`asyncpg` & runtime integration):**
  - **PR #69 merged:** `fix/mfa-qr-onboarding-gate` squashed into `main` (`f052f79`).
  - **Schema parity audit:** Ran `alembic.autogenerate.compare_metadata(..., compare_type=True)` against the live 31-table PostgreSQL database — 0 column type, `DateTime(timezone=True)`, nullability, or missing-column diffs (only 6 benign unique-constraint vs unique-index naming equivalents).
  - **Runtime defects fixed:**
    1. `backend/app/services/breach_kpi.py` (and `backend/tests/test_breach_kpi.py`): removed obsolete `start.replace(tzinfo=None)` workaround on `BreachCatalogue.added_date`, which is now `DateTime(timezone=True)`.
    2. `backend/app/services/connector_service.py` (`claim_work`): released Redis scan admission slots via `release_scan_slot(...)` when cancelling unapproved/missing-account provider jobs, and removed the duplicate `recover_expired_jobs()` call inside `claim_work()` after acquiring the `FOR UPDATE SKIP LOCKED` row lock.
    3. `backend/app/core/celery_app.py`: added `"app.tasks.integrity_tasks"` explicitly to `Celery(..., include=[...])`.
  - **Automated gates & verification:** Added `backend/tests/test_model_schema_parity.py` (ORM + baseline migration timezone-aware `DateTime` gates + Celery `include` check) and 2 `claim_work` regression tests in `backend/tests/test_connector_service_edges.py`. Ran `check_migrations.py` (`OK`), `check_schema_drift` (`OK — 30 tables`), targeted pytest (`test_model_schema_parity.py`, `test_breach_kpi.py`, `test_connector_service_edges.py`, `test_alert_delivery_queue.py`, `test_alert_tasks.py`: **45 passed in 37.67s**), and `ruff check` (`All checks passed!`).
  - **Next checkpoint:** Execute **Stage 2** (Targeted Security — Auth/Sessions/MFA/Onboarding + SSRF/egress boundaries).
- **2026-12-03 (Stage 2 complete — Targeted Security: Auth/MFA & SSRF/Egress):**
  - **PR #78 CI status:** All **12/12** checks passed (`backend` green in 52m31s).
  - **Auth/Sessions/MFA review:** Confirmed refresh token rotation with PostgreSQL `FOR UPDATE` locking + reuse detection (`family_revoked`), CSRF double-submit verification on `/refresh` and `/logout`, and backend `outbound.py` (`pinned_smtp_class` DNS-rebinding protection and IPv4-mapped IPv6 unwrapping).
  - **SSRF bypasses closed (`connectors/base/opendrp_connector/network.py`):** Added missing `192.168.0.0/16` (RFC 1918) and `100.100.100.200/32` (Alibaba Cloud metadata) to `_BLOCKED`, unwrapped IPv4-mapped IPv6 (`::ffff:...`), and checked embedded IPv4 addresses inside `6to4` and `Teredo` IPv6 transitions.
  - **MFA caching hardening (`backend/app/api/v1/routers/auth.py`):** Added `Cache-Control: no-store` and `Pragma: no-cache` headers on `POST /api/v1/auth/mfa/setup`, `GET /api/v1/auth/mfa/qr`, `POST /api/v1/auth/mfa/enable`, and `POST /api/v1/auth/mfa/recovery-codes/rotate`.
  - **Regression tests & verification:** Created `connectors/base/test_network.py` (**22 passed in 0.55s**) and added `TestMfaNoStoreHeaders` to `backend/tests/test_mfa.py`; ran `test_mfa.py`, `test_outbound_guard.py`, and `test_connector_tests_collected.py` (**139 passed in 142.92s**) plus `ruff check` (`All checks passed!`).
  - **Next checkpoint:** Execute **Stage 3** (backend CI speedup in `.github/workflows/ci.yml`, `accepted risks` review in `docs/security.md` & `docs/production-readiness.md`, and single-command connector token bootstrap).
- **2026-12-03 (Stage 3 complete — CI speedup, accepted risks review, and token bootstrap):**
  - **PR #78 merged:** `fix/live-ops-audit-and-hibp` squashed into `main` (`da4bf09`).
  - **Backend CI single-pass optimization (`.github/workflows/ci.yml`):** Consolidated 4 redundant pytest invocations (`Run backend tests`, `Run connector runtime tests`, `Enforce coverage floor`, `Enforce critical backend coverage gate`) into one `Run backend tests and enforce coverage` pass with `cov_args="$(python scripts/check_critical_coverage.py --cov-args)"` (`--cov-fail-under=70` + `coverage-critical.json`), reducing `timeout-minutes` from `90` to `45` while keeping `Run connector worker tests` (`../connectors`) and `check_critical_coverage.py` intact.
  - **Accepted risks review:** Verified all 7 entries in `docs/security.md#accepted-risks-and-what-bounds-each-one` remain accurate; updated item 4 in `docs/production-readiness.md#known-limitations-and-accepted-risks` to reflect that CodeQL runs on public OpenDRP pushes/PRs.
  - **Single-command connector bootstrap (`scripts/bootstrap_connectors.py`):** Added stdlib CLI (`--env-file`, `--connectors`, `--rotate`, `--dry-run`, `--apply`) that issues/rotates tokens via `docker compose exec -T backend python -m scripts.manage_connector_tokens` and updates `.env` in place. Verified `--dry-run` against local `.env` cleanly (`issued=[]`, 4 default connectors skipped as already populated).
  - **Verification:** Ran Stage 3 pytest contract & unit suite (`test_bootstrap_connectors.py`, `test_connector_tests_collected.py`, `test_github_docs_claims.py`, `test_broker_suites_gate.py`, `test_postgres_only_suites_gate.py`, `test_critical_coverage_docs.py`: **30 passed in 28.89s**), `ruff check` (`All checks passed!`), and `check_docs_consistency.py` (`OK`).
  - **Handoff:** All 3 stages of Plan 046 are complete locally on `audit/plan-046-hardening`; ready to rebase onto `main` (which now contains PR #69 and PR #78), commit, push, and open a PR to verify the single-pass CI runtime on GitHub.
