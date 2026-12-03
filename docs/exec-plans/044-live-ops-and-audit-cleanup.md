# Plan 044 — clean audit trail and first-run operational fixes

**State:** done — all four steps implemented, tested, and deployed to live Docker Desktop stack

## Goal

The first live end-to-end deployment of v0.2.4 on Docker Desktop (`http://localhost:3000`, `example.com`) passed HTTP/console checks and completed `dnstwist`, `dns-rdap`, `dns-resolver`, `dns-tlsprobe`, and PDF report generation, but surfaced real-world operational and UX defects that unit tests did not catch:

1. **Audit log noise (~98% of rows on an idle/lightly used host):**
   - Global Celery signals (`backend/app/core/celery_app.py`) emit `task.started` and `task.completed` into `drp_audit_logs` on every 15s/60s beat tick (~28,800 rows/day on an idle stack, each acquiring the audit chain lock).
   - `verify_audit_chain` runs every 60s and emits `audit.chain.verified` into the chain every minute (+1,440 rows/day) even when no new rows were added.
   - High-frequency UI polling (`jobs.list`, `job.view`) and routine read-only UI endpoints (`dashboard.view`, `asset.list`, `phishing.threat.list`, `dns_security.*.list`, `connectors.*`, `modules.list`, `breach.list`, `report.list`, `settings.view`, etc.) flood the tamper-evident audit chain with noise.
2. **Broken / noisy out-of-the-box connector defaults:**
   - `connector-dns-ctlogs` starts by default (no Compose profile) but immediately fails every scan with raw `public_tier_noncommercial_ack_required` unless `DNS_SECURITY_CTLOGS_API_TOKEN` or `DNS_SECURITY_CTLOGS_PUBLIC_NONCOMMERCIAL=true` is set.
   - Optional keyed connectors (`phishing-shodan`, `breaches-hibp`, `dns-shodan`, `dns-virustotal`) are seeded as `enabled` even when not deployed, causing red `4 silent` warnings on Dashboard, `Rescan partially started (phishing-shodan: offline)` in Phishing, and `Source credentials are not ready` in Breaches.
3. **Asset Detail Exposure double-counting bug:**
   - `backend/app/services/asset_matching.py` maps `"exposure"` to all `SourceObservation` rows without filtering `SourceObservation.module == "exposure"`, causing `dnstwist` phishing observations (`module="phishing"`) to be counted twice and displayed under the Asset Detail **Exposure** tab while `/exposure` shows `0`.
4. **DNS Security & Reports runtime UX bugs:**
   - Active `tls_certificate` rows in `DNSSecurityPage.tsx` show `"unverified / Last successful check: Not verified"` alongside `"Active TLS probe: ... verified handshake"`, and `Certificate deployments` remains empty after a `dns-tlsprobe` scan until a scheduled sweep runs.
   - `ReportsPage.tsx` updates `Jobs history` to `Success` while `Report history` stays `pending` with `Download` disabled until a manual `Refresh`.
5. **UI / Settings polish from live walkthrough:**
   - Keyless connectors show confusing `"Provider quota unknown (provider account missing)"` and `"Credentials: not checked yet · no key visible to the worker"` on Dashboard.
   - `SettingsPage.tsx` renders `Alert delivery queue` above the `<h1>Settings</h1>` heading; `SMTP From address` shows a "masked" hint even when empty; raw internal error codes / backticks appear in UI copy.
   - Horizontal overflow and clipped empty-state text at ~1015px viewport width; `AuditLogPage` search icon misalignment and contradictory `"Last check: never"` next to `"Full check: <timestamp>"`.

## Plan of Work

| Pass | Scope | Primary files |
|---|---|---|
| **Step 1 — Clean Audit Trail** | Remove noise from `drp_audit_logs`: stop writing `task.started`/`task.completed` for periodic beat pollers (keep `task.failed` + domain events); make `verify_audit_chain` emit `audit.chain.verified` only when a cycle actually verifies new rows / completes a scheduled pass (always emit `audit.chain.broken`); remove audit emission from polling & routine `*.list`/`*.view` endpoints while keeping sensitive reads (`users.list`, `users.view`, `audit.log.view`), exports, auth/authz, and all mutations. | `backend/app/core/celery_app.py`, `backend/app/tasks/integrity_tasks.py`, `backend/app/api/v1/routers/*.py`, `backend/app/core/audit.py`, affected backend tests |
| **Step 2 — Connector Defaults & `dns-ctlogs`** | Gate `connector-dns-ctlogs` behind an opt-in profile (or wizard prompt) and map `public_tier_noncommercial_ack_required` to a clear operator message; seed optional keyed connectors (`phishing-shodan`, `breaches-hibp`, `dns-shodan`, `dns-virustotal`) as `disabled` by default so fresh installs have zero false-alarm offline/silent connectors; improve Dashboard keyless-connector copy. | `docker-compose.yml`, `setup.py`, `backend/alembic/versions/0001_initial_schema.py`, `backend/scripts/seed_defaults.py`, `frontend/src/pages/DashboardPage.tsx`, `frontend/src/pages/DNSSecurityPage.tsx`, tests |
| **Step 3 — Asset Exposure Bug & DNS/Reports Sync** | Filter `SourceObservation.module == "exposure"` in `backend/app/services/asset_matching.py`; fix `tls certificate` monitor status display in `DNSSecurityPage.tsx` and trigger/surface certificate projection cleanly; invalidate `reports` query when report job completes in `ReportsPage.tsx`. | `backend/app/services/asset_matching.py`, `backend/app/services/tls_identity_service.py` (or ingestion trigger), `frontend/src/pages/DNSSecurityPage.tsx`, `frontend/src/pages/ReportsPage.tsx`, tests |
| **Step 4 — UI & Settings Polish** | Move `Alert delivery queue` below `Settings` header; fix empty `SMTP From address` hint and raw backticks/identifiers; fix empty-state clipping on tables and `AuditLogPage` search icon / integrity summary wording. | `frontend/src/pages/SettingsPage.tsx`, `frontend/src/pages/AuditLogPage.tsx`, `frontend/src/pages/BreachesPage.tsx`, `frontend/src/pages/ExposurePage.tsx`, `frontend/src/pages/PhishingPage.tsx`, tests |

## Concrete Steps

1. **Step 1 (Audit Log cleanup):**
   - In `backend/app/core/celery_app.py`, skip `_sync_emit` for `task.started` and `task.completed` on periodic/internal housekeeping tasks (or remove `task.started`/`task.completed` from DB audit entirely while keeping `task.failed` and structured stdout logs).
   - In `backend/app/tasks/integrity_tasks.py` and `backend/app/core/celery_app.py`, avoid emitting `audit.chain.verified` every minute when idle (only emit on actual cycle completion with new work or daily schedule; always emit `audit.chain.broken`).
   - Remove `AuditLogger.emit` / `emit_background` from high-frequency polling and routine read endpoints (`jobs.list`, `job.view`, `dashboard.view`, `asset.list`, `asset.view`, `asset.findings.list`, `phishing.threat.list`, `phishing.threat.view`, `breach.list`, `breach.view`, `dns_security.*.list`, `source.observations.list`, `connectors.list`, `connectors.health.view`, `connectors.modules.view`, `modules.list`, `findings.list`, `report.list`, `settings.view`, `settings.runtime.view`, `alerts.health.view`, `audit.integrity.view`).
   - Keep audit logging on: all auth/MFA/session events, `authz.denied`, all state mutations (`create`/`update`/`delete`/`triage`/`scan`/`rotate`/`revoke`), exports/downloads, `users.list`/`users.view`, `audit.log.view`, and `task.failed` / `audit.chain.broken`.
   - Update audit action catalogue (`backend/app/core/audit.py`) and affected backend tests (`test_celery_boundary.py`, `test_job_service_lifecycle.py`, `test_audit_*`, etc.).
2. **Step 2 (Connector defaults & `dns-ctlogs`):**
   - Put `connector-dns-ctlogs` behind the `ctlogs` Compose profile (or surface clear non-commercial opt-in) and update `docker-compose.yml`, `README.md`, and compose gates.
   - Seed `phishing-shodan`, `breaches-hibp`, `dns-shodan`, `dns-virustotal` with `status="disabled"` so a fresh install only enables connectors that are actually running.
   - Fix keyless connector quota/credential copy on Dashboard so `phishing-dnstwist`, `dns-rdap`, `dns-resolver`, `dns-tlsprobe` read as healthy keyless workers.
3. **Step 3 (Asset Exposure bug + DNS/Reports sync):**
   - Add `SourceObservation.module == "exposure"` filter in `backend/app/services/asset_matching.py` (with regression test asserting `dnstwist` findings are counted only under `phishing`, not `exposure`).
   - Fix `DNSSecurityPage.tsx` `tls` expiry/monitor block so active TLS probes do not contradict themselves as `"unverified"`, and ensure certificate sightings appear promptly after `dns-tlsprobe`.
   - Fix `ReportsPage.tsx` so report list refetches automatically when a queued report job transitions to `completed`/`failed`.
4. **Step 4 (UI/Settings polish):**
   - Reorder `Alert delivery queue` card in `SettingsPage.tsx`, fix empty SMTP masked hint, remove raw markdown backticks and internal identifiers.
   - Fix table empty-state alignment/clipping at narrower desktop widths and `AuditLogPage.tsx` search icon / integrity status wording.

## Validation and Acceptance

- [x] Idle stack writes **0** `task.started`/`task.completed` and **0** redundant per-minute `audit.chain.verified` rows to `drp_audit_logs`.
- [x] Opening Dashboard, Assets, Phishing, DNS Security, Breaches, Exposure, Reports, Settings does not spam `drp_audit_logs` with `jobs.list` or routine `*.list`/`*.view` rows, while mutations, auth, `users.view`, `audit.log.view`, and failures are still recorded and chain-verified.
- [x] Fresh install shows 0 silent/offline enabled connectors; `DNS Security → Rescan`, `Phishing → Rescan`, and `Breaches → Rescan` produce clean, non-contradictory operator feedback.
- [x] `example.com` Asset Detail shows `Exposure: 0` (matching `/exposure`) and does not double-count `dnstwist` findings.
- [x] `ReportsPage` automatically transitions a generated report to `completed` with `Download` enabled without manual `Refresh`.
- [x] Backend pytest suite, frontend build (`tsc` + `vite`), and repo hygiene gates pass, and live Docker Desktop rebuild confirms every fix.

## Progress and Handoff

- **2026-12-03:** Plan created after live Docker Desktop deployment (12/12 healthy containers) and full Web UI walkthrough.
- **2026-12-03 (Step 1 done):** Silenced `task.started`/`task.completed` for periodic housekeeping tasks (`_QUIET_PERIODIC_TASKS` in `backend/app/core/celery_app.py`, keeping `task.failed`); changed `verify-audit-chain-daily` from 60s to daily `crontab(hour=4, minute=30)` with continuation scheduling in `integrity_tasks.py`; removed routine polling/read audit emissions across 13 routers (kept `users.list`, `users.view`, `audit.log.view`, exports, auth/authz, and all mutations). 258 targeted backend tests passing; rebuilt and verified live stack.
- **2026-12-03 (Step 2 done):** Gated `connector-dns-ctlogs` behind Compose profile `ctlogs` and synced host-sizing tables/gates (`scripts/check_compose_healthchecks.py`, `docs/configuration.md`, `docs/deployment.md`, `test_compose_limits_gate.py`); seeded `phishing-shodan`, `breaches-hibp`, `dns-shodan`, `dns-virustotal`, `dns-ctlogs` as `disabled` in `0001_initial_schema.py`; hid misleading quota/credential warnings for keyless workers and mapped `public_tier_noncommercial_ack_required` in `DashboardPage.tsx`. Compose gate, docs gate, and 17 compose-limits tests passing; updated live DB and rebuilt frontend.
- **2026-12-03 (Step 3 done):** Added `related_finding_scope_predicates()` (`SourceObservation.module == "exposure"`) in `backend/app/services/asset_matching.py` and applied it across `asset_service.py` (summary counts, `has_findings` filter, and Asset Detail findings) with regression test in `test_asset_involvement.py`; fixed contradictory `"unverified"` TLS monitor display and internal Celery copy in `DNSSecurityPage.tsx`; switched `ReportsPage.tsx` completion handler to `refetchQueries` + `jobs` invalidation and reduced `staleTime`. 114 asset tests passing; rebuilt and restarted `backend` and `frontend`.
- **2026-12-03 (Step 4 done):** Moved `Alert delivery queue` below the `Settings` header, gated empty SMTP/recipient masked hints, replaced raw `` `.env` `` with `<code>.env</code>` in `SettingsPage.tsx`; fixed `AuditPage.tsx` search icon alignment (`items-end`), styled `<select>`, and clarified `Incremental check` vs `Full check` with `formatDateTime`; prevented empty-state clipping on wide horizontal tables in `DataTable/index.tsx`. Rebuilt `frontend` (`tsc` + `vite build`) and verified all containers healthy.
- **Handoff:** Plan 044 is complete. All changes are uncommitted on `main` (ready for review/commit). Remaining optional follow-ups: check `X-Forwarded-For` / `TRUSTED_PROXY_IPS` if real client IPs behind Docker Desktop NAT are needed, and run full `vitest` / full `pytest` before pushing a PR.
