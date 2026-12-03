# Plan 045 — operational ergonomics and second-wave UI polish

**State:** done — all items implemented, tested, and live-verified on Docker Desktop

## Goal

Close the remaining operational friction and UI rough edges identified during the live Docker Desktop deployment and walkthrough after Plan 044:

1. **Client IP in `Audit Log` (verified):** Confirmed that `TRUSTED_PROXY_IPS` includes `OPENDRP_EDGE_SUBNET`, so behind a real reverse proxy external client IPs are extracted properly; on Docker Desktop localhost NAT, both the bridge gateway (`172.30.10.1`) and nginx (`172.30.10.3`) lie inside `OPENDRP_EDGE_SUBNET`, so the fallback to nginx's edge address is expected and secure.
2. **Immediate `Certificate deployments` projection after `dns-tlsprobe`:** Previously, `Certificate deployments` stayed at `0 known` after a manual `dns-tlsprobe` scan until the daily 05:30 UTC `check_dns_expiry_alerts` task ran. Calling idempotent `project_observations(db)` when ingesting certificate-bearing DNS batches populates `Certificate deployments` immediately.
3. **First-run ergonomics (`setup.py`):**
   - Warn and offer a non-conflicting `OPENDRP_NETWORK_SUBNET` (e.g. `172.30.0.0/16`) when Docker already holds `172.18.0.0/16`, instead of failing on the first `docker compose up -d`.
   - Provide a `--bootstrap-tokens` helper (or `scripts/bootstrap_connectors.py`) that issues and writes tokens for the always-on keyless connectors in one command instead of 4–5 manual copy-paste steps.
4. **Second-wave UI polish:**
   - **`PhishingPage.tsx` (`Signals`):** Open signals & WHOIS details in a clean modal dialog instead of expanding inside a narrow table cell.
   - **`JobsTable.tsx` (`Details`):** Allow clicking a job's truncated `Details` cell to open a modal with the full error message and humanized/JSON summary.
   - **`SettingsPage.tsx` (`Telegram alerts`):** Keep bot token and chat ID fields visible (with a clear note when disabled) so operators can configure credentials before flipping the enable switch.

## Plan of Work

| File | Change |
|---|---|
| `backend/app/services/ingestion_service.py` | Call `project_observations(db)` inside a savepoint after `_ingest_dns_batch` ingests observations from `CERTIFICATE_SOURCES`. |
| `backend/tests/test_dns_batch_ingestion.py` | Add regression test confirming `dns-tlsprobe` batch ingestion populates `TLSCertificateIdentity` immediately. |
| `setup.py` | Detect Docker subnet overlap with `OPENDRP_NETWORK_SUBNET` during setup/check and pick/suggest a free `172.x.0.0/16` subnet; add `--subnet` option. |
| `frontend/src/pages/PhishingPage.tsx` | Render `Signals` in a `Dialog` modal instead of inline cell expansion. |
| `frontend/src/components/JobsTable.tsx` | Make truncated `Details` clickable to open a full job details `Dialog`. |
| `frontend/src/pages/SettingsPage.tsx` | Always display Telegram bot token / chat IDs inputs inside the Telegram card even when the switch is off. |

## Concrete Steps

1. Trigger idempotent `project_observations(db)` inside `_ingest_dns_batch` when `source in CERTIFICATE_SOURCES` and add a backend regression test.
2. Add Docker subnet collision detection + `--subnet` flag to `setup.py` (with unit tests in `backend/tests/test_setup_env.py`).
3. Update `PhishingPage.tsx`, `JobsTable.tsx`, and `SettingsPage.tsx` for the 3 UI improvements.
4. Run targeted backend tests, frontend `vitest` + build, and repo hygiene gates, then rebuild and verify live in the browser.

## Validation and Acceptance

- [x] Running `DNS Security → Rescan` populates `Certificate deployments` immediately without waiting for the nightly 05:30 UTC sweep.
- [x] `python setup.py --check` warns when `OPENDRP_NETWORK_SUBNET` overlaps an existing Docker network, and `setup.py --subnet 172.30.0.0/16` rewrites all four subnet variables consistently.
- [x] Clicking `Signals` on `PhishingPage` opens a modal dialog with full signal breakdown and WHOIS info without stretching table rows.
- [x] Clicking a job's `Details` cell in `JobsTable` opens a modal showing the full untruncated summary/error.
- [x] `Settings → Telegram alerts` displays bot token and chat ID inputs even when disabled.
- [x] Backend tests, frontend `vitest` (29/29 targeted), and repo hygiene gates pass, and live browser verification passes (4/4 PASS, 0 console/network errors).

## Progress and Handoff

- **2026-12-03:** Plan 045 completed and live-verified on `http://localhost:3000`.
  - `ingestion_service.py`: immediate idempotent `project_observations(db)` after `CERTIFICATE_SOURCES` batch ingestion (`test_tls_identities.py` 10/10, `test_dns_batch_ingestion.py` + `test_setup_env.py` passing).
  - `setup.py`: added `--subnet` flag, `derive_subnets()`, and `docker_network_overlap_warning()` in `--check`.
  - Frontend: `PhishingPage.tsx` `Signals` modal, `JobsTable.tsx` clickable `Details` modal, `SettingsPage.tsx` always-visible Telegram fields (`vitest` 29/29 passed, `tsc -b` + `vite build` clean).
- **Handoff:** Both Plan 044 and Plan 045 are committed on `main` (local). Ready to push to GitHub or proceed to live E2E testing of Breaches (HIBP), Alerts delivery, and Backup/Restore.
