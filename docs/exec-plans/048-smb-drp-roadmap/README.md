# Plan 048: SMB Digital Risk Protection & Brand Protection Roadmap (`v0.3.0` → `v1.0.0`)

## Goal

Bring OpenDRP from `v0.2.6` (strong engineering core with partial DRP coverage) to an SMB-ready self-hosted Digital Risk Protection and Brand Protection platform (`v1.0.0`) following a strict **80/20 Pareto rule**:

* **≥80–85% of the practical capabilities** SMB and mid-market security teams buy commercial DRP/BP suites for (domain/brand phishing, self-service takedowns, email/DNS hygiene, code/credential/Telegram leaks, threat feed & OpenCTI correlation, social/app-store brand abuse, Slack/Teams/Webhook alerting, exports, OIDC).
* **≤15–20% of the maintenance burden** sustainable by a 2-person open-source team: official/stable APIs, standard protocols (`DNS`, `RDAP`, `MTProto`, `GraphQL`, `OIDC`, `HMAC Webhook`), strict secret isolation inside stateless connector containers, and zero custom anti-bot scrapers or proxy farms.
* **Zero-API-Key Out-of-the-Box Value:** a fresh `make up` installation with `$0` in third-party keys must deliver actionable findings within minutes (DNS/SPF/DMARC/CAA posture, Subdomain Takeover, `dnstwist`, CT-logs combosquatting, `URLhaus`/`OpenPhish`/`ransomware.live`, Apple App Store brand monitoring, Self-Service Takedown Kit, Webhooks/Slack/Teams/Email/Telegram), while paid/BYOK keys (`HIBP`, `Shodan`, `Netlas`, `VirusTotal`, `urlscan.io`, `GitHub`, `YouTube`, `Brave/Serper`, `Apify`, `OpenCTI`, `Telegram MTProto`) act as opt-in force multipliers.

## Explicit Non-Goals (Anti-Scope)

To prevent maintenance collapse, this program **explicitly excludes**:

1. Automated Tor / Dark Web forum crawling, automated Telegram channel joining, account/SIM farms, or downloading stealer-log archives.
2. In-house HTML scrapers or residential proxy pools for Facebook, Instagram, TikTok, Google Play, or Samsung Galaxy Store (delegated to native simple APIs, Search APIs, or `Apify`).
3. Unofficial third-party RapidAPI scraper zoos with unstable schemas.
4. Running headless Chromium / Playwright inside the core backend (delegated to `urlscan.io` API so 1–2 GB VPS deployments remain viable).
5. Active vulnerability scanning (Nmap / Nuclei / CVE scanners — separate product category).
6. Multi-tenancy / MSSP data partitioning (deferred to `v2.0.0`).

## Architectural & Quality Invariants (Apply to Every PR)

Every PR in this program must preserve OpenDRP's existing repository gates and architectural boundaries:

* **Core + Connector Boundary:** provider API keys and session secrets live **only** in connector containers (never in `backend` or `system_settings`). All third-party HTTP calls use `ProviderClient` / bounded body reads (`scripts/check_connector_body_reads.py` / SDK bounds) and core outbound calls use `ensure_allowed` SSRF guards.
* **Schema & API Contracts:** every new Alembic migration has a working `downgrade()`, updates `docs/db.sql`, passes `check_migrations.py` and `check_schema_drift.py`, declares typed Pydantic response models (`check_api_types.py`), documents access capabilities in [docs/api.md](../../api.md), and satisfies `test_route_access_gate.py` and `test_api_docs_contract.py`.
* **Compose & Env Parity:** every new env var or connector profile is mirrored in `.env.example`, `docker-compose.yml`, release matrix (`check_release_images.py`), `check_env_template.py`, and `docs/exec-plans/009-staged-audit.md` where applicable.
* **Testing & No Skips:** every new behavior ships with backend pytest coverage (no new `pytest.skip` entries) and Vitest coverage for UI changes.

---

## Plan of Work — 4 Waves (14 Independent PRs)

Each PR below is scoped to land cleanly on `main` in order, with linear Alembic migrations and standalone user value.

### Wave 1 — `v0.3.0`: Actionable Core (5 PRs)

Turns OpenDRP from a detection dashboard into a daily SecOps response workflow.

#### PR 1 (`batch-01`): Allowlist / Suppression Rules & Bulk Phishing Triage
* **Problem:** Noise from shared clouds/CDNs (e.g. `amazonaws.com`, `cloudfront.net`) and legitimate partners forces analysts to reject candidates one by one.
* **Scope:**
  * Backend: new `suppression_rules` table + Alembic migration (`scope`: `phishing` / `brand_abuse` / `all`, `match_type`: `exact_domain`, `domain_suffix`, `ip_cidr`, `official_handle`, `official_app_id`, `pattern`, `reason`, `created_by`, `is_active`).
  * Ingestion hook: skip or auto-suppress matching phishing candidates on ingest with audit visibility; optional retroactive apply to existing unreviewed rows.
  * API: CRUD `/api/v1/suppressions` (admin/analyst), bulk triage endpoint `POST /api/v1/phishing/threats/bulk-verdict` (`confirmed` / `rejected` / `allowlist` + required reason on reject).
  * Frontend: checkboxes + bulk action bar on `PhishingPage`, quick *"Add domain / suffix to Allowlist"* action, and Allowlist management tab in `SettingsPage`.
* **Acceptance:** Adding `amazonaws.com` (`domain_suffix`) suppresses `*.amazonaws.com` on ingest and via bulk triage; `check_api_types.py`, `check_schema_drift.py`, backend pytest, and Vitest pass.

#### PR 2 (`batch-02`): Email Spoofing Posture (SPF / DMARC / CAA) + Subdomain Takeover + Phishing MX Signal
* **Problem:** `dns-resolver` already collects `TXT`, `_dmarc`, `CNAME`, and `CAA`, but does not grade email spoofing risk or flag dangling CNAMEs; look-alike domains with active `MX` records (BEC risk) are not scored higher.
* **Scope:**
  * Backend (`dns_security_service.py`): deterministic **Domain Hygiene & Email Posture** evaluator (grade `A`–`F` + structured findings) covering missing/`p=none` DMARC, missing/`+all`/>10-lookup SPF (RFC 7208), missing CAA, and **Dangling CNAME / Subdomain Takeover** against a curated, low-FP fingerprint table (~25 providers: GitHub Pages, S3, Azure Web Apps, Heroku, Fastly, Shopify, Vercel, Netlify, etc.).
  * Phishing signal: record `has_mx` (and `has_spf`) signal on phishing candidates (`+25` confidence, badge *"Mail-ready / BEC risk"*) using DNS observation / `dnstwist` MX data.
  * Frontend: Posture grade card and actionable remediation hints on `DNSSecurityPage` and `AssetDetailPage`; *"Mail-ready"* badge in `PhishingPage` and signals modal.
* **Acceptance:** Domains with missing DMARC, >10 SPF lookups, or dangling CNAME produce deterministic posture findings; phishing domain with `MX` gets boosted confidence and signal trail; zero external paid APIs required.

#### PR 3 (`batch-03`): Generic HMAC Webhooks + Slack / MS Teams / Discord Alerting
* **Problem:** SMB IT/SecOps teams live in Slack, Microsoft Teams, Discord, Jira, or n8n; SMTP + Telegram alone blocks adoption.
* **Scope:**
  * Backend: webhook destination model/settings (URL encrypted at rest, optional HMAC-SHA256 signing secret, format preset `generic_json` / `slack` / `teams` / `discord`, enabled flag) routed through existing `AlertDeliveryService` retry queue and `ensure_allowed` SSRF guard.
  * Endpoints: webhook health probe and test-send endpoint in `alerts.py` + `settings.py` (typed response models).
  * Frontend: Webhook / Slack / Teams / Discord configuration and *"Send Test"* UI on `SettingsPage`, plus channel health status on `DashboardPage`.
* **Acceptance:** Confirmed phishing, breach, and expiry alerts deliver valid signed JSON / Slack Block Kit / Teams Adaptive Card / Discord Embed payloads; private/link-local webhook URLs are blocked by SSRF guard and audited as `outbound.blocked`.

#### PR 4 (`batch-04`): Self-Service Takedown Kit & Takedown Lifecycle
* **Problem:** SMBs cannot afford managed takedown retainers, yet assembling registrar/hosting abuse emails and evidence manually takes hours per phishing incident.
* **Scope:**
  * Backend:
    * Extend `PhishingDomain.status` lifecycle with `takedown_requested` and `taken_down` + `takedown_requested_at`, `takedown_resolved_at`, `hosting_abuse_email`, `hosting_asn`, `hosting_org` (populated via IP RDAP lookup).
    * Takedown-kit endpoint on phishing threats returning structured abuse contacts (registrar + hosting), ready-to-send abuse notice text (domain, IP, ASN, creation date, signals, UTC timestamp), direct report URLs (Google Safe Browsing, Microsoft Security Intelligence, Cloudflare Abuse, Netcraft, URLhaus), and downloadable Evidence JSON/PDF pack.
    * Daily Celery liveness check for `takedown_requested` domains (DNS resolution + bounded HTTP probe) that flags *"Domain appears offline"* and emits an alert when resolved.
  * Frontend: *"Takedown Kit"* drawer/modal on confirmed phishing rows with one-click copy, `mailto:` prefill, external report links, PDF download, and lifecycle transition buttons.
* **Acceptance:** Confirmed candidate generates complete takedown kit with both registrar and hosting abuse contacts; offline transition check marks/notifies when target stops resolving.

#### PR 5 (`batch-05`): `urlscan.io` Visual Enrichment (Safe Screenshots & Verdict)
* **Problem:** Analysts need visual verification of suspected phishing pages without visiting malicious URLs directly or running heavy headless browsers on the VPS.
* **Scope:**
  * Connector (`connectors/urlscan/` or enrichment worker behind `--profile urlscan`, `URLSCAN_API_KEY`): submits/queries `urlscan.io` for high-confidence or analyst-requested phishing domains (strict `SourceAccount` daily budget), stores safe screenshot URL/thumbnail reference, final redirect URL, ASN, page title, and `urlscan` verdict in candidate evidence.
  * Core & Frontend: on-demand *"Enrich via urlscan.io"* button + automatic enrichment for `confidence >= threshold`, rendering safe screenshot preview and redirect chain inside `PhishingPage` details modal.
* **Acceptance:** Core stays Chromium-free; `urlscan.io` enrichment respects daily budget, handles rate limits via `ProviderClient`, and renders safely in the SPA.

---

### Wave 2 — `v0.4.0`: Hybrid Threat Feeds & Leak Intelligence (5 PRs)

Delivers strong `$0` out-of-the-box detection plus OpenCTI extensibility and low-maintenance code/Telegram leak monitoring.

#### PR 6 (`batch-06`): `brand_name` Asset Type + Zero-Key Threat Feeds (`URLhaus`, `OpenPhish`, `ransomware.live`)
* **Problem:** Without paid keys (`HIBP`/`Shodan`), fresh installs lack threat-feed reputation and ransomware leak visibility; brand/company names have no dedicated `AssetType`.
* **Scope:**
  * Backend: add `AssetType.brand_name` to `assets` (migration + validator + UI selector + asset detail routing).
  * Connector (`connectors/open_feeds/`, enabled by default with zero API keys):
    * Fetches bounded `URLhaus` and `OpenPhish` community feeds — matches owned `domain`/`ip_address` (compromise/reputation alert) and enriches known phishing candidates.
    * Queries `api.ransomware.live` for mentions of `brand_name` and `domain` assets (ransomware leak-site monitoring without Tor crawling).
  * Frontend: `brand_name` support in `AssetsPage`, threat-feed/ransomware matches in `DashboardPage` and module views.
* **Acceptance:** Fresh stack with zero API keys ingests open feeds cleanly, flags matching test domains/brands, and stays within memory limits on the 1 GB demo VPS.

#### PR 7 (`batch-07`): OpenCTI Hybrid Connector (`intel-opencti`)
* **Problem:** Mid-market/SOC teams already running OpenCTI want to connect hundreds of STIX feeds without OpenDRP re-implementing 15 separate feed connectors.
* **Scope:**
  * Connector (`connectors/opencti/`, opt-in `--profile opencti`, `OPENCTI_URL` + `OPENCTI_TOKEN`, lightweight `httpx` GraphQL client — no heavy `pycti` dependency):
    * **Pull / Correlation:** queries OpenCTI for STIX `Indicator`, `StixCyberObservable`, `Incident`, and `Report` matches against `domain`, `ip_address`, `email_account`, `brand_name`.
    * **Enrichment:** checks OpenDRP phishing candidates in OpenCTI, boosting `confidence` and linking directly to the OpenCTI entity URL when matched.
    * **Optional Outbound Push:** pushes `verdict=confirmed` phishing domains to OpenCTI as STIX `Domain-Name` + `Indicator` labelled `opendrp`.
* **Acceptance:** Mocked GraphQL unit/integration tests verify pull, enrichment, push, pagination bounds, and graceful error handling when OpenCTI is unreachable.

#### PR 8 (`batch-08`): Brand CT-Logs Combosquatting (`phishing-ctlogs`)
* **Problem:** `dnstwist` misses combosquatting (`mybrand-login.com`, `pay-mybrand.xyz`), which accounts for most modern phishing domains.
* **Scope:**
  * Connector (extending `connectors/dns_security` or dedicated `phishing-ctlogs` worker, zero API keys): queries Certificate Transparency (`crt.sh` / CT index) for `keyword_domain` assets (minimum length ≥4 chars, strict pacing & timeout, filtered through `suppression_rules` allowlist from PR 1 and excluding owned domains).
  * Submits normalized `PhishingFinding` rows with certificate SAN/issuer evidence.
* **Acceptance:** Combosquatting certificates create scored phishing candidates automatically without paid keys; noisy short keywords and allowlisted domains are suppressed cleanly.

#### PR 9 (`batch-09`): GitHub Code & Secret Leak Connector (`leaks-github`)
* **Problem:** Public GitHub repositories and gists owned by employees/contractors leaking `.env`, API keys, or internal configs are a top SMB breach vector.
* **Scope:**
  * Core module / findings schema for `code_leaks` (or `leaks` module): `repo_full_name`, `file_path`, `html_url`, `matched_asset`, `secret_pattern`, `snippet_redacted`, `verdict`, `status`.
  * Connector (`connectors/github_leaks/`, opt-in `--profile github-leaks`, `GITHUB_TOKEN`): official GitHub Code Search REST API querying `domain` / `brand_name` / `keyword_domain` combined with high-signal secret/config patterns, respecting GitHub secondary rate limits (`Retry-After`) and deduplicating by `(repo_full_name, file_path)`.
  * Frontend: Code Leaks tab/page with redacted preview, direct GitHub link, and triage workflow.
* **Acceptance:** Never stores raw unredacted secrets in audit logs; deduplicates repeated hits across scans; handles 403/429 rate limits via `ProviderClient`.

#### PR 10 (`batch-10`): Telegram Read-Only Channel Reader (`leaks-telegram`, BYO-Session) + Optional Hudson Rock
* **Problem:** Regional leak announcements, DDoS claims, and database dumps frequently appear first in Telegram channels that analysts already monitor manually; infostealer logs also appear outside HIBP.
* **Scope:**
  * Connector (`connectors/telegram_intel/`, opt-in `--profile telegram-intel`, `Telethon` MTProto, `TELEGRAM_API_ID` + `TELEGRAM_API_HASH` + `TELEGRAM_SESSION_STRING` + explicit `TELEGRAM_CHANNELS` allowlist):
    * Strictly **read-only** polling every `X` hours using per-channel `last_message_id` (`min_id`) checkpoints stored in Core.
    * Hard-blocked from reading personal DMs (`User` entities); reads only explicitly listed `Channel` / `Supergroup` entities.
    * Matches `domain`, `email_account`, `brand_name`, `keyword_domain` (word-boundary `\b...\b`, min length ≥4 for keywords) against message text, captions, and **`document.file_name`** — **never downloads attachments or follows links**.
    * Handles `FloodWaitError` cleanly via `retry_after`; includes one-shot CLI helper (`python auth.py`) to mint `StringSession`.
    * Core retention sweep automatically purges raw message excerpts after configurable retention window (PII hygiene).
  * Optional companion worker `breaches-hudsonrock` (`--profile hudsonrock`): queries free Hudson Rock Cavalier domain summary API for infostealer exposure counts alongside HIBP.
* **Acceptance:** Unit tests prove DM entities are rejected, attachments are never downloaded, checkpoints prevent duplicate alerts, and `FloodWaitError` triggers bounded backoff.

---

### Wave 3 — `v0.5.0`: Brand Protection — Social Media & App Stores (2 PRs)

Closes B2C Brand Protection without maintaining custom anti-bot scrapers.

#### PR 11 (`batch-11`): Core Module `brand_abuse` + Native Apple App Store & YouTube Connectors
* **Scope:**
  * Core module `brand_abuse` + Alembic migration: unified `brand_abuse_findings` table (`platform`, `external_id`, `handle_or_app_id`, `display_name`, `url`, `publisher_or_owner`, `evidence`, `matched_asset`, `confidence`, `verdict`, `takedown_status`), integrated with `suppression_rules` (`official_handle`, `official_app_id`) and platform-specific abuse report links (Apple, Google Play, Samsung, YouTube, Meta, TikTok).
  * Connector 1 — **`brand-appstore`** (zero API keys): official Apple iTunes Search API (`itunes.apple.com/search`) matching `brand_name` / `keyword_title`, filtering out company's allowlisted `bundleId` / `sellerName`.
  * Connector 2 — **`brand-youtube`** (`YOUTUBE_API_KEY`, free Google quota): official YouTube Data API v3 (`search.list` for channels/videos) filtering out official `channelId`.
  * Frontend: `BrandProtectionPage` with platform filter chips, official-account allowlist quick action, verdict triage, and takedown report links.
* **Acceptance:** Both native connectors pass mocked unit tests, honor quotas, suppress official apps/channels via `suppression_rules`, and render cleanly in the SPA.

#### PR 12 (`batch-12`): Closed Social & App Stores (`brand-search` + `brand-apify`)
* **Scope:**
  * Connector 1 — **`brand-search`** (`--profile brand-search`, BYOK free-tier Search API: Brave Search / Serper.dev / Google CSE): runs targeted `site:` queries for `play.google.com/store/apps/details`, `galaxystore.samsung.com`, `instagram.com`, `facebook.com`, and `tiktok.com`, submitting normalized `brand_abuse` findings.
  * Connector 2 — **`brand-apify`** (`--profile apify`, `APIFY_API_TOKEN`): single stateless adapter to Apify REST API (`POST /v2/acts/{actorId}/run-sync-get-dataset-items`) supporting configurable official Actors for Instagram, Facebook, TikTok, Google Play, and **Meta Ad Library** (catching fresh scam accounts and short-lived phishing ads not indexed by search engines), strictly bounded by `SourceAccount` `daily_budget` and per-run `max_items`.
* **Acceptance:** Zero custom HTML scrapers in repo; Apify budget guard prevents runaway credit spend; both connectors emit identical `brand_abuse` payloads consumed by PR 11's UI and takedown links.

---

### Wave 4 — `v0.6.0 → v1.0.0`: SMB Polish & Enterprise-Lite (2 PRs)

Removes remaining enterprise/compliance adoption friction.

#### PR 13 (`batch-13`): Service API Tokens + CSV/JSON/STIX 2.1 Export + Scheduled Weekly Executive PDF
* **Scope:**
  * **API Tokens:** admin-managed read-only / analyst-scoped API keys (SHA-256 hash stored, prefix displayed, revocable, optional expiry, `Authorization: Bearer` or `X-API-Key`, full audit trail) for SIEM/SOAR/BI automation.
  * **Exports:** bounded streaming CSV and JSON export endpoints for Phishing, Breaches, Assets, DNS Inventory, Brand Abuse, and Audit Log, plus STIX 2.1 bundle export for confirmed phishing/threat indicators.
  * **Scheduled Executive Digest:** weekly/monthly Celery schedule generating a concise 1-page Executive Summary PDF (new breaches, confirmed phishing, expiring domains/TLS, DMARC posture grade, takedown status) and delivering it to configured Email / Slack / Teams channels.
* **Acceptance:** Revoked/expired API tokens fail with 401; CSV export neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`); scheduled PDF digest runs idempotently via Redis dedup guard.

#### PR 14 (`batch-14`): Generic OIDC / SSO + 2-Minute Guided Onboarding Wizard
* **Scope:**
  * **OIDC / SSO:** standard Authorization Code + PKCE OpenID Connect client (`OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, optional group/claim-to-role mapping) supporting Google Workspace, Microsoft Entra ID, Keycloak, and Okta alongside local MFA login (with safe local-admin break-glass).
  * **2-Minute Onboarding Wizard:** first-run UI flow on `OnboardingPage` where an admin enters the primary company domain (`example.com`) → OpenDRP suggests `brand_name` and `keyword_domain`, discovers initial subdomains via CT/DNS, configures free default connectors, and triggers the initial scan automatically.
* **Acceptance:** OIDC login enforces state/nonce/PKCE and audit logging; fresh operator goes from empty instance to first populated dashboard in under 3 minutes without editing YAML files.

---

## Validation and Acceptance (Program-Level)

For every PR (`batch-01` through `batch-14`):
1. All existing repository gates pass locally and in CI (`check_docs_consistency.py`, `check_portable_commands.py`, `check_env_template.py`, `check_api_types.py`, `check_migrations.py`, `check_schema_drift.py`, `check_release_images.py`, `ruff`, `mypy`, `pytest`, `vitest`, `npm run build`, `e2e`, `CodeQL`).
2. After each Wave release tag (`v0.3.0`, `v0.4.0`, `v0.5.0`, `v0.6.0` / `v1.0.0`), the automated `Release` → `Deploy Demo` (`workflow_run`) pipeline deploys cleanly to `https://demo.opendrp.dev` on the 1 GB RAM VPS with all enabled containers healthy and zero 500 errors.

---

## Progress and Milestones

| Wave | Release | PR / Batch | State | PR / Commit |
| :--- | :--- | :--- | :--- | :--- |
| Wave 1 | `v0.3.0` | PR 1 (`batch-01`): Allowlist / Suppression Rules & Bulk Phishing Triage | in progress | `feat/plan-048-batch-01-allowlist-bulk-triage` |
| Wave 1 | `v0.3.0` | PR 2 (`batch-02`): Email Spoofing Posture + Subdomain Takeover + Phishing MX Signal | planned | — |
| Wave 1 | `v0.3.0` | PR 3 (`batch-03`): Generic HMAC Webhooks + Slack / MS Teams / Discord Alerting | planned | — |
| Wave 1 | `v0.3.0` | PR 4 (`batch-04`): Self-Service Takedown Kit & Lifecycle | planned | — |
| Wave 1 | `v0.3.0` | PR 5 (`batch-05`): `urlscan.io` Visual Enrichment | planned | — |
| Wave 2 | `v0.4.0` | PR 6 (`batch-06`): `brand_name` Asset Type + Zero-Key Threat Feeds | planned | — |
| Wave 2 | `v0.4.0` | PR 7 (`batch-07`): OpenCTI Hybrid Connector (`intel-opencti`) | planned | — |
| Wave 2 | `v0.4.0` | PR 8 (`batch-08`): Brand CT-Logs Combosquatting (`phishing-ctlogs`) | planned | — |
| Wave 2 | `v0.4.0` | PR 9 (`batch-09`): GitHub Code & Secret Leak Connector (`leaks-github`) | planned | — |
| Wave 2 | `v0.4.0` | PR 10 (`batch-10`): Telegram Read-Only Reader (`leaks-telegram`) + Hudson Rock | planned | — |
| Wave 3 | `v0.5.0` | PR 11 (`batch-11`): Core Module `brand_abuse` + App Store & YouTube Connectors | planned | — |
| Wave 3 | `v0.5.0` | PR 12 (`batch-12`): Closed Social & Stores (`brand-search` + `brand-apify`) | planned | — |
| Wave 4 | `v0.6.0` | PR 13 (`batch-13`): Service API Tokens + CSV/JSON/STIX Export + Weekly Executive PDF | planned | — |
| Wave 4 | `v1.0.0` | PR 14 (`batch-14`): Generic OIDC / SSO + 2-Minute Onboarding Wizard | planned | — |
