-- OpenDRP PostgreSQL reference schema
--
-- Schema baseline 0001_initial_schema through head 0015_customer_experience.
-- The Alembic chain includes delegated access, review history, restricted
-- reports, identity and sessions, monitored assets,
-- phishing, breaches and the incident catalogue, the module and connector registries, jobs, connector
-- observations, DNS Security inventory and expiry monitoring, reports, settings,
-- the structured audit trail with its archive bookkeeping, and the durable
-- alert delivery queue.
--
-- This file is a reference snapshot for reading, not a migration source. The
-- platform is migration-driven: deploy with `python -m scripts.migrate` (or
-- `alembic upgrade head`) and never apply this DDL instead. A database an
-- earlier build created already holds this schema and is adopted by recording
-- 0001_initial_schema as its revision; `scripts/migrate.py` does that itself
-- and `docs/upgrading.md` states the procedure.
--
-- `backend/tests/test_schema_reference_gate.py` compares this file with the
-- models on every run: a table or column the models map and this file omits, or
-- one this file names and no model maps, fails the `backend` job. The file is a
-- snapshot an operator reads, and that test is what keeps it one.
--
-- The seed rows the revision inserts are not repeated here: the built-in
-- modules, the connectors this release ships and their source accounts live in
-- the revision itself, and `tests/test_module_registry.py` compares the modules
-- with `app/services/module_registry.py`. Alembic's own `alembic_version` table,
-- which records the applied revision, is not part of the platform schema and is
-- omitted.
--
-- Secrets stored in system_settings are Fernet ciphertext at rest. No secret
-- values belong in this file, .env.example, or the public repository.

-- ---------------------------------------------------------------------------
-- Extensions
-- ---------------------------------------------------------------------------

CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

COMMENT ON EXTENSION pg_trgm IS 'text similarity measurement and index searching based on trigrams';

CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA public;

COMMENT ON EXTENSION "uuid-ossp" IS 'generate universally unique identifiers (UUIDs)';

-- ---------------------------------------------------------------------------
-- Enumerated types
-- ---------------------------------------------------------------------------

CREATE TYPE asset_type AS ENUM (
    'domain',
    'ip_address',
    'email_account',
    'keyword_domain',
    'keyword_title',
    'brand_name'
);

CREATE TYPE user_role AS ENUM (
    'admin',
    'analyst',
    'viewer'
);

-- ---------------------------------------------------------------------------
-- Tables and their sequences
-- ---------------------------------------------------------------------------

CREATE TABLE alert_deliveries (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    job_id uuid,
    threat_type character varying(100) NOT NULL,
    channel character varying(20) NOT NULL,
    target character varying(512),
    payload json NOT NULL,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone,
    locked_at timestamp with time zone,
    sent_at timestamp with time zone,
    last_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_token character varying(64),
    batch_id character varying(64),
    parts json,
    acknowledged_parts integer DEFAULT 0 NOT NULL
);

CREATE TABLE alert_recipient_state (
    key character varying(64) NOT NULL,
    next_send_at timestamp with time zone,
    lease_token character varying(64),
    lease_expires_at timestamp with time zone
);

CREATE TABLE assets (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    asset_type asset_type NOT NULL,
    asset_value character varying(512) NOT NULL,
    normalized_value character varying(512),
    criticality character varying(50) DEFAULT 'medium'::character varying NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE breach_catalogue (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    source character varying(100) NOT NULL,
    breach_name character varying(255) NOT NULL,
    title character varying(255) DEFAULT ''::character varying NOT NULL,
    domain character varying(255) DEFAULT ''::character varying NOT NULL,
    breach_date date,
    added_date timestamp with time zone,
    modified_date timestamp with time zone,
    pwn_count integer DEFAULT 0 NOT NULL,
    data_classes json DEFAULT '[]'::json NOT NULL,
    attributes json DEFAULT '{}'::json NOT NULL,
    last_synced_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE dns_expiry_monitors (
    id uuid NOT NULL,
    asset_id uuid NOT NULL,
    kind character varying(32) NOT NULL,
    subject character varying(253) NOT NULL,
    state character varying(32) NOT NULL,
    checked_at timestamp with time zone NOT NULL,
    successful_at timestamp with time zone,
    expires_at timestamp with time zone,
    certificate_id character varying(128),
    not_before timestamp with time zone,
    observation_id uuid,
    cycle character varying(64),
    alerted_thresholds json NOT NULL,
    stale_alerted_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE dns_security_observations (
    id uuid NOT NULL,
    observation_key character varying(64) NOT NULL,
    observation_type character varying(32) NOT NULL,
    subject character varying(253) NOT NULL,
    record_type character varying(16),
    value character varying(1000),
    source character varying(32) NOT NULL,
    first_seen_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone,
    status character varying(16) DEFAULT 'current'::character varying NOT NULL,
    metadata_json json DEFAULT '{}'::json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE drp_audit_logs (
    envelope_version INTEGER,
    operation_id UUID,
    cause_id UUID,
    recorded_at TIMESTAMP WITH TIME ZONE,
    actor_kind VARCHAR(24),
    stage VARCHAR(32),
    outcome VARCHAR(16),
    event_class VARCHAR(48),
    context JSON,
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    "timestamp" timestamp with time zone NOT NULL,
    user_id uuid,
    action character varying(120) NOT NULL,
    ip_address character varying(64) NOT NULL,
    details json DEFAULT '{}'::json NOT NULL
);

CREATE TABLE drp_breaches (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    breach_name character varying(255) NOT NULL,
    title character varying(255) NOT NULL,
    domain character varying(255) NOT NULL,
    breach_date date NOT NULL,
    pwn_count integer DEFAULT 0 NOT NULL,
    description text,
    data_classes json DEFAULT '[]'::json NOT NULL,
    matched_email character varying(255),
    matched_domain character varying(255),
    status character varying(50) DEFAULT 'active'::character varying NOT NULL,
    exposure_kind character varying(32) DEFAULT 'breach'::character varying NOT NULL,
    severity character varying(16) DEFAULT 'unknown'::character varying NOT NULL,
    attributes json DEFAULT '{}'::json NOT NULL,
    last_seen_at timestamp with time zone,
    verified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    source_id character varying(100) NOT NULL
);

CREATE TABLE drp_connectors (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    name character varying(100) NOT NULL,
    connector_type character varying(32) NOT NULL,
    status character varying(32) DEFAULT 'enabled'::character varying NOT NULL,
    api_version character varying(32),
    default_job_type character varying(50) NOT NULL,
    manifest json,
    config json,
    last_seen_at timestamp with time zone,
    last_error character varying(2000),
    info json,
    token_hash character varying(64),
    token_prefix character varying(16),
    token_created_at timestamp with time zone,
    token_last_used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    provider character varying(32),
    quota_group character varying(64),
    readiness json,
    addon json,
    last_success_at timestamp with time zone,
    source_account_id uuid,
    aliases json DEFAULT '[]'::json NOT NULL,
    CONSTRAINT ck_connectors_status CHECK (((status)::text = ANY ((ARRAY['enabled'::character varying, 'disabled'::character varying])::text[])))
);

CREATE TABLE drp_findings (
    id uuid NOT NULL,
    module character varying(32) NOT NULL,
    finding_kind character varying(32) NOT NULL,
    connector_name character varying(100) NOT NULL,
    job_id uuid,
    dedup_key character varying(512) NOT NULL,
    title character varying(512) NOT NULL,
    matched_asset character varying(512),
    status character varying(50) DEFAULT 'active'::character varying NOT NULL,
    payload json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE drp_modules (
    id character varying(32) NOT NULL,
    label character varying(120) NOT NULL,
    description text,
    finding_kind character varying(32) NOT NULL,
    asset_types json NOT NULL,
    fields json NOT NULL,
    dedup_fields json NOT NULL,
    title_field character varying(64),
    storage json NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    builtin boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE drp_phishing_domains (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    phishing_domain character varying(512) NOT NULL,
    matched_asset character varying(512) NOT NULL,
    ip_address character varying(255),
    web_ports character varying(255),
    detection_source character varying(100) NOT NULL,
    original_domain character varying(512),
    whois_registrar character varying(255),
    whois_abuse_email character varying(255),
    domain_created_at timestamp with time zone,
    status character varying(50) DEFAULT 'active'::character varying NOT NULL,
    confidence smallint DEFAULT '0'::smallint NOT NULL,
    signals json DEFAULT '{}'::json NOT NULL,
    digest_queued_at timestamp with time zone,
    verdict character varying(32),
    verdict_reason character varying(2000),
    verdict_by uuid,
    verdict_at timestamp with time zone,
    takedown_requested_at timestamp with time zone,
    takedown_resolved_at timestamp with time zone,
    hosting_abuse_email character varying(255),
    hosting_asn character varying(64),
    hosting_org character varying(255),
    urlscan_uuid character varying(128),
    urlscan_screenshot_url character varying(1024),
    urlscan_result_url character varying(1024),
    urlscan_verdict character varying(64),
    urlscan_page_title character varying(512),
    urlscan_final_url character varying(1024),
    urlscan_checked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE drp_refresh_families (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    family_id uuid NOT NULL,
    user_id uuid NOT NULL,
    last_jti character varying(120),
    last_issued_at timestamp with time zone,
    revoked boolean DEFAULT false NOT NULL,
    revoked_at timestamp with time zone,
    revoked_reason character varying(120),
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE ingestion_events (
    id uuid NOT NULL,
    event_key character varying(128) NOT NULL,
    kind character varying(32) NOT NULL,
    module character varying(32) NOT NULL,
    entity_id uuid NOT NULL,
    job_id uuid,
    payload json NOT NULL,
    processed_at timestamp with time zone,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone,
    last_error character varying(128),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE jobs (
    id uuid NOT NULL,
    job_type character varying(50) NOT NULL,
    status character varying(32) DEFAULT 'pending'::character varying NOT NULL,
    created_by uuid,
    task_id character varying(128),
    title character varying(255),
    error_message text,
    params json,
    result_summary json,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    lease_expires_at timestamp with time zone,
    last_heartbeat_at timestamp with time zone,
    attempt_count integer DEFAULT 0 NOT NULL,
    claimed_by_connector character varying(100),
    lease_token character varying(64),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    connector_id uuid,
    schedule_key character varying(128),
    session_authority json,
    CONSTRAINT ck_jobs_job_type_len CHECK (((char_length((job_type)::text) >= 1) AND (char_length((job_type)::text) <= 50))),
    CONSTRAINT ck_jobs_status_len CHECK (((char_length((status)::text) >= 1) AND (char_length((status)::text) <= 32)))
);

CREATE TABLE phishing_candidate_signals (
    id uuid NOT NULL,
    candidate_id uuid NOT NULL,
    name character varying(64) NOT NULL,
    value json NOT NULL,
    confidence smallint DEFAULT '0'::smallint NOT NULL,
    observed_at timestamp with time zone,
    source character varying(100)
);

CREATE TABLE report_artifact_cleanup (
    artifact_name character varying(255) NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    report_id uuid
);

CREATE TABLE report_audit_outbox (
    id uuid NOT NULL,
    event_key character varying(255) NOT NULL,
    action character varying(80) NOT NULL,
    report_id uuid NOT NULL,
    job_id uuid,
    details json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text
);

CREATE TABLE report_queue_control (
    id integer NOT NULL,
    touched_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE SEQUENCE report_queue_control_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE report_queue_control_id_seq OWNED BY report_queue_control.id;

CREATE TABLE report_branding_versions (
    version bigint NOT NULL,
    display_name character varying(120) NOT NULL,
    accent_color character varying(7) NOT NULL,
    logo_png bytea,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_report_branding_version_positive CHECK (version >= 1),
    CONSTRAINT ck_report_branding_name_length CHECK (length(display_name) BETWEEN 1 AND 120),
    CONSTRAINT ck_report_branding_color_length CHECK (length(accent_color) = 7),
    CONSTRAINT ck_report_branding_logo_size CHECK (logo_png IS NULL OR length(logo_png) BETWEEN 1 AND 524288)
);

CREATE TABLE report_branding_profile (
    id integer NOT NULL,
    current_version bigint NOT NULL,
    CONSTRAINT ck_report_branding_profile_singleton CHECK (id = 1)
);

ALTER TABLE ONLY report_branding_versions
    ADD CONSTRAINT report_branding_versions_pkey PRIMARY KEY (version);

ALTER TABLE ONLY report_branding_profile
    ADD CONSTRAINT report_branding_profile_pkey PRIMARY KEY (id);

ALTER TABLE ONLY report_branding_profile
    ADD CONSTRAINT fk_branding_profile_version FOREIGN KEY (current_version) REFERENCES report_branding_versions(version) ON DELETE RESTRICT;

CREATE TABLE reports (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    report_name character varying(255) NOT NULL,
    created_by uuid,
    file_path character varying(512) NOT NULL,
    status character varying(50) DEFAULT 'pending'::character varying NOT NULL,
    is_truncated boolean DEFAULT false NOT NULL,
    truncation_metadata json,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    generation_started_at timestamp with time zone,
    template character varying(32) DEFAULT 'standard'::character varying NOT NULL,
    sections json,
    branding_version bigint,
    CONSTRAINT ck_reports_template_snapshot CHECK ((template = 'standard' AND sections IS NULL AND branding_version IS NULL) OR (template = 'executive_v1' AND sections IS NOT NULL AND branding_version IS NOT NULL))
);

CREATE TABLE schedule_occurrences (
    key character varying(128) NOT NULL,
    job_id uuid,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE source_accounts (
    id uuid NOT NULL,
    source_id character varying(32) NOT NULL,
    name character varying(64) NOT NULL,
    credential_ref character varying(128),
    policy json NOT NULL,
    access_state character varying(32) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    api_key_encrypted text,
    api_key_hint character varying(16)
);

CREATE TABLE source_observations (
    id uuid NOT NULL,
    module character varying(32) NOT NULL,
    source character varying(100) NOT NULL,
    observation_key character varying(64) NOT NULL,
    subject character varying(253) NOT NULL,
    matched_asset character varying(512) NOT NULL,
    candidate_id uuid,
    job_id uuid,
    first_seen_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    observed_at timestamp with time zone,
    status character varying(32) NOT NULL,
    payload json NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    connector_id uuid,
    source_account_id uuid,
    provenance json DEFAULT '{}'::json NOT NULL
);

CREATE TABLE installation_license (
    id integer NOT NULL,
    deployment_id character varying(36) NOT NULL,
    version bigint NOT NULL,
    sequence bigint NOT NULL,
    document text,
    fingerprint character varying(64),
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_installation_license_singleton CHECK (id = 1),
    CONSTRAINT ck_installation_license_version CHECK (version >= 1 AND sequence >= 0),
    CONSTRAINT ck_installation_license_document CHECK ((document IS NULL AND fingerprint IS NULL AND sequence = 0) OR (document IS NOT NULL AND fingerprint IS NOT NULL AND sequence > 0))
);

ALTER TABLE ONLY installation_license
    ADD CONSTRAINT installation_license_pkey PRIMARY KEY (id);

CREATE TABLE system_settings (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    smtp_host character varying(255),
    smtp_user character varying(255),
    smtp_password character varying(1024),
    smtp_from_email character varying(1024),
    smtp_port integer DEFAULT 587 NOT NULL,
    smtp_security_mode character varying(16) DEFAULT 'starttls'::character varying NOT NULL,
    alert_recipient_email character varying(1024),
    telegram_bot_token character varying(1024),
    urlscan_api_key character varying(1024),
    telegram_chat_ids json,
    email_alerts_enabled boolean DEFAULT false NOT NULL,
    telegram_alerts_enabled boolean DEFAULT false NOT NULL,
    webhook_alerts_enabled boolean DEFAULT false NOT NULL,
    webhook_url character varying(2048),
    webhook_secret character varying(1024),
    webhook_format character varying(32) DEFAULT 'generic_json'::character varying NOT NULL,
    alert_email_user_ids json,
    schedule_phishing json,
    schedule_breaches json,
    alert_confidence_direct smallint,
    alert_confidence_digest smallint,
    alert_phishing_digest_enabled boolean,
    alert_phishing_digest_hour_utc smallint,
    alert_no_channel_retry_hours smallint,
    alert_candidate_change_notifications boolean,
    alert_breach_noise_policy character varying(32),
    alert_breach_digest_threshold smallint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    schedule_dns_security json,
    schedule_exposure json,
    schedules json,
    singleton_key integer DEFAULT 1 NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    CONSTRAINT ck_system_settings_singleton CHECK ((singleton_key = 1)),
    CONSTRAINT ck_system_settings_smtp_security_mode CHECK (((smtp_security_mode)::text = ANY ((ARRAY['starttls'::character varying, 'ssl'::character varying, 'plain'::character varying])::text[])))
);

CREATE TABLE users (
    cx_only boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_cx_managed CHECK (NOT cx_only OR (access_mode='managed' AND role='viewer' AND NOT local_recovery_ready AND NOT mf_only)),
    mf_only boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_mf_managed CHECK (NOT mf_only OR (access_mode='managed' AND role='viewer' AND NOT local_recovery_ready)),
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    email character varying(255) NOT NULL,
    password_hash character varying(255) NOT NULL,
    role user_role DEFAULT 'viewer'::user_role NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    full_name character varying(255),
    last_login_at timestamp with time zone,
    failed_login_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    rate_limit_minutes integer DEFAULT 0 NOT NULL,
    totp_secret character varying(1024),
    totp_enabled_at timestamp with time zone,
    totp_last_used_step integer,
    mfa_failed_attempts integer DEFAULT 0 NOT NULL,
    mfa_locked_until timestamp with time zone,
    mfa_recovery_codes json,
    must_change_password boolean DEFAULT false NOT NULL,
    must_enrol_mfa boolean DEFAULT false NOT NULL,
    invitation_token_hash character varying(64),
    invitation_expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    access_mode character varying(16) DEFAULT 'legacy'::character varying NOT NULL,
    access_version bigint DEFAULT '1'::bigint NOT NULL,
    local_recovery_ready boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_users_access_mode CHECK (((access_mode)::text = ANY ((ARRAY['legacy'::character varying, 'managed'::character varying])::text[]))),
    CONSTRAINT ck_users_access_version CHECK ((access_version >= 1))
);

-- ---------------------------------------------------------------------------
-- Column defaults, primary keys and unique constraints
-- ---------------------------------------------------------------------------

ALTER TABLE ONLY report_queue_control ALTER COLUMN id SET DEFAULT nextval('report_queue_control_id_seq'::regclass);

ALTER TABLE ONLY alert_deliveries
    ADD CONSTRAINT alert_deliveries_pkey PRIMARY KEY (id);

ALTER TABLE ONLY alert_recipient_state
    ADD CONSTRAINT alert_recipient_state_pkey PRIMARY KEY (key);

ALTER TABLE ONLY dns_expiry_monitors
    ADD CONSTRAINT dns_expiry_monitors_pkey PRIMARY KEY (id);

ALTER TABLE ONLY drp_findings
    ADD CONSTRAINT drp_findings_pkey PRIMARY KEY (id);

ALTER TABLE ONLY ingestion_events
    ADD CONSTRAINT ingestion_events_event_key_key UNIQUE (event_key);

ALTER TABLE ONLY ingestion_events
    ADD CONSTRAINT ingestion_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY assets
    ADD CONSTRAINT pk_assets PRIMARY KEY (id);

ALTER TABLE ONLY dns_security_observations
    ADD CONSTRAINT pk_dns_security_observations PRIMARY KEY (id);

ALTER TABLE ONLY drp_audit_logs
    ADD CONSTRAINT pk_drp_audit_logs PRIMARY KEY (id);

ALTER TABLE ONLY drp_breaches
    ADD CONSTRAINT pk_drp_breaches PRIMARY KEY (id);

ALTER TABLE ONLY drp_connectors
    ADD CONSTRAINT pk_drp_connectors PRIMARY KEY (id);

ALTER TABLE ONLY drp_modules
    ADD CONSTRAINT pk_drp_modules PRIMARY KEY (id);

ALTER TABLE ONLY drp_phishing_domains
    ADD CONSTRAINT pk_drp_phishing_domains PRIMARY KEY (id);

ALTER TABLE ONLY drp_refresh_families
    ADD CONSTRAINT pk_drp_refresh_families PRIMARY KEY (id);

ALTER TABLE ONLY jobs
    ADD CONSTRAINT pk_jobs PRIMARY KEY (id);

ALTER TABLE ONLY report_artifact_cleanup
    ADD CONSTRAINT pk_report_artifact_cleanup PRIMARY KEY (artifact_name);

ALTER TABLE ONLY report_audit_outbox
    ADD CONSTRAINT pk_report_audit_outbox PRIMARY KEY (id);

ALTER TABLE ONLY report_queue_control
    ADD CONSTRAINT pk_report_queue_control PRIMARY KEY (id);

ALTER TABLE ONLY reports
    ADD CONSTRAINT pk_reports PRIMARY KEY (id);

ALTER TABLE ONLY system_settings
    ADD CONSTRAINT pk_system_settings PRIMARY KEY (id);

ALTER TABLE ONLY users
    ADD CONSTRAINT pk_users PRIMARY KEY (id);

ALTER TABLE ONLY schedule_occurrences
    ADD CONSTRAINT schedule_occurrences_pkey PRIMARY KEY (key);

ALTER TABLE ONLY source_accounts
    ADD CONSTRAINT source_accounts_pkey PRIMARY KEY (id);

ALTER TABLE ONLY source_observations
    ADD CONSTRAINT source_observations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY drp_breaches
    ADD CONSTRAINT uq_breach_email UNIQUE (source_id, breach_name, matched_email);

ALTER TABLE ONLY dns_expiry_monitors
    ADD CONSTRAINT uq_dns_expiry_monitor_asset_kind UNIQUE (asset_id, kind);

ALTER TABLE ONLY dns_security_observations
    ADD CONSTRAINT uq_dns_observation_source_key UNIQUE (source, observation_key);

ALTER TABLE ONLY drp_connectors
    ADD CONSTRAINT uq_drp_connectors_name UNIQUE (name);

ALTER TABLE ONLY drp_phishing_domains
    ADD CONSTRAINT uq_drp_phishing_domains_phishing_domain UNIQUE (phishing_domain);

ALTER TABLE ONLY drp_refresh_families
    ADD CONSTRAINT uq_drp_refresh_families_family_id UNIQUE (family_id);

ALTER TABLE ONLY drp_findings
    ADD CONSTRAINT uq_findings_module_dedup UNIQUE (module, dedup_key);

ALTER TABLE ONLY jobs
    ADD CONSTRAINT uq_jobs_schedule_key UNIQUE (schedule_key);

ALTER TABLE ONLY drp_modules
    ADD CONSTRAINT uq_modules_finding_kind UNIQUE (finding_kind);

ALTER TABLE ONLY report_audit_outbox
    ADD CONSTRAINT uq_report_audit_outbox_event_key UNIQUE (event_key);

ALTER TABLE ONLY source_accounts
    ADD CONSTRAINT uq_source_account UNIQUE (source_id, name);

ALTER TABLE ONLY source_observations
    ADD CONSTRAINT uq_source_observation UNIQUE (module, source, observation_key);

ALTER TABLE ONLY system_settings
    ADD CONSTRAINT uq_system_settings_singleton_key UNIQUE (singleton_key);

ALTER TABLE ONLY users
    ADD CONSTRAINT uq_users_email UNIQUE (email);

ALTER TABLE ONLY breach_catalogue
    ADD CONSTRAINT pk_breach_catalogue PRIMARY KEY (id);

ALTER TABLE ONLY breach_catalogue
    ADD CONSTRAINT uq_breach_catalogue_incident UNIQUE (source, breach_name);

ALTER TABLE ONLY phishing_candidate_signals
    ADD CONSTRAINT phishing_candidate_signals_pkey PRIMARY KEY (id);


-- ---------------------------------------------------------------------------
-- Indexes
-- ---------------------------------------------------------------------------

CREATE INDEX ix_alert_deliveries_batch_id ON alert_deliveries USING btree (batch_id);

CREATE INDEX ix_alert_deliveries_channel ON alert_deliveries USING btree (channel);

CREATE INDEX ix_alert_deliveries_job_id ON alert_deliveries USING btree (job_id);

CREATE INDEX ix_alert_deliveries_next_attempt_at ON alert_deliveries USING btree (next_attempt_at);

CREATE INDEX ix_alert_deliveries_status ON alert_deliveries USING btree (status);

CREATE INDEX ix_alert_deliveries_target ON alert_deliveries USING btree (target);

CREATE INDEX ix_alert_deliveries_threat_type ON alert_deliveries USING btree (threat_type);

CREATE INDEX ix_alert_delivery_due ON alert_deliveries USING btree (status, next_attempt_at, created_at);

CREATE INDEX ix_assets_asset_type ON assets USING btree (asset_type);

CREATE INDEX ix_assets_asset_value_trgm ON assets USING gin (asset_value gin_trgm_ops);

CREATE INDEX ix_assets_created_at_id ON assets USING btree (created_at, id);

CREATE INDEX ix_assets_normalized_value_key ON assets USING btree (lower(rtrim(TRIM(BOTH FROM COALESCE(normalized_value, asset_value)), '.'::text)));

CREATE INDEX ix_assets_normalized_value_trgm ON assets USING gin (normalized_value gin_trgm_ops);

CREATE INDEX ix_audit_job_id ON drp_audit_logs USING btree (((details ->> 'job_id'::text)));

CREATE INDEX ix_audit_request_id ON drp_audit_logs USING btree (((details ->> 'request_id'::text)));

CREATE INDEX ix_audit_timestamp_id ON drp_audit_logs USING btree ("timestamp", id);

CREATE INDEX ix_breach_catalogue_source_domain ON breach_catalogue USING btree (source, domain);

CREATE INDEX ix_dns_expiry_monitor_due ON dns_expiry_monitors USING btree (state, expires_at);

CREATE INDEX ix_dns_observation_expires ON dns_security_observations USING btree (expires_at);

CREATE INDEX ix_dns_observation_source_seen ON dns_security_observations USING btree (source, last_seen_at);

CREATE INDEX ix_dns_observation_subject_type ON dns_security_observations USING btree (subject, observation_type);

CREATE INDEX ix_dns_security_observations_observation_type ON dns_security_observations USING btree (observation_type);

CREATE INDEX ix_dns_security_observations_source ON dns_security_observations USING btree (source);

CREATE INDEX ix_dns_security_observations_subject ON dns_security_observations USING btree (subject);

CREATE INDEX ix_dns_security_observations_subject_key ON dns_security_observations USING btree (lower(rtrim(TRIM(BOTH FROM subject), '.'::text)));

CREATE INDEX ix_dns_security_observations_value_key ON dns_security_observations USING btree (lower(rtrim(TRIM(BOTH FROM value), '.'::text)));

CREATE INDEX ix_drp_audit_logs_action ON drp_audit_logs USING btree (action);

CREATE INDEX ix_drp_audit_logs_timestamp ON drp_audit_logs USING btree ("timestamp");

CREATE INDEX ix_drp_audit_logs_user_id ON drp_audit_logs USING btree (user_id);

CREATE INDEX ix_drp_audit_logs_user_timestamp ON drp_audit_logs USING btree (user_id, "timestamp");

CREATE INDEX ix_drp_breaches_exposure_kind ON drp_breaches USING btree (exposure_kind);

CREATE INDEX ix_drp_breaches_matched_domain ON drp_breaches USING btree (matched_domain);

CREATE INDEX ix_drp_breaches_severity ON drp_breaches USING btree (severity);

CREATE INDEX ix_drp_breaches_matched_domain_key ON drp_breaches USING btree (lower(rtrim(TRIM(BOTH FROM matched_domain), '.'::text)));

CREATE INDEX ix_drp_breaches_matched_email ON drp_breaches USING btree (matched_email);

CREATE INDEX ix_drp_breaches_matched_email_domain ON drp_breaches USING btree (lower(split_part((matched_email)::text, '@'::text, 2)));

CREATE INDEX ix_drp_breaches_matched_email_key ON drp_breaches USING btree (lower(rtrim(TRIM(BOTH FROM matched_email), '.'::text)));

CREATE INDEX ix_drp_breaches_status ON drp_breaches USING btree (status);

CREATE INDEX ix_drp_connectors_connector_type ON drp_connectors USING btree (connector_type);

CREATE UNIQUE INDEX ix_drp_connectors_name ON drp_connectors USING btree (name);

CREATE UNIQUE INDEX ix_drp_connectors_token_hash ON drp_connectors USING btree (token_hash);

CREATE INDEX ix_drp_findings_connector_name ON drp_findings USING btree (connector_name);

CREATE INDEX ix_drp_findings_matched_asset ON drp_findings USING btree (matched_asset);

CREATE INDEX ix_drp_findings_matched_asset_key ON drp_findings USING btree (lower(rtrim(TRIM(BOTH FROM matched_asset), '.'::text)));

CREATE INDEX ix_drp_findings_module_created ON drp_findings USING btree (module, created_at);

CREATE INDEX ix_drp_findings_status ON drp_findings USING btree (status);

CREATE INDEX ix_drp_phishing_domains_matched_asset ON drp_phishing_domains USING btree (matched_asset);

CREATE INDEX ix_drp_phishing_domains_matched_asset_key ON drp_phishing_domains USING btree (lower(rtrim(TRIM(BOTH FROM matched_asset), '.'::text)));

CREATE UNIQUE INDEX ix_drp_phishing_domains_phishing_domain ON drp_phishing_domains USING btree (phishing_domain);

CREATE INDEX ix_drp_phishing_domains_status ON drp_phishing_domains USING btree (status);

CREATE UNIQUE INDEX ix_drp_refresh_families_family_id ON drp_refresh_families USING btree (family_id);

CREATE INDEX ix_drp_refresh_families_revoked ON drp_refresh_families USING btree (revoked);

CREATE INDEX ix_drp_refresh_families_user_id ON drp_refresh_families USING btree (user_id);

CREATE INDEX ix_jobs_connector_id ON jobs USING btree (connector_id);

CREATE INDEX ix_jobs_created_by ON jobs USING btree (created_by);

CREATE INDEX ix_jobs_job_type ON jobs USING btree (job_type);

CREATE INDEX ix_jobs_lease_expires_at ON jobs USING btree (lease_expires_at);

CREATE INDEX ix_jobs_status ON jobs USING btree (status);

CREATE INDEX ix_jobs_task_id ON jobs USING btree (task_id);

CREATE INDEX ix_phishing_candidate_signals_candidate ON phishing_candidate_signals USING btree (candidate_id);


CREATE INDEX ix_report_artifact_cleanup_available_at ON report_artifact_cleanup USING btree (available_at);

CREATE INDEX ix_report_artifact_cleanup_report_id ON report_artifact_cleanup USING btree (report_id);

CREATE INDEX ix_report_audit_outbox_available_at ON report_audit_outbox USING btree (available_at);

CREATE INDEX ix_report_audit_outbox_report_id ON report_audit_outbox USING btree (report_id);

CREATE INDEX ix_reports_created_at ON reports USING btree (created_at);

CREATE INDEX ix_reports_status ON reports USING btree (status);
CREATE INDEX ix_reports_branding_version ON reports USING btree (branding_version);

CREATE INDEX ix_source_observations_matched_asset ON source_observations USING btree (matched_asset);

CREATE INDEX ix_source_observations_matched_asset_key ON source_observations USING btree (lower(rtrim(TRIM(BOTH FROM matched_asset), '.'::text)));

CREATE INDEX ix_source_observations_module_seen ON source_observations USING btree (module, last_seen_at);


CREATE UNIQUE INDEX ix_users_email ON users USING btree (email);

CREATE UNIQUE INDEX uq_assets_type_normalized_value ON assets USING btree (asset_type, normalized_value) WHERE (normalized_value IS NOT NULL);

CREATE UNIQUE INDEX uq_breach_domain_only ON drp_breaches USING btree (source_id, breach_name, matched_domain) WHERE ((matched_domain IS NOT NULL) AND (matched_email IS NULL));

-- ---------------------------------------------------------------------------
-- Foreign keys
-- ---------------------------------------------------------------------------

ALTER TABLE ONLY alert_deliveries
    ADD CONSTRAINT alert_deliveries_job_id_fkey FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE SET NULL;


ALTER TABLE ONLY dns_expiry_monitors
    ADD CONSTRAINT dns_expiry_monitors_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE;

ALTER TABLE ONLY dns_expiry_monitors
    ADD CONSTRAINT dns_expiry_monitors_observation_id_fkey FOREIGN KEY (observation_id) REFERENCES dns_security_observations(id) ON DELETE SET NULL;

ALTER TABLE ONLY drp_connectors
    ADD CONSTRAINT drp_connectors_source_account_id_fkey FOREIGN KEY (source_account_id) REFERENCES source_accounts(id) ON DELETE SET NULL;

ALTER TABLE ONLY drp_findings
    ADD CONSTRAINT drp_findings_module_fkey FOREIGN KEY (module) REFERENCES drp_modules(id) ON DELETE RESTRICT;

ALTER TABLE ONLY drp_refresh_families
    ADD CONSTRAINT fk_drp_refresh_families_user_id_users FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY jobs
    ADD CONSTRAINT fk_jobs_created_by_users FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY reports
    ADD CONSTRAINT fk_reports_created_by_users FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY reports
    ADD CONSTRAINT fk_reports_branding_version FOREIGN KEY (branding_version) REFERENCES report_branding_versions(version) ON DELETE RESTRICT;

ALTER TABLE ONLY ingestion_events
    ADD CONSTRAINT ingestion_events_job_id_fkey FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE SET NULL;

ALTER TABLE ONLY jobs
    ADD CONSTRAINT jobs_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES drp_connectors(id) ON DELETE SET NULL;

ALTER TABLE ONLY schedule_occurrences
    ADD CONSTRAINT schedule_occurrences_job_id_fkey FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE SET NULL;

ALTER TABLE ONLY phishing_candidate_signals
    ADD CONSTRAINT phishing_candidate_signals_candidate_id_fkey FOREIGN KEY (candidate_id) REFERENCES drp_phishing_domains(id) ON DELETE CASCADE;


ALTER TABLE ONLY source_observations
    ADD CONSTRAINT source_observations_candidate_id_fkey FOREIGN KEY (candidate_id) REFERENCES drp_phishing_domains(id) ON DELETE CASCADE;

ALTER TABLE ONLY source_observations
    ADD CONSTRAINT source_observations_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES drp_connectors(id) ON DELETE SET NULL;

ALTER TABLE ONLY source_observations
    ADD CONSTRAINT source_observations_source_account_id_fkey FOREIGN KEY (source_account_id) REFERENCES source_accounts(id) ON DELETE SET NULL;

CREATE TABLE suppression_rules (
    id uuid NOT NULL,
    scope character varying(32) NOT NULL,
    match_type character varying(32) NOT NULL,
    pattern character varying(512) NOT NULL,
    reason character varying(500),
    is_active boolean NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY suppression_rules
    ADD CONSTRAINT suppression_rules_pkey PRIMARY KEY (id);

ALTER TABLE ONLY suppression_rules
    ADD CONSTRAINT suppression_rules_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX ix_suppression_rules_scope ON suppression_rules USING btree (scope);
CREATE INDEX ix_suppression_rules_match_type ON suppression_rules USING btree (match_type);
CREATE INDEX ix_suppression_rules_is_active ON suppression_rules USING btree (is_active);
CREATE INDEX ix_suppression_rules_scope_active ON suppression_rules USING btree (scope, is_active);
CREATE UNIQUE INDEX uq_suppression_rules_scope_type_pattern ON suppression_rules USING btree (scope, match_type, pattern);

CREATE TABLE service_api_tokens (
    id uuid NOT NULL,
    name character varying(120) NOT NULL,
    token_prefix character varying(24) NOT NULL,
    token_hash character varying(64) NOT NULL,
    role character varying(32) NOT NULL,
    created_by uuid,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    last_used_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

ALTER TABLE ONLY service_api_tokens
    ADD CONSTRAINT service_api_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY service_api_tokens
    ADD CONSTRAINT service_api_tokens_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

CREATE UNIQUE INDEX ix_service_api_tokens_token_hash ON service_api_tokens USING btree (token_hash);
CREATE INDEX ix_service_api_tokens_revoked_at ON service_api_tokens USING btree (revoked_at);

-- Enterprise Access Management schema (disabled enrollment by default).

CREATE TABLE eam_asset_group_members (
    group_id uuid NOT NULL,
    asset_id uuid NOT NULL
);

CREATE TABLE eam_asset_groups (
    id uuid NOT NULL,
    name character varying(120) NOT NULL,
    name_key character varying(120) NOT NULL,
    description text,
    version bigint DEFAULT '1'::bigint NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_eam_asset_groups_name CHECK (((length(TRIM(BOTH FROM name)) >= 1) AND ((name_key)::text = lower(TRIM(BOTH FROM name))))),
    CONSTRAINT ck_eam_asset_groups_version CHECK ((version >= 1))
);

CREATE TABLE eam_assignments (
    id uuid NOT NULL,
    user_id uuid,
    user_group_id uuid,
    role_id uuid NOT NULL,
    asset_group_id uuid NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT '1'::bigint NOT NULL,
    starts_at timestamp with time zone,
    ends_at timestamp with time zone,
    basis character varying(240),
    author_id uuid,
    revoked_at timestamp with time zone,
    revoked_by uuid,
    CONSTRAINT ck_eam_assignment_period CHECK (((version >= 1) AND (((starts_at IS NULL) AND (ends_at IS NULL)) OR ((starts_at IS NOT NULL) AND (ends_at IS NOT NULL) AND (ends_at > starts_at) AND (basis IS NOT NULL))))),
    CONSTRAINT ck_eam_assignment_revoked CHECK (((revoked_at IS NULL) OR (NOT is_active))),
    CONSTRAINT ck_eam_assignments_one_subject CHECK ((((user_id IS NULL) AND (user_group_id IS NOT NULL)) OR ((user_id IS NOT NULL) AND (user_group_id IS NULL))))
);

CREATE TABLE eam_policy (
    id integer NOT NULL,
    revision bigint DEFAULT '1'::bigint NOT NULL,
    protected_enrollment boolean DEFAULT false NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_eam_policy_revision CHECK ((revision >= 1)),
    CONSTRAINT ck_eam_policy_singleton CHECK ((id = 1))
);

CREATE TABLE eam_report_assets (
    report_id uuid NOT NULL,
    asset_id uuid NOT NULL
);

CREATE TABLE eam_report_files (
    report_id uuid NOT NULL,
    phase character varying(16) NOT NULL,
    seal character varying(64) NOT NULL,
    payload bytea,
    CONSTRAINT ck_eam_report_files_phase CHECK (((phase IN ('queued','cancelled')) AND payload IS NULL) OR (phase = 'ready' AND payload IS NOT NULL AND length(payload) BETWEEN 1 AND 67108864)),
    CONSTRAINT ck_eam_report_files_seal CHECK (length(seal) = 64)
);

ALTER TABLE ONLY eam_report_files
    ADD CONSTRAINT eam_report_files_pkey PRIMARY KEY (report_id);

CREATE TABLE eam_report_proofs (
    report_id uuid NOT NULL,
    installation_id uuid NOT NULL,
    actor_id uuid,
    asset_group_id uuid NOT NULL,
    policy_revision bigint NOT NULL,
    format_version integer NOT NULL,
    action character varying(32) NOT NULL,
    artifact_sha256 character varying(64) NOT NULL,
    source_manifest json NOT NULL,
    sensitive boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_eam_report_proofs_action CHECK (((action)::text = 'reports.generate'::text)),
    CONSTRAINT ck_eam_report_proofs_digest CHECK ((length((artifact_sha256)::text) = 64)),
    CONSTRAINT ck_eam_report_proofs_versions CHECK (((policy_revision >= 1) AND (format_version >= 1)))
);

CREATE TABLE eam_report_recipients (
    report_id uuid NOT NULL,
    user_id uuid NOT NULL
);

CREATE TABLE eam_role_actions (
    role_id uuid NOT NULL,
    action character varying(32) NOT NULL,
    CONSTRAINT ck_eam_role_actions_action CHECK (((action)::text = ANY ((ARRAY['assets.read'::character varying, 'findings.read'::character varying, 'findings.triage'::character varying, 'dashboard.read'::character varying, 'reports.read'::character varying, 'reports.generate'::character varying, 'exports.create'::character varying, 'sensitive.read'::character varying])::text[])))
);

CREATE TABLE eam_roles (
    id uuid NOT NULL,
    name character varying(120) NOT NULL,
    name_key character varying(120) NOT NULL,
    description text,
    version bigint DEFAULT '1'::bigint NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_eam_roles_name CHECK (((length(TRIM(BOTH FROM name)) >= 1) AND ((name_key)::text = lower(TRIM(BOTH FROM name))))),
    CONSTRAINT ck_eam_roles_version CHECK ((version >= 1))
);

CREATE TABLE eam_user_group_members (
    group_id uuid NOT NULL,
    user_id uuid NOT NULL
);

CREATE TABLE eam_user_groups (
    id uuid NOT NULL,
    name character varying(120) NOT NULL,
    name_key character varying(120) NOT NULL,
    description text,
    version bigint DEFAULT '1'::bigint NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_eam_user_groups_name CHECK (((length(TRIM(BOTH FROM name)) >= 1) AND ((name_key)::text = lower(TRIM(BOTH FROM name))))),
    CONSTRAINT ck_eam_user_groups_version CHECK ((version >= 1))
);

ALTER TABLE ONLY eam_asset_group_members
    ADD CONSTRAINT eam_asset_group_members_pkey PRIMARY KEY (group_id, asset_id);

ALTER TABLE ONLY eam_asset_groups
    ADD CONSTRAINT eam_asset_groups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT eam_assignments_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_policy
    ADD CONSTRAINT eam_policy_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_report_assets
    ADD CONSTRAINT eam_report_assets_pkey PRIMARY KEY (report_id, asset_id);

ALTER TABLE ONLY eam_report_proofs
    ADD CONSTRAINT eam_report_proofs_pkey PRIMARY KEY (report_id);

ALTER TABLE ONLY eam_report_recipients
    ADD CONSTRAINT eam_report_recipients_pkey PRIMARY KEY (report_id, user_id);

ALTER TABLE ONLY eam_role_actions
    ADD CONSTRAINT eam_role_actions_pkey PRIMARY KEY (role_id, action);

ALTER TABLE ONLY eam_roles
    ADD CONSTRAINT eam_roles_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_user_group_members
    ADD CONSTRAINT eam_user_group_members_pkey PRIMARY KEY (group_id, user_id);

ALTER TABLE ONLY eam_user_groups
    ADD CONSTRAINT eam_user_groups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_asset_groups
    ADD CONSTRAINT uq_eam_asset_groups_name UNIQUE (name_key);

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT uq_eam_assignments_group UNIQUE (user_group_id, role_id, asset_group_id);

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT uq_eam_assignments_user UNIQUE (user_id, role_id, asset_group_id);

ALTER TABLE ONLY eam_roles
    ADD CONSTRAINT uq_eam_roles_name UNIQUE (name_key);

ALTER TABLE ONLY eam_user_groups
    ADD CONSTRAINT uq_eam_user_groups_name UNIQUE (name_key);

ALTER TABLE ONLY eam_asset_group_members
    ADD CONSTRAINT fk_eam_asset_group_members_asset_id FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_asset_group_members
    ADD CONSTRAINT fk_eam_asset_group_members_group_id FOREIGN KEY (group_id) REFERENCES eam_asset_groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT fk_eam_assignments_asset_group_id FOREIGN KEY (asset_group_id) REFERENCES eam_asset_groups(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT fk_eam_assignments_created_by FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT fk_eam_assignments_role_id FOREIGN KEY (role_id) REFERENCES eam_roles(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT fk_eam_assignments_user_group_id FOREIGN KEY (user_group_id) REFERENCES eam_user_groups(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_assignments
    ADD CONSTRAINT fk_eam_assignments_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_report_files
    ADD CONSTRAINT fk_eam_report_files_proof FOREIGN KEY (report_id) REFERENCES eam_report_proofs(report_id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_report_assets
    ADD CONSTRAINT fk_eam_report_assets_report_id FOREIGN KEY (report_id) REFERENCES eam_report_proofs(report_id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_report_proofs
    ADD CONSTRAINT fk_eam_report_proofs_actor_id FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY eam_report_proofs
    ADD CONSTRAINT fk_eam_report_proofs_report_id FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_report_recipients
    ADD CONSTRAINT fk_eam_report_recipients_report_id FOREIGN KEY (report_id) REFERENCES eam_report_proofs(report_id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_report_recipients
    ADD CONSTRAINT fk_eam_report_recipients_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_role_actions
    ADD CONSTRAINT fk_eam_role_actions_role_id FOREIGN KEY (role_id) REFERENCES eam_roles(id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_user_group_members
    ADD CONSTRAINT fk_eam_user_group_members_group_id FOREIGN KEY (group_id) REFERENCES eam_user_groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY eam_user_group_members
    ADD CONSTRAINT fk_eam_user_group_members_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT;

CREATE INDEX ix_eam_asset_group_members_asset ON eam_asset_group_members USING btree (asset_id);

CREATE INDEX ix_eam_assignments_asset_group ON eam_assignments USING btree (asset_group_id);

CREATE INDEX ix_eam_assignments_creator ON eam_assignments USING btree (created_by);

CREATE INDEX ix_eam_assignments_role ON eam_assignments USING btree (role_id);

CREATE INDEX ix_eam_report_assets_asset ON eam_report_assets USING btree (asset_id);

CREATE INDEX ix_eam_report_proofs_actor ON eam_report_proofs USING btree (actor_id);

CREATE INDEX ix_eam_report_recipients_user ON eam_report_recipients USING btree (user_id);

CREATE INDEX ix_eam_user_group_members_user ON eam_user_group_members USING btree (user_id);

CREATE TABLE eam_delegated (
    id uuid NOT NULL,
    limit_id uuid NOT NULL,
    limit_version bigint NOT NULL,
    version bigint NOT NULL,
    delegate_id uuid NOT NULL,
    recipient_id uuid NOT NULL,
    starts_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    path_ids json NOT NULL,
    basis character varying(240) NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    closed_at timestamp with time zone,
    closed_by uuid,
    reason character varying(48),
    CONSTRAINT ck_eam_delegated_period CHECK (((starts_at < ends_at) AND (recipient_id <> delegate_id) AND (version >= 1)))
);

CREATE TABLE eam_limits (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    delegate_id uuid NOT NULL,
    author_id uuid NOT NULL,
    role_id uuid NOT NULL,
    people_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    version bigint NOT NULL,
    starts_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    max_seconds bigint NOT NULL,
    basis character varying(240) NOT NULL,
    snapshot json NOT NULL,
    excluded json NOT NULL,
    closed_at timestamp with time zone,
    closed_by uuid,
    reason character varying(48),
    CONSTRAINT ck_eam_limit_period CHECK (((ends_at > starts_at) AND (max_seconds > 0) AND (version > 0)))
);

CREATE TABLE eam_paths (
    id uuid NOT NULL,
    limit_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_version bigint NOT NULL,
    member_group uuid,
    asset_id uuid NOT NULL,
    action character varying(32) NOT NULL,
    live_id uuid,
    live_asset uuid,
    lost_at timestamp with time zone,
    CONSTRAINT ck_eam_path_action CHECK (((action)::text = ANY ((ARRAY['assets.read'::character varying, 'findings.read'::character varying, 'findings.triage'::character varying, 'dashboard.read'::character varying])::text[]))),
    CONSTRAINT ck_eam_path_live CHECK ((((lost_at IS NOT NULL) AND (live_id IS NULL) AND (live_asset IS NULL)) OR ((lost_at IS NULL) AND (live_id IS NOT NULL) AND (live_asset IS NOT NULL) AND (live_id = source_id) AND (live_asset = asset_id))))
);

CREATE TABLE eam_review_decisions (
    review_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    request_id uuid NOT NULL,
    decision character varying(16) NOT NULL,
    reason character varying(32) NOT NULL,
    decided_at timestamp with time zone NOT NULL,
    revision bigint NOT NULL,
    evidence json NOT NULL,
    CONSTRAINT ck_eam_review_decision CHECK ((((decision)::text = ANY ((ARRAY['keep'::character varying, 'revoke'::character varying])::text[])) AND (revision > 0)))
);

CREATE TABLE eam_reviews (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    reviewer_id uuid NOT NULL,
    requested_by uuid NOT NULL,
    created_at timestamp with time zone NOT NULL,
    due_at timestamp with time zone NOT NULL,
    kind character varying(16) NOT NULL,
    target_id uuid NOT NULL,
    version bigint NOT NULL,
    revision bigint NOT NULL,
    snapshot json NOT NULL,
    checksum character varying(64) NOT NULL,
    CONSTRAINT ck_eam_review_kind CHECK (((kind)::text = ANY ((ARRAY['assignment'::character varying, 'limit'::character varying, 'grant'::character varying])::text[]))),
    CONSTRAINT ck_eam_review_period CHECK (((revision > 0) AND (version > 0) AND (due_at > created_at)))
);

ALTER TABLE ONLY eam_review_decisions
    ADD CONSTRAINT eam_review_decisions_pkey PRIMARY KEY (review_id);

ALTER TABLE ONLY eam_reviews
    ADD CONSTRAINT eam_reviews_pkey PRIMARY KEY (id);

CREATE INDEX ix_eam_review_queue ON eam_reviews USING btree (installation_id, reviewer_id, due_at);

CREATE INDEX ix_eam_review_request ON eam_review_decisions USING btree (request_id);

CREATE INDEX ix_eam_review_subject ON eam_reviews USING btree (installation_id, kind, target_id, version);

ALTER TABLE ONLY eam_review_decisions
    ADD CONSTRAINT eam_review_decisions_review_id_fkey FOREIGN KEY (review_id) REFERENCES eam_reviews(id) ON DELETE RESTRICT;

CREATE TABLE eam_receipts (
    installation_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    operation character varying(32) NOT NULL,
    request_id uuid NOT NULL,
    fingerprint character varying(64) NOT NULL,
    target_id uuid NOT NULL,
    revision bigint NOT NULL,
    decided_at timestamp with time zone NOT NULL,
    evidence json NOT NULL
);

ALTER TABLE ONLY eam_delegated
    ADD CONSTRAINT eam_delegated_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_limits
    ADD CONSTRAINT eam_limits_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_paths
    ADD CONSTRAINT eam_paths_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_receipts
    ADD CONSTRAINT eam_receipts_pkey PRIMARY KEY (installation_id, actor_id, operation, request_id);

ALTER TABLE ONLY eam_delegated
    ADD CONSTRAINT uq_eam_delegated UNIQUE (limit_id, recipient_id, starts_at, version);

ALTER TABLE ONLY eam_paths
    ADD CONSTRAINT uq_eam_path UNIQUE (limit_id, source_id, asset_id, action);

CREATE INDEX ix_eam_assignments_end ON eam_assignments USING btree (ends_at);

CREATE INDEX ix_eam_delegated_actor ON eam_delegated USING btree (delegate_id, ends_at);

CREATE INDEX ix_eam_delegated_recipient ON eam_delegated USING btree (recipient_id, ends_at);

CREATE INDEX ix_eam_limit_actor ON eam_limits USING btree (delegate_id, ends_at);

CREATE INDEX ix_eam_limit_people ON eam_limits USING btree (people_id);

CREATE INDEX ix_eam_limit_role ON eam_limits USING btree (role_id);

CREATE INDEX ix_eam_limit_scope ON eam_limits USING btree (scope_id);

CREATE INDEX ix_eam_path_asset ON eam_paths USING btree (live_asset);

CREATE INDEX ix_eam_path_assignment ON eam_paths USING btree (live_id);

CREATE INDEX ix_eam_path_group ON eam_paths USING btree (member_group);

ALTER TABLE ONLY eam_delegated
    ADD CONSTRAINT eam_delegated_limit_id_fkey FOREIGN KEY (limit_id) REFERENCES eam_limits(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_paths
    ADD CONSTRAINT eam_paths_limit_id_fkey FOREIGN KEY (limit_id) REFERENCES eam_limits(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_paths
    ADD CONSTRAINT eam_paths_live_asset_fkey FOREIGN KEY (live_asset) REFERENCES assets(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_paths
    ADD CONSTRAINT eam_paths_live_id_fkey FOREIGN KEY (live_id) REFERENCES eam_assignments(id) ON DELETE RESTRICT;

CREATE TABLE eam_candidates (
    limit_id uuid NOT NULL,
    user_id uuid NOT NULL,
    delegate_id uuid NOT NULL,
    role_id uuid NOT NULL,
    people_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    CONSTRAINT ck_eam_candidate_other CHECK ((user_id <> delegate_id))
);

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_pkey PRIMARY KEY (limit_id, user_id);

CREATE INDEX ix_eam_candidate_delegate ON eam_candidates USING btree (delegate_id);

CREATE INDEX ix_eam_candidate_people ON eam_candidates USING btree (people_id);

CREATE INDEX ix_eam_candidate_role ON eam_candidates USING btree (role_id);

CREATE INDEX ix_eam_candidate_scope ON eam_candidates USING btree (scope_id);

CREATE INDEX ix_eam_candidate_user ON eam_candidates USING btree (user_id);

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_delegate_id_fkey FOREIGN KEY (delegate_id) REFERENCES users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_limit_id_fkey FOREIGN KEY (limit_id) REFERENCES eam_limits(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_people_id_fkey FOREIGN KEY (people_id) REFERENCES eam_user_groups(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_role_id_fkey FOREIGN KEY (role_id) REFERENCES eam_roles(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES eam_asset_groups(id) ON DELETE RESTRICT;

ALTER TABLE ONLY eam_candidates
    ADD CONSTRAINT eam_candidates_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT;

-- Verified external identities and independent group leases.
CREATE TABLE eam_identity_links (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    issuer character varying(512) NOT NULL,
    subject character varying(255) NOT NULL,
    provider_key character varying(64) NOT NULL,
    user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    state character varying(16) NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    approved_by uuid,
    proof_issued_at timestamp with time zone,
    CONSTRAINT uq_eam_identity_pair UNIQUE (installation_id, issuer, subject),
    CONSTRAINT ck_eam_identity_state CHECK (state IN ('pending','approved','suspended','revoked') AND version >= 1)
);
ALTER TABLE ONLY eam_identity_links
    ADD CONSTRAINT eam_identity_links_pkey PRIMARY KEY (id);
CREATE INDEX ix_eam_identity_user ON eam_identity_links (user_id);

CREATE TABLE eam_identity_mappings (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    provider_key character varying(64) NOT NULL,
    external_group character varying(255) NOT NULL,
    group_id uuid NOT NULL REFERENCES eam_user_groups(id) ON DELETE RESTRICT,
    enabled boolean NOT NULL,
    version bigint NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT uq_eam_identity_mapping UNIQUE (installation_id, provider_key, external_group, group_id),
    CONSTRAINT ck_eam_identity_mapping_version CHECK (version >= 1)
);
ALTER TABLE ONLY eam_identity_mappings
    ADD CONSTRAINT eam_identity_mappings_pkey PRIMARY KEY (id);
CREATE INDEX ix_eam_identity_mapping_group ON eam_identity_mappings (group_id);

CREATE TABLE eam_identity_memberships (
    id uuid NOT NULL,
    link_id uuid NOT NULL REFERENCES eam_identity_links(id) ON DELETE RESTRICT,
    mapping_id uuid NOT NULL REFERENCES eam_identity_mappings(id) ON DELETE RESTRICT,
    mapping_version bigint NOT NULL,
    license_version bigint NOT NULL,
    state character varying(16) NOT NULL,
    version bigint NOT NULL,
    verified_at timestamp with time zone NOT NULL,
    valid_until timestamp with time zone NOT NULL,
    evidence_digest character varying(64) NOT NULL,
    CONSTRAINT uq_eam_identity_membership UNIQUE (link_id, mapping_id),
    CONSTRAINT ck_eam_identity_membership_state CHECK (state IN ('active','withdrawn','retired') AND version >= 1 AND mapping_version >= 1 AND valid_until > verified_at)
);
ALTER TABLE ONLY eam_identity_memberships
    ADD CONSTRAINT eam_identity_memberships_pkey PRIMARY KEY (id);
CREATE INDEX ix_eam_identity_membership_mapping ON eam_identity_memberships (mapping_id);

CREATE TABLE eam_identity_sessions (
    family_id uuid NOT NULL REFERENCES drp_refresh_families(family_id) ON DELETE CASCADE,
    link_id uuid NOT NULL REFERENCES eam_identity_links(id) ON DELETE RESTRICT,
    link_version bigint NOT NULL,
    CONSTRAINT ck_eam_identity_session_version CHECK (link_version >= 1)
);
ALTER TABLE ONLY eam_identity_sessions
    ADD CONSTRAINT eam_identity_sessions_pkey PRIMARY KEY (family_id);
CREATE INDEX ix_eam_identity_session_link ON eam_identity_sessions (link_id);

CREATE TABLE eam_identity_providers (
    installation_id uuid NOT NULL,
    provider_key character varying(64) NOT NULL,
    suspended boolean NOT NULL,
    version bigint NOT NULL,
    changed_at timestamp with time zone NOT NULL,
    actor_id uuid NOT NULL,
    CONSTRAINT ck_eam_identity_provider_version CHECK (version >= 1)
);
ALTER TABLE ONLY eam_identity_providers
    ADD CONSTRAINT eam_identity_providers_pkey PRIMARY KEY (installation_id, provider_key);

-- Session policy foundations. No policy is seeded by this migration.
CREATE TABLE eam_session_policies (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    version bigint NOT NULL,
    selector character varying(16) NOT NULL,
    selector_id uuid,
    legacy_role character varying(16),
    phase character varying(16) NOT NULL,
    idle_minutes integer NOT NULL,
    absolute_hours integer NOT NULL,
    proof_minutes integer NOT NULL,
    factors json NOT NULL,
    operations json NOT NULL,
    effective_at timestamp with time zone NOT NULL,
    transition_end timestamp with time zone NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone NOT NULL,
    approval_license_version bigint,
    approval_grace_end timestamp with time zone,
    approved_by uuid,
    approved_at timestamp with time zone,
    retired_by uuid,
    retired_at timestamp with time zone,
    CONSTRAINT ck_eam_session_policy_version CHECK (version >= 1),
    CONSTRAINT ck_eam_session_policy_selector CHECK (selector IN ('installation','managed','legacy_role','manual_group','user')),
    CONSTRAINT ck_eam_session_policy_target CHECK (
        (selector IN ('installation','managed') AND selector_id IS NULL AND legacy_role IS NULL) OR
        (selector IN ('manual_group','user') AND selector_id IS NOT NULL AND legacy_role IS NULL) OR
        (selector = 'legacy_role' AND selector_id IS NULL AND legacy_role IS NOT NULL AND legacy_role IN ('admin','analyst','viewer'))
    ),
    CONSTRAINT ck_eam_session_policy_phase CHECK (phase IN ('draft','scheduled','enforced','retired')),
    CONSTRAINT ck_eam_session_policy_limits CHECK (
        idle_minutes BETWEEN 5 AND 60 AND absolute_hours BETWEEN 1 AND 24
        AND idle_minutes < absolute_hours * 60 AND proof_minutes BETWEEN 1 AND 15
    ),
    CONSTRAINT ck_eam_session_policy_transition CHECK (transition_end >= effective_at),
    CONSTRAINT ck_eam_session_policy_approval CHECK (
        (approval_license_version IS NULL AND approval_grace_end IS NULL AND approved_by IS NULL AND approved_at IS NULL) OR
        (approval_license_version IS NOT NULL AND approval_license_version >= 1 AND approval_grace_end IS NOT NULL AND approval_grace_end > transition_end AND approved_by IS NOT NULL AND approved_at IS NOT NULL)
    ),
    CONSTRAINT ck_eam_session_policy_scheduled CHECK (phase <> 'scheduled' OR approval_license_version IS NOT NULL),
    CONSTRAINT ck_eam_session_policy_retirement CHECK (
        (phase = 'retired' AND retired_at IS NOT NULL AND retired_by IS NOT NULL) OR
        (phase <> 'retired' AND retired_at IS NULL AND retired_by IS NULL)
    )
);
CREATE INDEX ix_eam_session_policy_installation ON eam_session_policies (installation_id, phase);

CREATE TABLE eam_family_assurance (
    family_id uuid NOT NULL REFERENCES drp_refresh_families(family_id) ON DELETE CASCADE,
    installation_id uuid NOT NULL,
    method character varying(16) NOT NULL,
    version bigint NOT NULL,
    factor character varying(16),
    verified_at timestamp with time zone,
    valid_until timestamp with time zone,
    authenticated_at timestamp with time zone NOT NULL,
    last_activity timestamp with time zone NOT NULL,
    absolute_until timestamp with time zone,
    floor json,
    access_version bigint NOT NULL,
    provider_key character varying(64),
    provider_version bigint,
    CONSTRAINT ck_eam_family_assurance_version CHECK (version >= 1 AND access_version >= 1),
    CONSTRAINT ck_eam_family_assurance_provider CHECK ((provider_key IS NULL AND provider_version IS NULL) OR (provider_key IS NOT NULL AND provider_version >= 1)),
    CONSTRAINT ck_eam_family_assurance_method CHECK (method IN ('password','oidc')),
    CONSTRAINT ck_eam_family_assurance_factor CHECK (factor IS NULL OR factor IN ('local_totp','verified_idp')),
    CONSTRAINT ck_eam_family_assurance_evidence CHECK (
        (factor IS NULL AND verified_at IS NULL AND valid_until IS NULL) OR
        (factor IS NOT NULL AND verified_at IS NOT NULL AND (valid_until IS NULL OR valid_until > verified_at))
    ),
    CONSTRAINT ck_eam_family_assurance_time CHECK (last_activity >= authenticated_at AND
        (absolute_until IS NULL OR absolute_until > authenticated_at))
);

CREATE TABLE eam_provider_assurance_profiles (
    installation_id uuid NOT NULL,
    provider_key character varying(64) NOT NULL,
    version bigint NOT NULL,
    issuer character varying(512) NOT NULL,
    client_id character varying(255) NOT NULL,
    accepted_acr json NOT NULL,
    required_amr json NOT NULL,
    max_age_seconds integer NOT NULL,
    enabled boolean NOT NULL,
    changed_at timestamp with time zone NOT NULL,
    approved_by uuid NOT NULL,
    CONSTRAINT ck_eam_provider_assurance_version_age CHECK (version >= 1 AND max_age_seconds BETWEEN 1 AND 900)
);


CREATE TABLE eam_session_proof_receipts (
    receipt_hash character varying(64) NOT NULL,
    family_id uuid NOT NULL REFERENCES drp_refresh_families(family_id) ON DELETE CASCADE,
    installation_id uuid NOT NULL,
    user_id uuid NOT NULL,
    purpose character varying(32) NOT NULL,
    request_hash character varying(64) NOT NULL,
    policy_revision bigint NOT NULL,
    access_version bigint NOT NULL,
    assurance_version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    CONSTRAINT ck_eam_session_receipt_versions CHECK (policy_revision >= 1 AND access_version >= 1 AND assurance_version >= 1),
    CONSTRAINT ck_eam_session_receipt_time CHECK (expires_at > created_at AND (consumed_at IS NULL OR consumed_at >= created_at))
);
CREATE INDEX ix_eam_session_receipt_family ON eam_session_proof_receipts (family_id);

ALTER TABLE ONLY eam_session_policies
    ADD CONSTRAINT eam_session_policies_pkey PRIMARY KEY (id);

ALTER TABLE ONLY eam_family_assurance
    ADD CONSTRAINT eam_family_assurance_pkey PRIMARY KEY (family_id);

ALTER TABLE ONLY eam_provider_assurance_profiles
    ADD CONSTRAINT eam_provider_assurance_profiles_pkey PRIMARY KEY (installation_id, provider_key);

ALTER TABLE ONLY eam_session_proof_receipts
    ADD CONSTRAINT eam_session_proof_receipts_pkey PRIMARY KEY (receipt_hash);

CREATE TABLE eam_scim_sources (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    name varchar(128) NOT NULL,
    state varchar(16) NOT NULL,
    provider_key varchar(64) NOT NULL,
    issuer varchar(512) NOT NULL,
    client_id varchar(255) NOT NULL,
    org varchar(128) NOT NULL,
    profile varchar(32) NOT NULL,
    trust_version bigint NOT NULL,
    generation uuid NOT NULL,
    sequence bigint NOT NULL,
    configuration json NOT NULL,
    last_success timestamp with time zone,
    reconciled_at timestamp with time zone,
    baseline bigint NOT NULL,
    cutoff timestamp with time zone,
    CONSTRAINT uq_scim_sources_0 UNIQUE (installation_id,id),
    CONSTRAINT uq_scim_sources_1 UNIQUE (installation_id,name),
    CONSTRAINT ck_scim_sources_2 CHECK (state IN ('draft','active','incident','quarantined','retired') AND baseline>=0 AND trust_version>0),
    CONSTRAINT ck_scim_sources_3 CHECK (version >= 1)
);
ALTER TABLE ONLY eam_scim_sources
    ADD CONSTRAINT eam_scim_sources_pkey PRIMARY KEY (id);

CREATE TABLE eam_scim_credentials (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    key_id varchar(64) NOT NULL,
    digest varchar(64) NOT NULL,
    scopes varchar(32) NOT NULL,
    epoch bigint NOT NULL,
    generation uuid NOT NULL,
    trust_version bigint NOT NULL,
    starts_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    last_used timestamp with time zone,
    CONSTRAINT uq_scim_credentials_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_credentials_1 UNIQUE (key_id),
    CONSTRAINT ck_scim_credentials_3 CHECK (ends_at>starts_at AND epoch>0),
    CONSTRAINT fk_scim_credentials_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_credentials_5 CHECK (version >= 1)
);
ALTER TABLE ONLY eam_scim_credentials
    ADD CONSTRAINT eam_scim_credentials_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_credentials_2 ON eam_scim_credentials (source_id,revoked_at);

CREATE TABLE eam_scim_users (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    user_name varchar(255) NOT NULL,
    comparison_key varchar(255) NOT NULL,
    external_id varchar(255),
    active boolean NOT NULL,
    profile json NOT NULL,
    work_mail varchar(254),
    deleted_at timestamp with time zone,
    CONSTRAINT uq_scim_users_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT ck_scim_users_3 CHECK (length(user_name)>0),
    CONSTRAINT fk_scim_users_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_users_5 CHECK (version >= 1)
);
ALTER TABLE ONLY eam_scim_users
    ADD CONSTRAINT eam_scim_users_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX uq_scim_users_1 ON eam_scim_users (installation_id,source_id,comparison_key) WHERE deleted_at IS NULL;
CREATE INDEX ix_scim_users_2 ON eam_scim_users (installation_id,source_id,external_id);

CREATE TABLE eam_scim_groups (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    display_name varchar(255) NOT NULL,
    comparison_key varchar(768) NOT NULL,
    external_id varchar(255),
    deleted_at timestamp with time zone,
    CONSTRAINT uq_scim_groups_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT ck_scim_groups_3 CHECK (length(display_name)>0),
    CONSTRAINT fk_scim_groups_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_groups_5 CHECK (version >= 1)
);
ALTER TABLE ONLY eam_scim_groups
    ADD CONSTRAINT eam_scim_groups_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX uq_scim_groups_1 ON eam_scim_groups (installation_id,source_id,comparison_key) WHERE deleted_at IS NULL;
CREATE INDEX ix_scim_groups_2 ON eam_scim_groups (installation_id,source_id,external_id);

CREATE TABLE eam_scim_members (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    group_id uuid NOT NULL,
    person_id uuid NOT NULL,
    requested boolean NOT NULL,
    state varchar(16) NOT NULL,
    positive_after timestamp with time zone NOT NULL,
    generation uuid NOT NULL,
    last_removed_version bigint,
    CONSTRAINT uq_scim_members_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_members_1 UNIQUE (group_id,person_id),
    CONSTRAINT ck_scim_members_3 CHECK (state IN ('eligible','withdrawn','requested','retired')),
    CONSTRAINT fk_scim_members_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_members_5 CHECK (version >= 1),
    CONSTRAINT fk_scim_members_6 FOREIGN KEY (installation_id,source_id,group_id) REFERENCES eam_scim_groups (installation_id,source_id,id) ON DELETE RESTRICT,
    CONSTRAINT fk_scim_members_7 FOREIGN KEY (installation_id,source_id,person_id) REFERENCES eam_scim_users (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_members
    ADD CONSTRAINT eam_scim_members_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_members_2 ON eam_scim_members (person_id,group_id);

CREATE TABLE eam_scim_periods (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    person_id uuid NOT NULL,
    sequence bigint NOT NULL,
    state varchar(24) NOT NULL,
    generation uuid NOT NULL,
    reason varchar(64) NOT NULL,
    local_deny boolean NOT NULL,
    started_at timestamp with time zone NOT NULL,
    paused_at timestamp with time zone,
    ended_at timestamp with time zone,
    CONSTRAINT uq_scim_periods_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_periods_1 UNIQUE (person_id,sequence),
    CONSTRAINT ck_scim_periods_3 CHECK (state IN ('prepared','verified','enabled','suspended','return_pending','ended','quarantined') AND sequence>0),
    CONSTRAINT fk_scim_periods_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_periods_5 CHECK (version >= 1),
    CONSTRAINT fk_scim_periods_6 FOREIGN KEY (installation_id,source_id,person_id) REFERENCES eam_scim_users (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_periods
    ADD CONSTRAINT eam_scim_periods_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX uq_scim_periods_2 ON eam_scim_periods (person_id) WHERE ended_at IS NULL;

CREATE TABLE eam_scim_anchors (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    org varchar(128) NOT NULL,
    provider_key varchar(64) NOT NULL,
    digest varchar(64) NOT NULL,
    person_id uuid NOT NULL,
    state varchar(16) NOT NULL,
    retired_at timestamp with time zone,
    CONSTRAINT uq_scim_anchors_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT fk_scim_anchors_3 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_anchors_4 CHECK (version >= 1),
    CONSTRAINT fk_scim_anchors_5 FOREIGN KEY (installation_id,source_id,person_id) REFERENCES eam_scim_users (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_anchors
    ADD CONSTRAINT eam_scim_anchors_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_anchors_1 ON eam_scim_anchors (installation_id,provider_key,digest);
CREATE UNIQUE INDEX uq_scim_anchors_2 ON eam_scim_anchors (installation_id,provider_key,digest) WHERE state = 'verified';

CREATE TABLE eam_scim_bindings (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    period_id uuid NOT NULL,
    user_id uuid REFERENCES users(id) ON DELETE RESTRICT,
    link_id uuid REFERENCES eam_identity_links(id) ON DELETE RESTRICT,
    link_version bigint,
    user_version bigint,
    mode varchar(16) NOT NULL,
    admission varchar(16) NOT NULL,
    approved_by uuid,
    approval_version bigint,
    rule_version bigint NOT NULL,
    anchor_id uuid,
    subject_digest varchar(64),
    barrier timestamp with time zone NOT NULL,
    CONSTRAINT uq_scim_bindings_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_bindings_1 UNIQUE (period_id),
    CONSTRAINT ck_scim_bindings_4 CHECK (mode IN ('owner','link','membership') AND admission IN ('pending','approved','blocked','ended')),
    CONSTRAINT fk_scim_bindings_5 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_bindings_6 CHECK (version >= 1),
    CONSTRAINT fk_scim_bindings_7 FOREIGN KEY (installation_id,source_id,period_id) REFERENCES eam_scim_periods (installation_id,source_id,id) ON DELETE RESTRICT,
    CONSTRAINT fk_scim_bindings_8 FOREIGN KEY (installation_id,source_id,anchor_id) REFERENCES eam_scim_anchors (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_bindings
    ADD CONSTRAINT eam_scim_bindings_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX uq_scim_bindings_2 ON eam_scim_bindings (installation_id,user_id) WHERE mode = 'owner' AND admission <> 'ended';
CREATE INDEX ix_scim_bindings_3 ON eam_scim_bindings (link_id);

CREATE TABLE eam_scim_mappings (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    group_id uuid NOT NULL,
    identity_mapping_id uuid NOT NULL REFERENCES eam_identity_mappings(id) ON DELETE RESTRICT,
    mapping_version bigint NOT NULL,
    target_id uuid NOT NULL REFERENCES eam_user_groups(id) ON DELETE RESTRICT,
    provider_key varchar(64) NOT NULL,
    state varchar(16) NOT NULL,
    barrier timestamp with time zone NOT NULL,
    actor_id uuid NOT NULL,
    generation uuid NOT NULL,
    CONSTRAINT uq_scim_mappings_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT fk_scim_mappings_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_mappings_5 CHECK (version >= 1),
    CONSTRAINT fk_scim_mappings_6 FOREIGN KEY (installation_id,source_id,group_id) REFERENCES eam_scim_groups (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_mappings
    ADD CONSTRAINT eam_scim_mappings_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX uq_scim_mappings_1 ON eam_scim_mappings (installation_id,identity_mapping_id) WHERE state = 'active';
CREATE INDEX ix_scim_mappings_2 ON eam_scim_mappings (group_id);
CREATE INDEX ix_scim_mappings_3 ON eam_scim_mappings (identity_mapping_id);

CREATE TABLE eam_scim_evidence (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    binding_id uuid NOT NULL,
    mapping_id uuid NOT NULL,
    member_id uuid NOT NULL,
    membership_id uuid NOT NULL REFERENCES eam_identity_memberships(id) ON DELETE RESTRICT,
    membership_version bigint NOT NULL,
    binding_version bigint NOT NULL,
    mapping_version bigint NOT NULL,
    member_version bigint NOT NULL,
    period_version bigint NOT NULL,
    generation uuid NOT NULL,
    trust_version bigint NOT NULL,
    license_version bigint NOT NULL,
    challenge_at timestamp with time zone NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    verified_at timestamp with time zone NOT NULL,
    valid_until timestamp with time zone NOT NULL,
    CONSTRAINT uq_scim_evidence_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_evidence_1 UNIQUE (membership_id,membership_version),
    CONSTRAINT ck_scim_evidence_3 CHECK (valid_until>verified_at),
    CONSTRAINT fk_scim_evidence_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_evidence_5 CHECK (version >= 1),
    CONSTRAINT fk_scim_evidence_6 FOREIGN KEY (installation_id,source_id,binding_id) REFERENCES eam_scim_bindings (installation_id,source_id,id) ON DELETE RESTRICT,
    CONSTRAINT fk_scim_evidence_7 FOREIGN KEY (installation_id,source_id,mapping_id) REFERENCES eam_scim_mappings (installation_id,source_id,id) ON DELETE RESTRICT,
    CONSTRAINT fk_scim_evidence_8 FOREIGN KEY (installation_id,source_id,member_id) REFERENCES eam_scim_members (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_evidence
    ADD CONSTRAINT eam_scim_evidence_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_evidence_2 ON eam_scim_evidence (binding_id,valid_until);

CREATE TABLE eam_scim_changes (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    sequence bigint NOT NULL,
    actor_kind varchar(16) NOT NULL,
    actor_id uuid,
    key_id varchar(64),
    generation uuid NOT NULL,
    operation varchar(64) NOT NULL,
    target_id uuid,
    digest varchar(64) NOT NULL,
    operation_id varchar(128),
    revision bigint NOT NULL,
    outcome varchar(32) NOT NULL,
    correlation varchar(64) NOT NULL,
    effect json NOT NULL,
    CONSTRAINT uq_scim_changes_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_changes_1 UNIQUE (source_id,sequence),
    CONSTRAINT uq_scim_changes_2 UNIQUE (source_id,generation,operation_id),
    CONSTRAINT fk_scim_changes_4 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_changes_5 CHECK (version >= 1)
);
ALTER TABLE ONLY eam_scim_changes
    ADD CONSTRAINT eam_scim_changes_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_changes_3 ON eam_scim_changes (target_id,created_at);

CREATE TABLE eam_scim_impacts (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    change_id uuid NOT NULL,
    target_id uuid NOT NULL,
    kind varchar(32) NOT NULL,
    prior bigint NOT NULL,
    current bigint NOT NULL,
    CONSTRAINT uq_scim_impacts_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT fk_scim_impacts_3 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_impacts_4 CHECK (version >= 1),
    CONSTRAINT fk_scim_impacts_5 FOREIGN KEY (installation_id,source_id,change_id) REFERENCES eam_scim_changes (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_impacts
    ADD CONSTRAINT eam_scim_impacts_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_impacts_1 ON eam_scim_impacts (installation_id,created_at,target_id);
CREATE INDEX ix_scim_impacts_2 ON eam_scim_impacts (source_id,created_at,target_id);

CREATE TABLE eam_scim_incidents (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    change_id uuid NOT NULL,
    reason varchar(64) NOT NULL,
    state varchar(16) NOT NULL,
    baseline bigint NOT NULL,
    threshold bigint NOT NULL,
    targets json NOT NULL,
    resolved_by uuid,
    resolved_at timestamp with time zone,
    CONSTRAINT uq_scim_incidents_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT fk_scim_incidents_2 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_incidents_3 CHECK (version >= 1),
    CONSTRAINT fk_scim_incidents_4 FOREIGN KEY (installation_id,source_id,change_id) REFERENCES eam_scim_changes (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_incidents
    ADD CONSTRAINT eam_scim_incidents_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_incidents_1 ON eam_scim_incidents (source_id,state);

CREATE TABLE eam_scim_reconciliations (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    generation uuid NOT NULL,
    sequence bigint NOT NULL,
    reference varchar(128) NOT NULL,
    digest varchar(64) NOT NULL,
    total bigint NOT NULL,
    ordinal bigint NOT NULL,
    entries bigint NOT NULL,
    phase varchar(16) NOT NULL,
    verified_by uuid NOT NULL,
    approved_at timestamp with time zone,
    baseline bigint NOT NULL,
    CONSTRAINT uq_scim_reconciliations_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_reconciliations_1 UNIQUE (source_id,generation,reference,ordinal),
    CONSTRAINT ck_scim_reconciliations_2 CHECK (total>0 AND ordinal>=0 AND ordinal<total),
    CONSTRAINT fk_scim_reconciliations_3 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_reconciliations_4 CHECK (version >= 1)
);
ALTER TABLE ONLY eam_scim_reconciliations
    ADD CONSTRAINT eam_scim_reconciliations_pkey PRIMARY KEY (id);

CREATE TABLE eam_scim_outbox (
    id uuid NOT NULL,
    installation_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    change_id uuid NOT NULL,
    subject_id uuid NOT NULL,
    generation uuid NOT NULL,
    action varchar(32) NOT NULL,
    effect_version bigint NOT NULL,
    state varchar(16) NOT NULL,
    attempts bigint NOT NULL,
    next_at timestamp with time zone NOT NULL,
    CONSTRAINT uq_scim_outbox_0 UNIQUE (installation_id,source_id,id),
    CONSTRAINT uq_scim_outbox_1 UNIQUE (change_id,action,subject_id),
    CONSTRAINT fk_scim_outbox_3 FOREIGN KEY (installation_id,source_id) REFERENCES eam_scim_sources (installation_id,id) ON DELETE RESTRICT,
    CONSTRAINT ck_scim_outbox_4 CHECK (version >= 1),
    CONSTRAINT fk_scim_outbox_5 FOREIGN KEY (installation_id,source_id,change_id) REFERENCES eam_scim_changes (installation_id,source_id,id) ON DELETE RESTRICT
);
ALTER TABLE ONLY eam_scim_outbox
    ADD CONSTRAINT eam_scim_outbox_pkey PRIMARY KEY (id);
CREATE INDEX ix_scim_outbox_2 ON eam_scim_outbox (state,next_at);

-- 0012 Audit evidence
CREATE TABLE audit_attempts (
	event UUID NOT NULL,
	generation BIGINT NOT NULL,
	epoch UUID NOT NULL,
	at TIMESTAMP WITH TIME ZONE NOT NULL,
	result VARCHAR(32) NOT NULL,
	id UUID NOT NULL
);

ALTER TABLE ONLY audit_attempts
    ADD CONSTRAINT audit_attempts_pkey PRIMARY KEY (id);

CREATE TABLE audit_bundles (
	epoch UUID NOT NULL,
	owner UUID,
	number BIGINT,
	state VARCHAR(32) NOT NULL,
	digest VARCHAR(64) NOT NULL,
	content BYTEA,
	expires TIMESTAMP WITH TIME ZONE,
	created TIMESTAMP WITH TIME ZONE NOT NULL,
	receipt JSON,
	id UUID NOT NULL,
	CONSTRAINT uq_segment_serial UNIQUE (epoch, number)
);

ALTER TABLE ONLY audit_bundles
    ADD CONSTRAINT audit_bundles_pkey PRIMARY KEY (id);

CREATE TABLE audit_deliveries (
	epoch UUID NOT NULL,
	generation BIGINT NOT NULL,
	event UUID NOT NULL,
	state VARCHAR(32) NOT NULL,
	available TIMESTAMP WITH TIME ZONE NOT NULL,
	tries INTEGER NOT NULL,
	reason VARCHAR(40),
	lease UUID,
	size INTEGER NOT NULL
);

ALTER TABLE ONLY audit_deliveries
    ADD CONSTRAINT audit_deliveries_pkey PRIMARY KEY (epoch, generation, event);

CREATE INDEX ix_delivery_ready ON audit_deliveries (generation, state, available);

CREATE TABLE audit_holds (
	category VARCHAR(48),
	start TIMESTAMP WITH TIME ZONE NOT NULL,
	"end" TIMESTAMP WITH TIME ZONE NOT NULL,
	version BIGINT NOT NULL,
	released BOOLEAN NOT NULL,
	id UUID NOT NULL,
	CONSTRAINT ck_audit_hold_range CHECK ("end" > start)
);

ALTER TABLE ONLY audit_holds
    ADD CONSTRAINT audit_holds_pkey PRIMARY KEY (id);

CREATE TABLE audit_intents (
	epoch UUID NOT NULL,
	actor UUID NOT NULL,
	family UUID NOT NULL,
	access_version BIGINT NOT NULL,
	policy BIGINT NOT NULL,
	license_version BIGINT NOT NULL,
	revision BIGINT NOT NULL,
	command JSON NOT NULL,
	digest VARCHAR(64) NOT NULL,
	proof_ref VARCHAR(64),
	state VARCHAR(24) NOT NULL,
	created TIMESTAMP WITH TIME ZONE NOT NULL,
	expires TIMESTAMP WITH TIME ZONE NOT NULL,
	result JSON NOT NULL,
	id UUID NOT NULL
);

ALTER TABLE ONLY audit_intents
    ADD CONSTRAINT audit_intents_pkey PRIMARY KEY (id);

CREATE INDEX ix_evidence_jobs ON audit_intents (state, expires);

CREATE TABLE audit_purges (
	created TIMESTAMP WITH TIME ZONE NOT NULL,
	revision BIGINT NOT NULL,
	cutoff TIMESTAMP WITH TIME ZONE NOT NULL,
	count INTEGER NOT NULL,
	digest VARCHAR(64) NOT NULL,
	id UUID NOT NULL
);

ALTER TABLE ONLY audit_purges
    ADD CONSTRAINT audit_purges_pkey PRIMARY KEY (id);

CREATE TABLE audit_scope_state (
	id INTEGER NOT NULL,
	installation UUID NOT NULL,
	epoch UUID NOT NULL,
	revision BIGINT NOT NULL,
	frozen BOOLEAN NOT NULL,
	archive BOOLEAN NOT NULL,
	periods JSON NOT NULL,
	destination VARCHAR(64),
	generation BIGINT NOT NULL,
	paused BOOLEAN NOT NULL,
	gap TIMESTAMP WITH TIME ZONE,
	since TIMESTAMP WITH TIME ZONE,
	checkpoint VARCHAR(64),
	number BIGINT NOT NULL,
	CONSTRAINT ck_audit_singleton CHECK (id = 1 AND revision > 0)
);

ALTER TABLE ONLY audit_scope_state
    ADD CONSTRAINT audit_scope_state_pkey PRIMARY KEY (id);

CREATE INDEX ix_audit_class_time ON drp_audit_logs (event_class, timestamp, id);

CREATE INDEX ix_audit_operation ON drp_audit_logs (operation_id);

CREATE TABLE audit_case_items (
	operation UUID NOT NULL,
	event UUID NOT NULL,
	ordinal INTEGER NOT NULL,
	CONSTRAINT uq_audit_position UNIQUE (operation, ordinal),
	FOREIGN KEY(operation) REFERENCES audit_intents (id)
);

ALTER TABLE ONLY audit_case_items
    ADD CONSTRAINT audit_case_items_pkey PRIMARY KEY (operation, event);

CREATE INDEX ix_case_event ON audit_case_items (event);

CREATE TABLE audit_consents (
	hold_id UUID NOT NULL,
	version BIGINT NOT NULL,
	actor UUID NOT NULL,
	intent UUID NOT NULL,
	FOREIGN KEY(hold_id) REFERENCES audit_holds (id),
	UNIQUE (intent),
	FOREIGN KEY(intent) REFERENCES audit_intents (id)
);

ALTER TABLE ONLY audit_consents
    ADD CONSTRAINT audit_consents_pkey PRIMARY KEY (hold_id, version, actor);

CREATE TABLE audit_segment_items (
	epoch UUID NOT NULL,
	event UUID NOT NULL,
	segment UUID NOT NULL,
	FOREIGN KEY(segment) REFERENCES audit_bundles (id)
);

ALTER TABLE ONLY audit_segment_items
    ADD CONSTRAINT audit_segment_items_pkey PRIMARY KEY (epoch, event);

CREATE INDEX ix_audit_segment_items_segment ON audit_segment_items (segment);

-- Enterprise Operations (0013_operations)
CREATE TABLE ops_access (
    person UUID NOT NULL,
    mode VARCHAR(12) NOT NULL,
    asset UUID NOT NULL,
    action VARCHAR(32) NOT NULL,
    employment BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL,
    id UUID NOT NULL,
    CONSTRAINT uq_ops_access UNIQUE (person, asset, action)
);

ALTER TABLE ONLY ops_access
    ADD CONSTRAINT ops_access_pkey PRIMARY KEY (id);

CREATE TABLE ops_command (
    epoch UUID NOT NULL,
    actor UUID NOT NULL,
    family UUID NOT NULL,
    key UUID NOT NULL,
    digest VARCHAR(64) NOT NULL,
    challenge VARCHAR(64) NOT NULL,
    payload JSON NOT NULL,
    expires TIMESTAMP WITH TIME ZONE NOT NULL,
    result JSON,
    id UUID NOT NULL,
    CONSTRAINT uq_ops_key UNIQUE (epoch, actor, key)
);

ALTER TABLE ONLY ops_command
    ADD CONSTRAINT ops_command_pkey PRIMARY KEY (id);

CREATE TABLE ops_incident (
    code VARCHAR(35) NOT NULL,
    version BIGINT NOT NULL,
    ordinal INTEGER NOT NULL,
    created TIMESTAMP WITH TIME ZONE NOT NULL,
    changed TIMESTAMP WITH TIME ZONE NOT NULL,
    phase VARCHAR(32) NOT NULL,
    priority INTEGER NOT NULL,
    impact VARCHAR(12) NOT NULL,
    urgency VARCHAR(12) NOT NULL,
    owner UUID,
    employment BIGINT,
    team UUID,
    archived BOOLEAN NOT NULL,
    review BOOLEAN NOT NULL,
    orphan BOOLEAN NOT NULL,
    canonical UUID,
    risk_until TIMESTAMP WITH TIME ZONE,
    proposal JSON,
    next_check TIMESTAMP WITH TIME ZONE,
    id UUID NOT NULL,
    CONSTRAINT ck_ops_incident CHECK (version>=1 AND ordinal>=1 AND priority BETWEEN 1 AND 4),
    UNIQUE (code)
);

ALTER TABLE ONLY ops_incident
    ADD CONSTRAINT ops_incident_pkey PRIMARY KEY (id);

ALTER TABLE ONLY ops_incident
    ADD CONSTRAINT ops_incident_canonical_fkey FOREIGN KEY (canonical) REFERENCES ops_incident (id);

CREATE INDEX ix_ops_incident_risk_until ON ops_incident (risk_until);

CREATE INDEX ix_ops_owner ON ops_incident (owner, created, id);

CREATE INDEX ix_ops_registry ON ops_incident (phase, priority, created, id);

CREATE TABLE ops_policy (
    version INTEGER NOT NULL,
    effective TIMESTAMP WITH TIME ZONE NOT NULL,
    levels JSON NOT NULL,
    author UUID NOT NULL,
    id UUID NOT NULL,
    UNIQUE (version)
);

ALTER TABLE ONLY ops_policy
    ADD CONSTRAINT ops_policy_pkey PRIMARY KEY (id);

CREATE TABLE ops_reconciliation (
    "freeze" UUID NOT NULL,
    epoch UUID NOT NULL,
    digest VARCHAR(64) NOT NULL,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    actor UUID NOT NULL,
    id UUID NOT NULL,
    UNIQUE ("freeze")
);

ALTER TABLE ONLY ops_reconciliation
    ADD CONSTRAINT ops_reconciliation_pkey PRIMARY KEY (id);

CREATE TABLE ops_cycle (
    incident UUID NOT NULL,
    ordinal INTEGER NOT NULL,
    policy UUID,
    opened TIMESTAMP WITH TIME ZONE NOT NULL,
    next_due TIMESTAMP WITH TIME ZONE,
    seen TIMESTAMP WITH TIME ZONE,
    ack TIMESTAMP WITH TIME ZONE,
    started TIMESTAMP WITH TIME ZONE,
    first TIMESTAMP WITH TIME ZONE,
    submitted TIMESTAMP WITH TIME ZONE,
    accepted TIMESTAMP WITH TIME ZONE,
    verified TIMESTAMP WITH TIME ZONE,
    ended TIMESTAMP WITH TIME ZONE,
    outcome VARCHAR(32),
    peak INTEGER NOT NULL,
    rejects INTEGER NOT NULL,
    waited DOUBLE PRECISION NOT NULL,
    waiting TIMESTAMP WITH TIME ZONE,
    participants JSON NOT NULL,
    limits JSON NOT NULL,
    original JSON NOT NULL,
    id UUID NOT NULL,
    CONSTRAINT uq_ops_cycle UNIQUE (incident, ordinal),
    CONSTRAINT ck_ops_order CHECK (ordinal>0 AND (ack IS NULL OR ack>=opened) AND (started IS NULL OR started>=ack) AND (verified IS NULL OR verified>=accepted)),
    FOREIGN KEY(incident) REFERENCES ops_incident (id),
    FOREIGN KEY(policy) REFERENCES ops_policy (id)
);

ALTER TABLE ONLY ops_cycle
    ADD CONSTRAINT ops_cycle_pkey PRIMARY KEY (id);

CREATE INDEX ix_ops_cycle_next_due ON ops_cycle (next_due);

CREATE INDEX ix_ops_cycle_opened ON ops_cycle (opened);

CREATE UNIQUE INDEX uq_ops_current ON ops_cycle (incident) WHERE ended IS NULL;

CREATE TABLE ops_link (
    incident UUID NOT NULL,
    kind VARCHAR(16) NOT NULL,
    source UUID NOT NULL,
    version VARCHAR(64) NOT NULL,
    keys JSON NOT NULL,
    active BOOLEAN NOT NULL,
    missing BOOLEAN NOT NULL,
    checked TIMESTAMP WITH TIME ZONE NOT NULL,
    id UUID NOT NULL,
    CONSTRAINT uq_ops_link UNIQUE (incident, kind, source),
    FOREIGN KEY(incident) REFERENCES ops_incident (id)
);

ALTER TABLE ONLY ops_link
    ADD CONSTRAINT ops_link_pkey PRIMARY KEY (id);

CREATE INDEX ix_ops_link_checked ON ops_link (checked);

CREATE UNIQUE INDEX uq_ops_active ON ops_link (kind, source) WHERE active;

CREATE TABLE ops_scope (
    incident UUID NOT NULL,
    asset UUID NOT NULL,
    FOREIGN KEY(incident) REFERENCES ops_incident (id)
);

ALTER TABLE ONLY ops_scope
    ADD CONSTRAINT ops_scope_pkey PRIMARY KEY (incident, asset);

CREATE INDEX ix_ops_assets ON ops_scope (asset, incident);

CREATE TABLE ops_state (
    id INTEGER NOT NULL,
    installation UUID NOT NULL,
    epoch UUID NOT NULL,
    revision BIGINT NOT NULL,
    frozen BOOLEAN NOT NULL,
    policy UUID,
    routing JSON NOT NULL,
    "freeze" UUID,
    CONSTRAINT ck_ops_state CHECK (id=1 AND revision>0),
    FOREIGN KEY(policy) REFERENCES ops_policy (id)
);

ALTER TABLE ONLY ops_state
    ADD CONSTRAINT ops_state_pkey PRIMARY KEY (id);

CREATE TABLE ops_fact (
    incident UUID NOT NULL,
    cycle UUID NOT NULL,
    seq BIGINT NOT NULL,
    actor UUID,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    kind VARCHAR(32) NOT NULL,
    decision JSON NOT NULL,
    note VARCHAR(2000),
    id UUID NOT NULL,
    CONSTRAINT uq_ops_sequence UNIQUE (incident, seq),
    FOREIGN KEY(incident) REFERENCES ops_incident (id),
    FOREIGN KEY(cycle) REFERENCES ops_cycle (id)
);

ALTER TABLE ONLY ops_fact
    ADD CONSTRAINT ops_fact_pkey PRIMARY KEY (id);

CREATE INDEX ix_ops_fact_at ON ops_fact (at);

CREATE TABLE ops_intent (
    cycle UUID NOT NULL,
    epoch UUID NOT NULL,
    milestone VARCHAR(64) NOT NULL,
    due TIMESTAMP WITH TIME ZONE NOT NULL,
    status VARCHAR(16) NOT NULL,
    lease UUID,
    attempts INTEGER NOT NULL,
    level INTEGER NOT NULL,
    id UUID NOT NULL,
    CONSTRAINT uq_ops_intent UNIQUE (epoch, cycle, milestone),
    FOREIGN KEY(cycle) REFERENCES ops_cycle (id)
);

ALTER TABLE ONLY ops_intent
    ADD CONSTRAINT ops_intent_pkey PRIMARY KEY (id);

CREATE INDEX ix_ops_ready ON ops_intent (status, due, id);

CREATE TABLE ops_responsibility (
    cycle UUID NOT NULL,
    subject UUID NOT NULL,
    person UUID,
    team UUID,
    employment BIGINT,
    since TIMESTAMP WITH TIME ZONE NOT NULL,
    until_at TIMESTAMP WITH TIME ZONE,
    id UUID NOT NULL,
    FOREIGN KEY(cycle) REFERENCES ops_cycle (id)
);

ALTER TABLE ONLY ops_responsibility
    ADD CONSTRAINT ops_responsibility_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX uq_ops_responsible ON ops_responsibility (subject) WHERE until_at IS NULL;

CREATE TABLE ops_task (
    cycle UUID NOT NULL,
    version INTEGER NOT NULL,
    status VARCHAR(12) NOT NULL,
    parent UUID,
    required BOOLEAN NOT NULL,
    owner UUID,
    employment BIGINT,
    due TIMESTAMP WITH TIME ZONE NOT NULL,
    code VARCHAR(40) NOT NULL,
    review TIMESTAMP WITH TIME ZONE,
    id UUID NOT NULL,
    CONSTRAINT uq_ops_task UNIQUE (cycle, id),
    CONSTRAINT fk_ops_parent FOREIGN KEY(cycle, parent) REFERENCES ops_task (cycle, id),
    CONSTRAINT ck_ops_task CHECK (id<>parent AND version>=1 AND status IN ('todo','doing','blocked','done','cancelled')),
    FOREIGN KEY(cycle) REFERENCES ops_cycle (id)
);

ALTER TABLE ONLY ops_task
    ADD CONSTRAINT ops_task_pkey PRIMARY KEY (id);

CREATE TABLE ops_edge (
    cycle UUID NOT NULL,
    task UUID NOT NULL,
    dependency UUID NOT NULL,
    CONSTRAINT fk_ops_task FOREIGN KEY(cycle, task) REFERENCES ops_task (cycle, id),
    CONSTRAINT fk_ops_dependency FOREIGN KEY(cycle, dependency) REFERENCES ops_task (cycle, id),
    CONSTRAINT ck_ops_edge CHECK (task<>dependency)
);

ALTER TABLE ONLY ops_edge
    ADD CONSTRAINT ops_edge_pkey PRIMARY KEY (cycle, task, dependency);

CREATE TABLE ops_inbox (
    intent UUID NOT NULL,
    recipient UUID,
    level INTEGER NOT NULL,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    id UUID NOT NULL,
    UNIQUE (intent),
    FOREIGN KEY(intent) REFERENCES ops_intent (id)
);

ALTER TABLE ONLY ops_inbox
    ADD CONSTRAINT ops_inbox_pkey PRIMARY KEY (id);

CREATE TABLE ops_read_clock (
    nonce UUID NOT NULL
);

ALTER TABLE ONLY ops_read_clock
    ADD CONSTRAINT ops_read_clock_pkey PRIMARY KEY (nonce);

CREATE TABLE mf_link (
    id UUID NOT NULL,
    customer UUID NOT NULL,
    provider UUID NOT NULL,
    installation UUID NOT NULL,
    incarnation UUID NOT NULL,
    epoch BIGINT NOT NULL,
    profile BIGINT NOT NULL,
    version BIGINT NOT NULL,
    status VARCHAR(20) NOT NULL,
    confirmed TIMESTAMP WITH TIME ZONE,
    accepted TIMESTAMP WITH TIME ZONE,
    closed TIMESTAMP WITH TIME ZONE,
    CONSTRAINT ck_mf_link CHECK (epoch>=1 AND version>=1 AND profile>=1)
);

ALTER TABLE ONLY mf_link
    ADD CONSTRAINT mf_link_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_link_customer ON mf_link (customer) WHERE closed IS NULL;

CREATE UNIQUE INDEX ix_mf_link_installation ON mf_link (installation) WHERE closed IS NULL;

CREATE TABLE mf_runtime (
    singleton INTEGER NOT NULL,
    mode VARCHAR(10) NOT NULL,
    deployment UUID NOT NULL,
    incarnation UUID NOT NULL,
    provider UUID NOT NULL,
    epoch BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    quarantine BOOLEAN NOT NULL,
    checkpoint BIGINT NOT NULL,
    CONSTRAINT ck_mf_runtime CHECK (singleton=1 AND mode IN ('provider','customer') AND epoch>=1 AND revision>=1)
);

ALTER TABLE ONLY mf_runtime
    ADD CONSTRAINT mf_runtime_pkey PRIMARY KEY (singleton);

CREATE TABLE mf_actor (
    id UUID NOT NULL,
    link UUID NOT NULL,
    operator UUID NOT NULL,
    person UUID NOT NULL,
    employment BIGINT NOT NULL,
    approval UUID NOT NULL,
    kind VARCHAR(12) NOT NULL,
    revoked TIMESTAMP WITH TIME ZONE,
    CONSTRAINT ck_mf_actor CHECK (kind='restricted'),
    FOREIGN KEY(link) REFERENCES mf_link (id),
    UNIQUE (person),
    FOREIGN KEY(person) REFERENCES users (id)
);

ALTER TABLE ONLY mf_actor
    ADD CONSTRAINT mf_actor_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_actor_link_operator ON mf_actor (link, operator);

CREATE TABLE mf_assignment (
    id UUID NOT NULL,
    link UUID NOT NULL,
    person UUID NOT NULL,
    employment BIGINT NOT NULL,
    team UUID NOT NULL,
    operator UUID NOT NULL,
    permission VARCHAR(18) NOT NULL,
    starts TIMESTAMP WITH TIME ZONE NOT NULL,
    ends TIMESTAMP WITH TIME ZONE NOT NULL,
    version BIGINT NOT NULL,
    revoked TIMESTAMP WITH TIME ZONE,
    CONSTRAINT ck_mf_assignment CHECK (ends>starts AND permission IN ('supervisor','operator')),
    FOREIGN KEY(link) REFERENCES mf_link (id),
    FOREIGN KEY(person) REFERENCES users (id),
    UNIQUE (operator)
);

ALTER TABLE ONLY mf_assignment
    ADD CONSTRAINT mf_assignment_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_assignment_link_person ON mf_assignment (link, person) WHERE revoked IS NULL;

CREATE TABLE mf_checkpoint (
    id UUID NOT NULL,
    seq BIGINT NOT NULL,
    incarnation UUID NOT NULL,
    witnessed UUID NOT NULL,
    operator UUID NOT NULL,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    result VARCHAR(16) NOT NULL,
    CONSTRAINT ck_mf_checkpoint CHECK (seq>=1),
    UNIQUE (seq),
    FOREIGN KEY(operator) REFERENCES users (id)
);

ALTER TABLE ONLY mf_checkpoint
    ADD CONSTRAINT mf_checkpoint_pkey PRIMARY KEY (id);

CREATE TABLE mf_command (
    id UUID NOT NULL,
    actor UUID NOT NULL,
    family UUID NOT NULL,
    link UUID,
    epoch BIGINT NOT NULL,
    key UUID NOT NULL,
    digest VARCHAR(64) NOT NULL,
    target VARCHAR(64) NOT NULL,
    version BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    license_version BIGINT NOT NULL,
    until TIMESTAMP WITH TIME ZONE NOT NULL,
    result VARCHAR(20) NOT NULL,
    applied TIMESTAMP WITH TIME ZONE,
    CONSTRAINT ck_mf_command CHECK (version>=1),
    FOREIGN KEY(actor) REFERENCES users (id)
);

ALTER TABLE ONLY mf_command
    ADD CONSTRAINT mf_command_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_command_actor_key ON mf_command (actor, key);

CREATE TABLE mf_customer (
    id UUID NOT NULL,
    code VARCHAR(24) NOT NULL,
    owner UUID NOT NULL,
    mandate UUID NOT NULL,
    status VARCHAR(20) NOT NULL,
    version BIGINT NOT NULL,
    CONSTRAINT ck_mf_customer CHECK (version>=1),
    UNIQUE (code),
    FOREIGN KEY(owner) REFERENCES users (id),
    UNIQUE (mandate)
);

ALTER TABLE ONLY mf_customer
    ADD CONSTRAINT mf_customer_pkey PRIMARY KEY (id);

CREATE TABLE mf_inbox (
    id UUID NOT NULL,
    link UUID NOT NULL,
    epoch BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    digest VARCHAR(64) NOT NULL,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT ck_mf_inbox CHECK (epoch>=1 AND seq>=1),
    FOREIGN KEY(link) REFERENCES mf_link (id)
);

ALTER TABLE ONLY mf_inbox
    ADD CONSTRAINT mf_inbox_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_inbox_link_epoch_seq ON mf_inbox (link, epoch, seq);

CREATE TABLE mf_offer (
    link UUID NOT NULL,
    digest VARCHAR(64) NOT NULL,
    until TIMESTAMP WITH TIME ZONE NOT NULL,
    used TIMESTAMP WITH TIME ZONE,
    version BIGINT NOT NULL,
    CONSTRAINT ck_mf_offer CHECK (version>=1),
    FOREIGN KEY(link) REFERENCES mf_link (id),
    UNIQUE (digest)
);

ALTER TABLE ONLY mf_offer
    ADD CONSTRAINT mf_offer_pkey PRIMARY KEY (link);

CREATE TABLE mf_outbox (
    id UUID NOT NULL,
    link UUID NOT NULL,
    epoch BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    kind VARCHAR(24) NOT NULL,
    payload JSON NOT NULL,
    digest VARCHAR(64) NOT NULL,
    retry_at TIMESTAMP WITH TIME ZONE NOT NULL,
    lease TIMESTAMP WITH TIME ZONE,
    ack TIMESTAMP WITH TIME ZONE,
    attempts INTEGER NOT NULL,
    CONSTRAINT ck_mf_outbox CHECK (epoch>=1 AND seq>=1 AND attempts>=0),
    FOREIGN KEY(link) REFERENCES mf_link (id)
);

ALTER TABLE ONLY mf_outbox
    ADD CONSTRAINT mf_outbox_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_outbox_link_epoch_seq ON mf_outbox (link, epoch, seq);

CREATE INDEX ix_mf_outbox_retry_at_lease ON mf_outbox (retry_at, lease) WHERE ack IS NULL;

CREATE TABLE mf_peer (
    seen TIMESTAMP WITH TIME ZONE,
    id UUID NOT NULL,
    link UUID NOT NULL,
    pin VARCHAR(64) NOT NULL,
    epoch BIGINT NOT NULL,
    status VARCHAR(14) NOT NULL,
    until TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT ck_mf_peer CHECK (epoch>=1),
    FOREIGN KEY(link) REFERENCES mf_link (id),
    UNIQUE (pin)
);

ALTER TABLE ONLY mf_peer
    ADD CONSTRAINT mf_peer_pkey PRIMARY KEY (id);

CREATE TABLE mf_request (
    id UUID NOT NULL,
    link UUID NOT NULL,
    operator UUID NOT NULL,
    epoch BIGINT NOT NULL,
    purpose VARCHAR(16) NOT NULL,
    version BIGINT NOT NULL,
    opened TIMESTAMP WITH TIME ZONE NOT NULL,
    ends TIMESTAMP WITH TIME ZONE NOT NULL,
    state VARCHAR(24) NOT NULL,
    minutes INTEGER NOT NULL,
    CONSTRAINT ck_mf_request CHECK (version>=1 AND purpose IN ('review','urgent') AND minutes BETWEEN 1 AND 60 AND (purpose <> 'urgent' OR minutes<=15)),
    FOREIGN KEY(link) REFERENCES mf_link (id)
);

ALTER TABLE ONLY mf_request
    ADD CONSTRAINT mf_request_pkey PRIMARY KEY (id);

CREATE TABLE mf_decision (
    id UUID NOT NULL,
    request UUID NOT NULL,
    actor UUID NOT NULL,
    stage VARCHAR(20) NOT NULL,
    version BIGINT NOT NULL,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    evidence UUID NOT NULL,
    CONSTRAINT ck_mf_decision CHECK (version>=1),
    FOREIGN KEY(request) REFERENCES mf_request (id),
    FOREIGN KEY(actor) REFERENCES users (id)
);

ALTER TABLE ONLY mf_decision
    ADD CONSTRAINT mf_decision_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_decision_request_stage_version ON mf_decision (request, stage, version);

CREATE TABLE mf_grant (
    id UUID NOT NULL,
    request UUID NOT NULL,
    link UUID NOT NULL,
    operator UUID NOT NULL,
    epoch BIGINT NOT NULL,
    person UUID NOT NULL,
    family UUID,
    peer_session UUID,
    starts TIMESTAMP WITH TIME ZONE NOT NULL,
    ends TIMESTAMP WITH TIME ZONE NOT NULL,
    policy BIGINT NOT NULL,
    credential BIGINT NOT NULL,
    version BIGINT NOT NULL,
    status VARCHAR(20) NOT NULL,
    reason VARCHAR(24) NOT NULL,
    incident UUID,
    shape VARCHAR(64),
    code UUID NOT NULL,
    CONSTRAINT ck_mf_grant CHECK (ends>starts AND version>=1),
    UNIQUE (request),
    FOREIGN KEY(request) REFERENCES mf_request (id),
    FOREIGN KEY(link) REFERENCES mf_link (id),
    FOREIGN KEY(person) REFERENCES users (id),
    FOREIGN KEY(incident) REFERENCES ops_incident (id),
    UNIQUE (code)
);

ALTER TABLE ONLY mf_grant
    ADD CONSTRAINT mf_grant_pkey PRIMARY KEY (id);

CREATE INDEX ix_mf_grant_link_person_ends ON mf_grant (link, person, ends);

CREATE TABLE mf_slot (
    id UUID NOT NULL,
    customer UUID NOT NULL,
    link UUID NOT NULL,
    installation UUID NOT NULL,
    reserved TIMESTAMP WITH TIME ZONE NOT NULL,
    released TIMESTAMP WITH TIME ZONE,
    evidence UUID,
    version BIGINT NOT NULL,
    CONSTRAINT ck_mf_slot CHECK (version>=1 AND ((released IS NULL) = (evidence IS NULL))),
    FOREIGN KEY(customer) REFERENCES mf_customer (id),
    FOREIGN KEY(link) REFERENCES mf_link (id)
);

ALTER TABLE ONLY mf_slot
    ADD CONSTRAINT mf_slot_pkey PRIMARY KEY (id);

CREATE UNIQUE INDEX ix_mf_slot_customer ON mf_slot (customer) WHERE released IS NULL;

CREATE UNIQUE INDEX ix_mf_slot_installation ON mf_slot (installation) WHERE released IS NULL;

CREATE UNIQUE INDEX ix_mf_slot_link ON mf_slot (link) WHERE released IS NULL;

CREATE TABLE mf_meeting (
    id UUID NOT NULL,
    grant_id UUID NOT NULL,
    digest VARCHAR(64) NOT NULL,
    until TIMESTAMP WITH TIME ZONE NOT NULL,
    used TIMESTAMP WITH TIME ZONE,
    family UUID NOT NULL,
    CONSTRAINT ck_mf_meeting CHECK (until IS NOT NULL),
    FOREIGN KEY(grant_id) REFERENCES mf_grant (id),
    UNIQUE (digest)
);

ALTER TABLE ONLY mf_meeting
    ADD CONSTRAINT mf_meeting_pkey PRIMARY KEY (id);

-- Customer experience (0015_customer_experience)
CREATE TABLE cx_state (
    singleton SERIAL NOT NULL,
    installation UUID NOT NULL,
    incarnation UUID NOT NULL,
    epoch BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    frozen BOOLEAN NOT NULL,
    journal_high BIGINT NOT NULL,
    CONSTRAINT ck_cx_state CHECK (singleton=1 AND epoch>0 AND revision>0 AND journal_high>=0)
);
ALTER TABLE ONLY cx_state
    ADD CONSTRAINT cx_state_pkey PRIMARY KEY (singleton);
CREATE TABLE cx_command (
    id UUID NOT NULL,
    generation UUID NOT NULL,
    actor UUID NOT NULL,
    family UUID NOT NULL,
    key UUID NOT NULL,
    digest VARCHAR(64) NOT NULL,
    action VARCHAR(32) NOT NULL,
    version BIGINT NOT NULL,
    result_ref UUID,
    audit_ref UUID NOT NULL,
    expires TIMESTAMP WITH TIME ZONE NOT NULL,
    applied TIMESTAMP WITH TIME ZONE,
    CONSTRAINT ck_cx_command CHECK (version>=0),
    UNIQUE (actor, generation, key),
    FOREIGN KEY(actor) REFERENCES users (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_command
    ADD CONSTRAINT cx_command_pkey PRIMARY KEY (id);
CREATE TABLE cx_period (
    id UUID NOT NULL,
    link_id UUID NOT NULL,
    epoch BIGINT NOT NULL,
    started TIMESTAMP WITH TIME ZONE NOT NULL,
    ended TIMESTAMP WITH TIME ZONE,
    status VARCHAR(24) NOT NULL,
    version BIGINT NOT NULL,
    package_version BIGINT,
    theme_version BIGINT,
    contact_code VARCHAR(32),
    CONSTRAINT ck_cx_period CHECK (epoch>0 AND version>0 AND (ended IS NULL OR ended>=started)),
    UNIQUE (link_id, epoch),
    CONSTRAINT ck_cx_period_state CHECK ((status='open' AND ended IS NULL) OR (status='closed' AND ended IS NOT NULL)),
    FOREIGN KEY(link_id) REFERENCES mf_link (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_period
    ADD CONSTRAINT cx_period_pkey PRIMARY KEY (id);
CREATE UNIQUE INDEX ix_cx_period_status ON cx_period (status) WHERE ended IS NULL;
CREATE TABLE cx_checkpoint (
    id UUID NOT NULL,
    period UUID NOT NULL,
    epoch BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    inventory_digest VARCHAR(64) NOT NULL,
    verified_by UUID NOT NULL,
    witness_ref UUID NOT NULL,
    result VARCHAR(16) NOT NULL,
    checked_at TIMESTAMP WITH TIME ZONE NOT NULL,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_checkpoint CHECK (epoch>0 AND seq>=0),
    UNIQUE (period, epoch, seq, result),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT,
    FOREIGN KEY(verified_by) REFERENCES users (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_checkpoint
    ADD CONSTRAINT cx_checkpoint_pkey PRIMARY KEY (id);
CREATE TABLE cx_mandate (
    id UUID NOT NULL,
    period UUID NOT NULL,
    category VARCHAR(20) NOT NULL,
    evidence_ref UUID NOT NULL,
    valid_from TIMESTAMP WITH TIME ZONE NOT NULL,
    valid_until TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE,
    digest VARCHAR(64) NOT NULL,
    version BIGINT NOT NULL,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_mandate CHECK (valid_until>valid_from AND version>0),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_mandate
    ADD CONSTRAINT cx_mandate_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_mandate_period_category_valid_until ON cx_mandate (period, category, valid_until);
CREATE TABLE cx_member (
    id UUID NOT NULL,
    period UUID NOT NULL,
    person UUID NOT NULL,
    employment BIGINT NOT NULL,
    kind VARCHAR(16) NOT NULL,
    approved_by UUID NOT NULL,
    starts TIMESTAMP WITH TIME ZONE NOT NULL,
    ends TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked TIMESTAMP WITH TIME ZONE,
    version BIGINT NOT NULL,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_member CHECK (starts<ends AND version>0 AND person<>approved_by AND kind IN ('member','coordinator')),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT,
    FOREIGN KEY(person) REFERENCES users (id) ON DELETE RESTRICT,
    FOREIGN KEY(approved_by) REFERENCES users (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_member
    ADD CONSTRAINT cx_member_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_member_period_kind_revoked ON cx_member (period, kind, revoked);
CREATE UNIQUE INDEX ix_cx_member_period_person ON cx_member (period, person) WHERE revoked IS NULL;
CREATE INDEX ix_cx_member_person_period ON cx_member (person, period);
CREATE TABLE cx_package (
    id UUID NOT NULL,
    period UUID NOT NULL,
    version BIGINT NOT NULL,
    code VARCHAR(20) NOT NULL,
    targets JSON NOT NULL,
    effective_at TIMESTAMP WITH TIME ZONE NOT NULL,
    supersedes BIGINT,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_package CHECK (version>0 AND code IN ('monitoring','support')),
    UNIQUE (period, version),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_package
    ADD CONSTRAINT cx_package_pkey PRIMARY KEY (id);
CREATE TABLE cx_publication (
    id UUID NOT NULL,
    period UUID NOT NULL,
    ref UUID NOT NULL,
    kind VARCHAR(16) NOT NULL,
    object_ref UUID NOT NULL,
    source_digest VARCHAR(64) NOT NULL,
    field_set VARCHAR(24) NOT NULL,
    state VARCHAR(16) NOT NULL,
    revision BIGINT NOT NULL,
    expires TIMESTAMP WITH TIME ZONE NOT NULL,
    mandate UUID NOT NULL,
    approved_by UUID NOT NULL,
    approved_at TIMESTAMP WITH TIME ZONE NOT NULL,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_publication CHECK (revision>0 AND kind IN ('asset','finding','case','report')),
    UNIQUE (period, ref),
    FOREIGN KEY(period, mandate) REFERENCES cx_mandate (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT,
    FOREIGN KEY(approved_by) REFERENCES users (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_publication
    ADD CONSTRAINT cx_publication_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_publication_period_state_kind_id ON cx_publication (period, state, kind, id);
CREATE TABLE cx_theme (
    id UUID NOT NULL,
    period UUID NOT NULL,
    version BIGINT NOT NULL,
    mandate UUID NOT NULL,
    client_mandate UUID,
    safe_name VARCHAR(60) NOT NULL,
    palette VARCHAR(16) NOT NULL,
    brand BYTEA,
    client BYTEA,
    brand_hash VARCHAR(64),
    client_hash VARCHAR(64),
    UNIQUE (period, id),
    CONSTRAINT ck_cx_theme CHECK (version>0),
    UNIQUE (period, version),
    FOREIGN KEY(period, mandate) REFERENCES cx_mandate (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, client_mandate) REFERENCES cx_mandate (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_theme
    ADD CONSTRAINT cx_theme_pkey PRIMARY KEY (id);
CREATE TABLE cx_recipient (
    id UUID NOT NULL,
    period UUID NOT NULL,
    publication UUID NOT NULL,
    member UUID NOT NULL,
    employment BIGINT NOT NULL,
    ended TIMESTAMP WITH TIME ZONE,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_recipient CHECK (employment>0),
    FOREIGN KEY(period, publication) REFERENCES cx_publication (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, member) REFERENCES cx_member (period, id) ON DELETE RESTRICT,
    UNIQUE (publication, member, employment),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_recipient
    ADD CONSTRAINT cx_recipient_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_recipient_member_ended_publication ON cx_recipient (member, ended, publication);
CREATE TABLE cx_ticket (
    id UUID NOT NULL,
    period UUID NOT NULL,
    ref UUID NOT NULL,
    author UUID NOT NULL,
    publication UUID,
    coordinator UUID,
    package_version BIGINT NOT NULL,
    priority VARCHAR(16) NOT NULL,
    category VARCHAR(20) NOT NULL,
    state VARCHAR(24) NOT NULL,
    previous VARCHAR(24),
    version BIGINT NOT NULL,
    created TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seq BIGINT NOT NULL,
    predecessor UUID,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_ticket CHECK (version>0 AND last_seq>=0),
    FOREIGN KEY(period, author) REFERENCES cx_member (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, coordinator) REFERENCES cx_member (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, publication) REFERENCES cx_publication (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, predecessor) REFERENCES cx_ticket (period, id) ON DELETE RESTRICT,
    UNIQUE (period, ref),
    FOREIGN KEY(period, package_version) REFERENCES cx_package (period, version) ON DELETE RESTRICT,
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_ticket
    ADD CONSTRAINT cx_ticket_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_ticket_period_author_state_created_id ON cx_ticket (period, author, state, created, id);
CREATE INDEX ix_cx_ticket_period_coordinator_state_created_id ON cx_ticket (period, coordinator, state, created, id);
CREATE TABLE cx_event (
    id UUID NOT NULL,
    period UUID NOT NULL,
    ticket UUID NOT NULL,
    seq BIGINT NOT NULL,
    code VARCHAR(32) NOT NULL,
    reason_code VARCHAR(32) NOT NULL,
    actor UUID NOT NULL,
    authority_version BIGINT NOT NULL,
    recorded_at TIMESTAMP WITH TIME ZONE NOT NULL,
    attestation_ref UUID,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_event CHECK (seq>0),
    FOREIGN KEY(period, ticket) REFERENCES cx_ticket (period, id) ON DELETE RESTRICT,
    UNIQUE (ticket, seq),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT,
    FOREIGN KEY(actor) REFERENCES users (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_event
    ADD CONSTRAINT cx_event_pkey PRIMARY KEY (id);
CREATE TABLE cx_goal (
    id UUID NOT NULL,
    period UUID NOT NULL,
    ticket UUID NOT NULL,
    kind VARCHAR(16) NOT NULL,
    target_seconds INTEGER NOT NULL,
    due TIMESTAMP WITH TIME ZONE NOT NULL,
    achieved TIMESTAMP WITH TIME ZONE,
    breached_at TIMESTAMP WITH TIME ZONE,
    version BIGINT NOT NULL,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_goal CHECK (version>0 AND target_seconds>0 AND kind IN ('reaction','result')),
    FOREIGN KEY(period, ticket) REFERENCES cx_ticket (period, id) ON DELETE RESTRICT,
    UNIQUE (ticket, kind),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_goal
    ADD CONSTRAINT cx_goal_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_goal_due_ticket ON cx_goal (due, ticket) WHERE achieved IS NULL;
CREATE TABLE cx_intent (
    id UUID NOT NULL,
    period UUID NOT NULL,
    event_id UUID,
    goal_id UUID,
    stage VARCHAR(20) NOT NULL,
    recipient UUID NOT NULL,
    epoch BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    available TIMESTAMP WITH TIME ZONE NOT NULL,
    lease TIMESTAMP WITH TIME ZONE,
    status VARCHAR(16) NOT NULL,
    UNIQUE (period, id),
    CONSTRAINT ck_cx_intent CHECK ((event_id IS NULL) <> (goal_id IS NULL)),
    FOREIGN KEY(period, event_id) REFERENCES cx_event (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, goal_id) REFERENCES cx_goal (period, id) ON DELETE RESTRICT,
    FOREIGN KEY(period, recipient) REFERENCES cx_member (period, id) ON DELETE RESTRICT,
    UNIQUE (event_id, stage, recipient),
    UNIQUE (goal_id, stage, recipient),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_intent
    ADD CONSTRAINT cx_intent_pkey PRIMARY KEY (id);
CREATE INDEX ix_cx_intent_status_available_id ON cx_intent (status, available, id);
CREATE TABLE cx_inbox (
    id UUID NOT NULL,
    period UUID NOT NULL,
    intent UUID NOT NULL,
    seen TIMESTAMP WITH TIME ZONE,
    delivered TIMESTAMP WITH TIME ZONE NOT NULL,
    UNIQUE (period, id),
    FOREIGN KEY(period, intent) REFERENCES cx_intent (period, id) ON DELETE RESTRICT,
    UNIQUE (intent),
    FOREIGN KEY(period) REFERENCES cx_period (id) ON DELETE RESTRICT
);
ALTER TABLE ONLY cx_inbox
    ADD CONSTRAINT cx_inbox_pkey PRIMARY KEY (id);

CREATE FUNCTION cx_require_profile() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.cx_only IS DISTINCT FROM OLD.cx_only THEN
  RAISE EXCEPTION 'Immutable customer profile';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER cx_profile BEFORE UPDATE OF cx_only ON users FOR EACH ROW EXECUTE FUNCTION cx_require_profile();
