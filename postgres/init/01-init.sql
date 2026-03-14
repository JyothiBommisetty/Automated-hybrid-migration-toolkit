-- =============================================================================
-- 01-init.sql — PQC Lab Database Initialisation
-- =============================================================================
-- Creates the research database schema for storing scan results,
-- risk scores, and migration plans from the PQC toolkit.
-- =============================================================================

-- Create application database and user
\connect postgres

CREATE DATABASE pqcdb;
CREATE USER pqc_app WITH ENCRYPTED PASSWORD 'pqc_lab_password_2024';
GRANT ALL PRIVILEGES ON DATABASE pqcdb TO pqc_app;

\connect pqcdb pqc_app

-- =============================================================================
-- Schema: pqc_research
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS pqc_research;
SET search_path TO pqc_research, public;

-- Scan jobs table
CREATE TABLE scan_jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_range    VARCHAR(100) NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'QUEUED'
                    CHECK (status IN ('QUEUED', 'RUNNING', 'DONE', 'ERROR')),
    scan_options    JSONB DEFAULT '{}',
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Discovered hosts
CREATE TABLE host_discoveries (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id     UUID REFERENCES scan_jobs(id) ON DELETE CASCADE,
    ip_address      INET NOT NULL,
    hostname        VARCHAR(255),
    os_fingerprint  VARCHAR(255),
    open_ports      JSONB DEFAULT '[]',
    discovered_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_host_ip ON host_discoveries(ip_address);

-- Crypto profiles per host:port
CREATE TABLE crypto_profiles (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id             UUID REFERENCES host_discoveries(id) ON DELETE CASCADE,
    port                INTEGER NOT NULL,
    tls_version         VARCHAR(20),
    cipher_suites       TEXT[] DEFAULT '{}',
    key_algorithm       VARCHAR(50),
    key_size_bits       INTEGER,
    cert_subject        JSONB DEFAULT '{}',
    cert_fingerprint    VARCHAR(128),
    cert_expiry         TIMESTAMPTZ,
    hsts_enabled        BOOLEAN DEFAULT FALSE,
    ocsp_stapling       BOOLEAN DEFAULT FALSE,
    scanned_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Quantum risk scores
CREATE TABLE risk_reports (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    crypto_profile_id   UUID REFERENCES crypto_profiles(id) ON DELETE CASCADE,
    quantum_risk_score  NUMERIC(5,2) NOT NULL,
    risk_level          VARCHAR(20) NOT NULL
                        CHECK (risk_level IN ('CRITICAL','HIGH','MEDIUM','LOW','MINIMAL')),
    shor_vulnerable     BOOLEAN NOT NULL DEFAULT FALSE,
    grover_weakened     BOOLEAN NOT NULL DEFAULT FALSE,
    vulnerable_algos    TEXT[] DEFAULT '{}',
    threat_year_est     INTEGER DEFAULT 2030,
    factors             JSONB DEFAULT '[]',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Migration plans
CREATE TABLE migration_plans (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id         UUID REFERENCES scan_jobs(id),
    status              VARCHAR(20) DEFAULT 'DRAFT'
                        CHECK (status IN ('DRAFT','APPROVED','IN_PROGRESS','DONE')),
    total_steps         INTEGER DEFAULT 0,
    total_loe_days      INTEGER DEFAULT 0,
    hybrid_mode         BOOLEAN DEFAULT TRUE,
    config_diffs        JSONB DEFAULT '{}',
    executive_summary   TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at         TIMESTAMPTZ
);

-- Audit log
CREATE TABLE audit_log (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type  VARCHAR(100) NOT NULL,
    entity_type VARCHAR(100) NOT NULL,
    entity_id   UUID,
    detail      JSONB DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_event ON audit_log(event_type, created_at);

-- =============================================================================
-- Seed data: pre-populate with the lab's own TLS profiles for demo
-- =============================================================================

-- Insert a sample scan job representing the lab environment itself
WITH job AS (
    INSERT INTO scan_jobs (target_range, status, scan_options)
    VALUES ('172.28.0.0/24', 'DONE', '{"ports": "443,8443,5432,9443","scan_type":"lab_seed"}')
    RETURNING id
)
INSERT INTO host_discoveries (scan_job_id, ip_address, hostname, os_fingerprint, open_ports)
SELECT
    job.id,
    unnest(ARRAY['172.28.0.10'::inet, '172.28.0.20'::inet, '172.28.0.30'::inet, '172.28.0.40'::inet]),
    unnest(ARRAY['nginx.pqc-lab.local', 'api.pqc-lab.local', 'postgres.pqc-lab.local', 'monitoring.pqc-lab.local']),
    unnest(ARRAY['Linux 6.x nginx:1.25', 'Linux 6.x python:3.12', 'Linux 6.x postgres:16', 'Linux 6.x prometheus:2.x']),
    unnest(ARRAY[
        '[{"port":443,"service":"https","tls":true}]'::jsonb,
        '[{"port":8443,"service":"https","tls":true}]'::jsonb,
        '[{"port":5432,"service":"postgresql","tls":true}]'::jsonb,
        '[{"port":9443,"service":"https","tls":true}]'::jsonb
    ])
FROM job;

-- Grant permissions
GRANT ALL ON ALL TABLES IN SCHEMA pqc_research TO pqc_app;
GRANT ALL ON ALL SEQUENCES IN SCHEMA pqc_research TO pqc_app;

-- Confirmation message
DO $$ BEGIN
    RAISE NOTICE '✓ PQC Lab database initialized successfully';
    RAISE NOTICE '  Schema: pqc_research';
    RAISE NOTICE '  Tables: scan_jobs, host_discoveries, crypto_profiles, risk_reports, migration_plans, audit_log';
    RAISE NOTICE '  User: pqc_app';
END $$;
