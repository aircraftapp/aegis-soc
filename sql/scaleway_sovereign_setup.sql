-- ============================================================================
-- AegisCore XDR / QuantumGate v3.0
-- EU Sovereign Deployment Pack: Scaleway Managed Database for PostgreSQL (RDB)
-- Jurisdiction: French / European Union Sovereign Cloud (fr-par / nl-ams / pl-waw)
-- Legal Posture: Outside U.S. CLOUD Act extraterritorial jurisdiction
-- Supports:
--   1. Enterprise / Military / Critical Infrastructure (Scaleway PostgreSQL HA + PITR)
--   2. High-Volume SMB Data Offload (Dual-DB alongside Firebase/Firestore)
-- ============================================================================

-- 1. Core Relational Tables (mirrors src/db/schema.ts & sql/schema.sql)
CREATE TABLE IF NOT EXISTS public.users (
  id SERIAL PRIMARY KEY,
  uid TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT 'SOC Operator',
  tenant_tier TEXT NOT NULL DEFAULT 'SMB_HYBRID', -- SMB_HYBRID | ENTERPRISE_SOVEREIGN | DEFENSE_AIRGAP
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.forensic_ledger_entries (
  id BIGSERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  entry_code TEXT NOT NULL UNIQUE,
  incident_id TEXT NOT NULL,
  sector_code TEXT NOT NULL,
  action_type TEXT NOT NULL,
  summary TEXT NOT NULL,
  sha256_digest TEXT NOT NULL,
  ed25519_signature TEXT NOT NULL,
  is_rolled_back BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.pitr_recovery_checkpoints (
  id BIGSERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  checkpoint_label TEXT NOT NULL,
  ledger_watermark_id BIGINT NOT NULL,
  wal_sequence_hash TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.critical_sector_drills (
  id BIGSERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  drill_code TEXT NOT NULL UNIQUE,
  sector_code TEXT NOT NULL,
  sector_name TEXT NOT NULL,
  crisis_scenario TEXT NOT NULL,
  containment_rto_seconds INTEGER NOT NULL,
  acid_rollback_verified BOOLEAN NOT NULL DEFAULT TRUE,
  containment_action TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. High-Volume Partitioned Telemetry Archive (Handles SMB + Enterprise Scale)
--    Offloads high-volume firewall/EDR logs from Firestore to Scaleway PostgreSQL
--    using native monthly RANGE partitioning + BRIN indexing for multi-TB retention.
CREATE TABLE IF NOT EXISTS public.telemetry_events_archive (
  id BIGSERIAL,
  tenant_id TEXT NOT NULL,
  event_time TIMESTAMPTZ NOT NULL,
  device_name TEXT NOT NULL,
  platform TEXT NOT NULL,
  severity TEXT NOT NULL,
  src_ip INET,
  dst_ip INET,
  dst_port INTEGER,
  action TEXT NOT NULL,
  mitre_technique TEXT,
  payload_sha256 TEXT NOT NULL,
  message TEXT NOT NULL,
  PRIMARY KEY (id, event_time)
) PARTITION BY RANGE (event_time);

CREATE TABLE IF NOT EXISTS public.telemetry_events_archive_2026_q4
  PARTITION OF public.telemetry_events_archive
  FOR VALUES FROM ('2026-10-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');

CREATE TABLE IF NOT EXISTS public.telemetry_events_archive_2027_q1
  PARTITION OF public.telemetry_events_archive
  FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-04-01 00:00:00+00');

CREATE INDEX IF NOT EXISTS idx_telemetry_archive_time_brin
  ON public.telemetry_events_archive USING BRIN (event_time);

CREATE INDEX IF NOT EXISTS idx_telemetry_archive_tenant_sev
  ON public.telemetry_events_archive (tenant_id, severity, event_time DESC);

-- 3. Scaleway Managed PostgreSQL (RDB) Hardening Checklist (EU DORA · NIST · NIS2 · PCI-DSS v4.0 · ANSSI):
--    * [DORA Art. 9(2) / NIST SC-8 / NIS2 Art. 21(2)(h) / PCI-DSS 4.2.1 / ANSSI RGS B1]
--      Enforce TLS 1.3 (ssl=on, ssl_min_protocol_version='TLSv1.3', sslmode=verify-full with Scaleway RDB CA)
--    * [DORA Art. 9(3) / NIST SC-7 / NIS2 Art. 21(2)(a) / PCI-DSS 1.3.1 / ANSSI Guide PostgreSQL §2]
--      Disable Public Endpoint; bind strictly to Scaleway Private Network (VPC) in fr-par / nl-ams / pl-waw
--    * [DORA Art. 9(4)(c) / NIST IA-5, AC-6 / NIS2 Art. 21(2)(i) / PCI-DSS 8.3 / ANSSI PG-AUTH]
--      Enforce scram-sha-256 authentication and separate SQL_USER (DML) vs SQL_ADMIN_USER (DDL) roles
--    * [DORA Art. 11 & 12 / NIST CP-9 / NIS2 Art. 21(2)(c) / PCI-DSS 10.3 / ANSSI Ransomware Guide]
--      Enable Continuous WAL Archiving (PITR) + cross-AZ backups to Scaleway Object Storage with S3 Object Lock (WORM)
--    * [DORA Art. 17–19 / NIST AU-2, AU-9 / NIS2 Art. 21(2)(b) / PCI-DSS 10.2 / ANSSI PG-LOG]
--      Enable pgAudit (ddl, role, write), log_connections=on, and PgBouncer transaction pooling
--    * [DORA Art. 28–30 Exit Strategy]
--      Maintain portable GitHub SQL schema + automated monthly pg_dump restore verification to avoid vendor lock-in
--
-- 4. Country / Jurisdiction Regulatory Deltas (When Deploying Outside France/EU):
--    * Germany (EU_DE): EU DORA + NIS2 (BSIG) + BSI C5:2020 (TR-02102-2 TLS ciphers) + BaFin TIBER-DE
--    * Netherlands (EU_NL): EU DORA + NIS2 (Cbw) + DNB TIBER-NL + NCSC-NL strict mTLS
--    * United Kingdom (UK): FCA PS21/3 & PRA SS1/21 Operational Resilience (IBS Impact Tolerances) + NCSC CAF v3.2
--    * Switzerland (CH): FINMA Circular 2023/1 (DORA-aligned) + Art. 47 BankA CID encryption + Swiss HSM BYOK
--    * United States (US): NIST SP 800-53 / SP 800-227 + FedRAMP High (FIPS 140-3) + SEC 8-K 4-day disclosure
--    * Singapore (SG): MAS Notice 644 (<=1h severe incident report, <=4h RTO) + MAS TRM + CSA Cybersecurity Act
--    * Japan (JP): FISC Security Guidelines (Tokyo <-> Osaka >400km seismic DR) + FSA + APPI

