-- ============================================================================
-- AegisCore XDR / QuantumGate v3.0 — Sovereign PostgreSQL Transactional Schema
-- Version-controlled SQL DDL for GitHub archival, pg_dump/pg_restore, and
-- Point-in-Time Recovery (PITR) across critical infrastructure deployments.
-- Mirror of Drizzle ORM schema defined in: src/db/schema.ts
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.users (
  id SERIAL PRIMARY KEY,
  uid TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT 'SOC Operator',
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.forensic_ledger_entries (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  entry_code TEXT NOT NULL UNIQUE,
  incident_id TEXT NOT NULL,
  sector_code TEXT NOT NULL,
  action_type TEXT NOT NULL,
  summary TEXT NOT NULL,
  sha256_digest TEXT NOT NULL,
  ed25519_signature TEXT NOT NULL,
  is_rolled_back BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_forensic_ledger_user_id
  ON public.forensic_ledger_entries (user_id, id DESC);

CREATE INDEX IF NOT EXISTS idx_forensic_ledger_incident
  ON public.forensic_ledger_entries (incident_id);

CREATE TABLE IF NOT EXISTS public.pitr_recovery_checkpoints (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  checkpoint_label TEXT NOT NULL,
  ledger_watermark_id INTEGER NOT NULL,
  wal_sequence_hash TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_pitr_checkpoints_user_id
  ON public.pitr_recovery_checkpoints (user_id, id DESC);

CREATE TABLE IF NOT EXISTS public.critical_sector_drills (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  drill_code TEXT NOT NULL UNIQUE,
  sector_code TEXT NOT NULL,
  sector_name TEXT NOT NULL,
  crisis_scenario TEXT NOT NULL,
  containment_rto_seconds INTEGER NOT NULL,
  acid_rollback_verified BOOLEAN NOT NULL DEFAULT TRUE,
  containment_action TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sector_drills_user_id
  ON public.critical_sector_drills (user_id, id DESC);
