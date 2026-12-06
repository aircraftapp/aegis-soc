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

-- VMware NSX-T Distributed Firewall & NSX Advanced ATP/ALB Policy Store
CREATE TABLE IF NOT EXISTS public.nsx_microseg_policies (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  policy_code TEXT NOT NULL UNIQUE,
  platform_tier TEXT NOT NULL,
  policy_name TEXT NOT NULL,
  segment_scope TEXT NOT NULL,
  enforcement_action TEXT NOT NULL,
  security_group_tag TEXT NOT NULL,
  service_protocol TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'DEPLOYED',
  revision_number INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_nsx_policies_user_tier
  ON public.nsx_microseg_policies (user_id, platform_tier, id DESC);

-- Threat Path Flow Lateral Attack Chain Snapshots (Exfiltration vs Probing)
CREATE TABLE IF NOT EXISTS public.threat_chain_snapshots (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  chain_code TEXT NOT NULL UNIQUE,
  threat_category TEXT NOT NULL,
  entry_node TEXT NOT NULL,
  target_node TEXT NOT NULL,
  hop_count INTEGER NOT NULL,
  mitre_sequence TEXT NOT NULL,
  containment_state TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_chains_user_cat
  ON public.threat_chain_snapshots (user_id, threat_category, id DESC);

-- Relational Infrastructure Asset Inventory for High-Throughput SQL Joins & GraphQL
CREATE TABLE IF NOT EXISTS public.relational_assets (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  asset_code TEXT NOT NULL UNIQUE,
  hostname TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  asset_tier TEXT NOT NULL,
  os_platform TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'HIGH',
  owner_team TEXT NOT NULL DEFAULT 'SecOps Core',
  vulnerability_count INTEGER NOT NULL DEFAULT 0,
  edr_coverage BOOLEAN NOT NULL DEFAULT TRUE,
  last_audited_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_relational_assets_user_tier
  ON public.relational_assets (user_id, asset_tier, criticality);

-- Red Team & DORA TLPT Adversary Simulation Exercise Runs
CREATE TABLE IF NOT EXISTS public.red_team_exercises (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  exercise_code TEXT NOT NULL UNIQUE,
  operation_name TEXT NOT NULL,
  adversary_profile TEXT NOT NULL,
  mitre_tactics TEXT NOT NULL,
  target_scope TEXT NOT NULL,
  execution_mode TEXT NOT NULL DEFAULT 'PURPLE_TEAM_VALIDATE',
  detection_rate_pct INTEGER NOT NULL,
  mttd_seconds INTEGER NOT NULL,
  blocked_steps INTEGER NOT NULL,
  total_steps INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'COMPLETED',
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_red_team_exercises_user_status
  ON public.red_team_exercises (user_id, status, id DESC);
