-- ============================================================================
-- AegisCore XDR — Idempotent PostgreSQL Seed Script
-- Seeds bootstrap SOC operator, relational infrastructure assets across 5
-- security tiers, signed forensic ledger entries, and baseline Red Team TLPT
-- exercises for GraphQL and SQL analytics verification.
-- ============================================================================

INSERT INTO public.users (uid, email, display_name)
VALUES ('bootstrap-soc-operator', 'soc-ops@aegiscore.local', 'AegisCore Bootstrap Operator')
ON CONFLICT (uid) DO NOTHING;

WITH op AS (
  SELECT id FROM public.users WHERE uid = 'bootstrap-soc-operator' LIMIT 1
)
INSERT INTO public.relational_assets (
  user_id, asset_code, hostname, ip_address, asset_tier, os_platform,
  criticality, owner_team, vulnerability_count, edr_coverage
)
SELECT
  op.id, v.asset_code, v.hostname, v.ip_address, v.asset_tier, v.os_platform,
  v.criticality, v.owner_team, v.vulnerability_count, v.edr_coverage
FROM op
CROSS JOIN (
  VALUES
    ('AST-EU-PF-01',  'fw-openbsd-par-01.eu.aegis', '10.240.10.1',  'PERIMETER_DMZ',    'OpenBSD 7.6 PF + CARP',         'CRITICAL', 'Perimeter SecOps',  0, TRUE),
    ('AST-EU-NSX-02', 'nsx-dfw-leaf-02.eu.aegis',   '10.240.14.12', 'SDDC_MICROSEG',    'VMware NSX-T 4.2 + ATP IDS',    'CRITICAL', 'SDDC Networking',   1, TRUE),
    ('AST-EU-APP-03', 'api-graphql-gw-03.eu.aegis', '10.240.20.44', 'APP_WORKLOAD',     'Debian 12 Hardened + eBPF',     'HIGH',     'Platform API Team', 2, TRUE),
    ('AST-EU-PG-04',  'pg16-forensic-01.eu.aegis',  '10.240.30.10', 'CORE_DATA_VAULT',  'PostgreSQL 16 + WAL PITR',      'CRITICAL', 'Data Engineering',  0, TRUE),
    ('AST-OT-PLC-05', 'ot-diode-scada-05.eu.aegis', '10.99.20.14',  'OT_ICS_PURDUE_L2', 'FreeBSD 14.1 IPFW Optical',     'CRITICAL', 'OT/ICS Resilience', 1, FALSE)
) AS v(asset_code, hostname, ip_address, asset_tier, os_platform, criticality, owner_team, vulnerability_count, edr_coverage)
ON CONFLICT (asset_code) DO NOTHING;

WITH op AS (
  SELECT id FROM public.users WHERE uid = 'bootstrap-soc-operator' LIMIT 1
)
INSERT INTO public.forensic_ledger_entries (
  user_id, entry_code, incident_id, sector_code, action_type, summary,
  sha256_digest, ed25519_signature, is_rolled_back
)
SELECT
  op.id, v.entry_code, v.incident_id, v.sector_code, v.action_type, v.summary,
  v.sha256_digest, v.ed25519_signature, FALSE
FROM op
CROSS JOIN (
  VALUES
    (
      'FL-BOOT-0001',
      'INC-2026-0891',
      'FINANCE_DORA',
      'PF_TABLE_QUARANTINE',
      'Synchronized OpenBSD PF <bruteforce> drop and NSX-T DFW tag quarantine on lateral SSH pivot.',
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'ed25519_sig_aegiscore_boot_0001_verified_pqc_envelope'
    ),
    (
      'FL-BOOT-0002',
      'INC-2026-0894',
      'ENERGY_NIS2',
      'OT_DIODE_LOCKDOWN',
      'Blocked anomalous Modbus TCP sweep toward Purdue L2 substation controller via NSX ATP IDS.',
      '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      'ed25519_sig_aegiscore_boot_0002_verified_pqc_envelope'
    )
) AS v(entry_code, incident_id, sector_code, action_type, summary, sha256_digest, ed25519_signature)
ON CONFLICT (entry_code) DO NOTHING;

WITH op AS (
  SELECT id FROM public.users WHERE uid = 'bootstrap-soc-operator' LIMIT 1
)
INSERT INTO public.red_team_exercises (
  user_id, exercise_code, operation_name, adversary_profile, mitre_tactics,
  target_scope, execution_mode, detection_rate_pct, mttd_seconds,
  blocked_steps, total_steps, status
)
SELECT
  op.id, v.exercise_code, v.operation_name, v.adversary_profile, v.mitre_tactics,
  v.target_scope, v.execution_mode, v.detection_rate_pct, v.mttd_seconds,
  v.blocked_steps, v.total_steps, v.status
FROM op
CROSS JOIN (
  VALUES
    (
      'RT-SEED-TLPT-01',
      'OP-MIDNIGHT-SOVEREIGN',
      'APT29 / Midnight Blizzard',
      'TA0001 Initial Access, TA0006 Credential Access, TA0008 Lateral Movement, TA0011 C2',
      'EU Sovereign ZTNA Enclave & SDDC Tier-0',
      'DORA_TLPT_AUDIT',
      92,
      11,
      5,
      6,
      'COMPLETED'
    ),
    (
      'RT-SEED-OT-02',
      'OP-PURDUE-DIODE-BREACH',
      'Volt Typhoon (OT/ICS Pre-Positioning)',
      'TA0001 Initial Access, TA0005 Defense Evasion, TA0008 Lateral Movement, TA0040 Impact',
      'Purdue L2 OT/SCADA Diode & Edge Routers',
      'PURPLE_TEAM_VALIDATE',
      78,
      18,
      4,
      6,
      'REMEDIATION_REQUIRED'
    )
) AS v(exercise_code, operation_name, adversary_profile, mitre_tactics, target_scope, execution_mode, detection_rate_pct, mttd_seconds, blocked_steps, total_steps, status)
ON CONFLICT (exercise_code) DO NOTHING;
