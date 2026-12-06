# PostgreSQL 16 Backend Architecture & Setup Guide

AegisCore XDR runs a **hybrid dual-database architecture** that pairs **Firebase Firestore** (real-time collaborative SOC state, live listeners, and operator dashboards) with **PostgreSQL 16** (high-throughput immutable forensic log storage, ACID Point-in-Time Recovery, and relational infrastructure asset queries exposed over our GraphQL API).

---

## 1. Dual-Database Responsibility Split

| Workload | Primary Store | Rationale |
| :--- | :--- | :--- |
| Live SOC telemetry, Gateway TPM trust scores, Incident Playbooks, Operator Preferences | **Firebase Firestore** | Sub-second `onSnapshot` fan-out across distributed NOC consoles with Eight-Pillar declarative security rules (`firestore.rules`). |
| Signed Forensic Chain-of-Custody Ledger (`forensic_ledger_entries`) | **PostgreSQL 16** | High-throughput append-only WAL durability, ACID rollbacks, PITR watermarks (`pitr_recovery_checkpoints`), and judicial `pg_dump` archival. |
| Relational Asset Inventory & Red Team TLPT Runs (`relational_assets`, `red_team_exercises`, `nsx_microseg_policies`) | **PostgreSQL 16 + Drizzle ORM** | Multi-column filtered SQL queries (`asset_tier`, `criticality`, `edr_coverage`), foreign-key integrity, and single-roundtrip **GraphQL** federation (`/api/graphql`). |

---

## 2. Quickstart with Docker Compose

Launch a tuned PostgreSQL 16 instance locally (auto-applying `sql/schema.sql` and `sql/seed_relational_assets.sql` on first boot):

```bash
# Start PostgreSQL 16 with forensic WAL tuning (port 5432)
make db-compose-up

# Optional: include pgAdmin 4 UI on http://localhost:5050
docker compose -f docker-compose.postgres.yml --profile admin up -d

# Stop and preserve volume
make db-compose-down
```

To apply schema or seed manually against an existing PostgreSQL or Cloud SQL instance:

```bash
make db-sql-init
make db-seed
# Or synchronize via Drizzle ORM (src/db/schema.ts):
make db-drizzle-push
```

---

## 3. Environment Configuration & Connection Pooling

AegisCore configures its `pg.Pool` strictly via discrete environment variables (never an unescaped `DATABASE_URL` string) in `src/db/index.ts`:

```env
SQL_HOST=localhost
SQL_PORT=5432
SQL_USER=postgres
SQL_PASSWORD=aegiscore_local_dev
SQL_DB_NAME=aegiscore_xdr
```

For Google Cloud SQL or managed sovereign PostgreSQL deployments (e.g., Scaleway Managed Database, OVHcloud Public Cloud PostgreSQL), supply the private VPC IP or Unix socket path in `SQL_HOST` and enforce TLS 1.3 transport.

---

## 4. High-Throughput Forensic Log Partitioning Blueprint

When forensic ingestion exceeds 10M+ signed events per month, convert `public.forensic_ledger_entries` into monthly declarative range partitions with BRIN indexes on `created_at` to keep index footprint under 1% of heap size:

```sql
-- Example production monthly range partition template
CREATE TABLE public.forensic_ledger_partitioned (
  id BIGSERIAL,
  user_id INTEGER NOT NULL,
  entry_code TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  sector_code TEXT NOT NULL,
  action_type TEXT NOT NULL,
  summary TEXT NOT NULL,
  sha256_digest TEXT NOT NULL,
  ed25519_signature TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE INDEX idx_forensic_part_created_brin
  ON public.forensic_ledger_partitioned USING BRIN (created_at);

CREATE TABLE public.forensic_ledger_2026_12
  PARTITION OF public.forensic_ledger_partitioned
  FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
```

---

## 5. Relational Asset Queries & GraphQL Federation

Instead of polling 6 separate REST endpoints, SOC Overview and Red Team Ops issue typed single-roundtrip GraphQL queries to `POST /api/graphql` backed by `src/db/repository.ts`:

```graphql
query SocOverviewBatched($tier: String, $criticality: String) {
  socOverviewSnapshot {
    generatedAtUtc
    batchedQuerySavingsPct
    forensicLedgerCount
    relationalAssetCount
    avgRedTeamDetectionPct
    pqcCoveragePct
  }
  relationalAssets(tier: $tier, criticality: $criticality) {
    assetCode
    hostname
    ipAddress
    assetTier
    criticality
    vulnerabilityCount
    edrCoverage
  }
}
```

Inspect the live Schema Definition Language (SDL) from a running instance at any time:

```bash
make graphql-sdl
```

---

## 6. Backup & Point-in-Time Recovery (PITR)

```bash
# Create compressed custom-format dump in backups/
make db-backup

# Verify archive integrity before off-site WORM storage
pg_restore --list backups/aegiscore_*.dump | head -n 40
```
