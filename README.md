# AegisCore XDR & Unified Multi-OS Firewall Command Center

Enterprise autonomous SOC orchestration platform uniting **OpenBSD PF**, **FreeBSD IPFW/dummynet**, **Linux eBPF/nftables**, **Cilium/Tetragon**, **Stormshield SNS**, **OPNsense**, **VMware NSX-T 4.2 (DFW + Tier-0/T1)**, **VMware NSX Advanced (ATP Distributed IDS/IPS + NSX-ALB / Avi WAF)**, and commercial perimeter appliances with real-time **D3.js** telemetry visualizations, **Firebase Firestore**, **PostgreSQL 16 (Drizzle ORM)**, and a **GraphQL API**.

---

## Key Capabilities

- **Interactive D3.js Threat Path Flow**: Visualizes real-time EDR lateral movement across internal VLAN segments and Purdue OT diodes, featuring:
  - **Attack-Chain Pulse Isolation**: Clicking any hop or node smoothly dims non-involved nodes (`0.22` opacity) and pulses the entire upstream-to-downstream attack chain.
  - **Legend Threat Filter Toggle**: One-click filtering between **Confirmed Exfiltration** and **Internal Probing** lateral paths.
- **12-Hour D3.js Threat Evolution Timeline**: Tracks hourly attack vector shifts correlated with live telemetry and active incidents across Stacked Area and Multi-Line modes.
- **VMware NSX-T 4.2 & NSX Advanced Control Plane**: Manage hypervisor-level Distributed Firewall (DFW) micro-segmentation policies, Tier-0 Active-Active BGP/ECMP gateways, NSX Advanced Threat Prevention (ATP) Distributed IDS/IPS prevention rules, and NSX-ALB (Avi) L7 WAF policies with declarative Policy API JSON previews.
- **Sovereign Edge Gateway Hardware Integrity**: Real-time TPM 2.0 PCR0–7 attestation and radial Trust Score gauge synchronized via Firebase Firestore.
- **Dual Persistence (Firestore + PostgreSQL) & GraphQL API**:
  - **Firebase Firestore** (`/firebase-blueprint.json`, `/firestore.rules`) for real-time operator sync (`sovereignEdgeGateways`, `nsxPolicyDeployments`, `legalEvidenceVault`, `privilegedSessions`, `doraEvidenceArchives`, etc.).
  - **PostgreSQL 16 + Drizzle ORM** (`/src/db/schema.ts`, `/sql/schema.sql`) for ACID forensic ledgers, Point-in-Time Recovery (PITR) checkpoints, critical sector drills, NSX-T policy revisions, and lateral threat-chain snapshots.
  - **GraphQL Gateway**: Authenticated `POST /api/graphql` and schema endpoint `GET /api/graphql/sdl`.

---

## Open-Source Database & GraphQL Architecture Matrix

AegisCore XDR is designed to run cleanly on **100% open-source, permissively licensed databases** for sovereign, self-hosted, and GitHub deployments—with GraphQL or Arrow Flight SQL query layers:

| Database Engine | License | Recommended Role in AegisCore XDR | GraphQL / API Layer |
| :--- | :--- | :--- | :--- |
| **PostgreSQL 16 + TimescaleDB + pgvector** | PostgreSQL License (Permissive) | Primary ACID forensic ledger, PITR rollback checkpoints, NSX-T policy store, and anomaly vector embeddings | Native `/api/graphql`, **PostGraphile v5** (MIT), or **Hasura CE** (Apache-2.0) |
| **ClickHouse** | Apache-2.0 | High-velocity NetFlow, IPFIX, and Linux eBPF packet telemetry (100M+ rows/sec OLAP) | **Cube.dev** or Federated Apollo GraphQL Subgraph |
| **DuckDB + Apache Iceberg** | MIT / Apache-2.0 | Zero-copy Parquet PCAP queries and 7-year DORA / NIS2 cold evidence lakehouse | **Arrow Flight SQL** / Apollo Router |
| **SurrealDB** | BSL / Apache-2.0 SDKs | Multi-model graph + document storage for multi-hop EDR attack-chain traversal | **Built-in Native GraphQL Engine** |
| **Valkey (BSD Redis Fork)** | BSD-3-Clause | Sub-millisecond dynamic firewall blocklists (`<bruteforce>`, NSGroups) & rate-limit state | GraphQL Subscription Pub/Sub Backplane |
| **Firebase Firestore** | Managed NoSQL | Real-time multi-device SOC presence, Sovereign Edge Gateway state, and Evidence Vault metadata | Firebase SDK `onSnapshot` + Eight-Pillar `firestore.rules` |

### GraphQL Endpoints

- **Schema SDL**: `GET /api/graphql/sdl`
- **Authenticated Query Execution**: `POST /api/graphql` (requires `Authorization: Bearer <Firebase_ID_Token>`)

Example query:
```graphql
query SocPosture {
  nsxPolicies {
    policyCode
    platformTier
    policyName
    enforcementAction
    status
    revisionNumber
  }
  threatChains {
    chainCode
    threatCategory
    entryNode
    targetNode
    hopCount
    mitreSequence
  }
  forensicLedgerCount
  openSourceDatabases {
    name
    license
    role
    graphqlLayer
  }
}
```

---

## Quickstart (GitHub & Local PostgreSQL)

### 1. Prerequisites
- **Node.js 20+** and **npm** (or **Bun**)
- **Docker** (optional, for instant local PostgreSQL 16 via `make db-docker-up`)
- **psql** CLI (optional, for applying `sql/schema.sql` directly)

### 2. Environment Configuration
Copy `.env.example` to `.env` and populate your runtime variables:

```bash
cp .env.example .env
```

Required PostgreSQL variables (Object Method — compatible with Cloud SQL Auth Proxy, Scaleway Managed PostgreSQL, or local Docker):
```env
SQL_HOST=localhost
SQL_DB_NAME=aegiscore_xdr
SQL_USER=aegis_app
SQL_PASSWORD=change_me_app_pw
SQL_ADMIN_USER=postgres
SQL_ADMIN_PASSWORD=change_me_admin_pw
```

### 3. Build & Run with `Makefile`

```bash
# Install dependencies
make install

# (Optional) Launch local PostgreSQL 16 container for GitHub dev
make db-docker-up

# Apply SQL DDL schema (sql/schema.sql) or push via Drizzle Kit
make db-sql-init
# or: make db-drizzle-push

# Validate Firestore security rules with ESLint
make lint-rules

# Run TypeScript check + production build
make lint
make build

# Start unified Express + Vite dev server on port 3000
make dev
```

---

## Repository Structure

```text
.
├── Makefile                     # GitHub developer & PostgreSQL / Firestore automation targets
├── README.md                    # Architecture, NSX-T/NSX Adv, GraphQL & OSS DB documentation
├── firebase-blueprint.json      # Authoritative Firestore JSON schema (12 collections)
├── firestore.rules              # Eight-Pillar hardened Firestore Security Rules
├── server.ts                    # Express API, Gemini proxy, PostgreSQL/Drizzle & /api/graphql
├── sql/
│   ├── schema.sql               # Version-controlled PostgreSQL 16 DDL mirror for GitHub/psql
│   └── scaleway_sovereign_setup.sql
└── src/
    ├── db/
    │   ├── drizzle.config.ts    # Drizzle Kit PostgreSQL migration config
    │   ├── index.ts             # pg.Pool (Object Method) + Drizzle client
    │   ├── repository.ts        # ACID transactional queries (ledger, PITR, NSX, threat chains)
    │   └── schema.ts            # Drizzle ORM PostgreSQL schema
    ├── components/
    │   ├── FirewallFleetView.tsx
    │   ├── NsxControlPlanePanel.tsx
    │   ├── SocLateralThreatPathFlowD3.tsx
    │   ├── SocThreatEvolutionTimelineD3.tsx
    │   └── SovereignEdgeGatewayNode.tsx
    └── data/mockSecurityData.ts
```

---

## Security & Compliance Notes

- Review and harden `firestore.rules` before broad production deployment (`make lint-rules` must pass with 0 errors).
- Keep all database credentials, OAuth secrets, and `GEMINI_API_KEY` strictly server-side; never prefix server secrets with `VITE_`.
