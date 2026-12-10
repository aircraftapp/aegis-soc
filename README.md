# AegisCore XDR & Unified Multi-OS Firewall Command Center

Enterprise autonomous SOC orchestration platform uniting **OpenBSD PF**, **FreeBSD IPFW/dummynet**, **Linux eBPF/nftables**, **Cilium/Tetragon**, **Stormshield SNS**, **OPNsense**, **VMware NSX-T 4.2 (DFW + Tier-0/T1)**, **VMware NSX Advanced (ATP Distributed IDS/IPS + NSX-ALB / Avi WAF)**, **Thales Luna Network HSM 7**, and commercial perimeter appliances with real-time **D3.js** and **Recharts** telemetry visualizations, **ARTEX Defensive Framework alignment**, **Firebase Firestore**, **PostgreSQL 16 (Drizzle ORM)**, and a **GraphQL API**.

---

## Key Capabilities

### ARTEX Defensive Security Framework Integration
- **Active Threat Feed (`SocActiveThreatFeedPanel`)**: Correlates live telemetry IOCs (IPv4, Domain, SHA-256, and Thales Luna HSM 7 faults) against **MITRE ATT&CK** and **ARTEX Defensive Control Categories (`ARTEX-DC-01`–`ARTEX-DC-06`)**, with a dedicated **ARTEX Mitigation** tab inside the incident modal for behavioral signatures and interactive control enforcement.
- **ARTEX Playbook Repository (`ArtexPlaybookRepository`)**: Embedded in the **AI Agent SOAR Center**, enabling SOC engineers to filter playbooks by ARTEX category (**Boundary Defense**, **Internal Segmentation**, **Runtime Containment**, **Cryptographic Custody**) and visually rank them by their real-time **Automated Efficacy Score** against current incident telemetry.
- **ARTEX Security Framework Radar & Gap-Analysis Overlay (`ArtexSecurityFrameworkPanelD3`, `ArtexGapAnalysisOverlayD3`)**: D3.js radar visualization and full-screen Gap-Analysis overlay that computes real-time **Coverage Deltas** by auditing live firewall rules and EDR `preventionPolicy` flags against required ARTEX control primitives, complete with a **Coverage Delta Drill-Down Drawer** triggered by clicking any radar node to inspect missing firewall rules, EDR policies, and system settings.
- **ARTEX Operational Topology Map (`ArtexOperationalTopologyMapD3`)**: D3.js node-to-node control coverage graph across Perimeter Ingress, Core & Segmentation, EDR Workload Hosts, and Sovereign HSM/ZTNA Trust tiers—flagging `Gap` nodes in red and `Full Coverage` nodes in emerald, with immediate hover mitigation playbook suggestions.

### Post-Quantum Cryptography, Thales Luna HSM 7 & RPKI Security
- **Thales Luna HSM 7 Health & Integrity Matrix (`ThalesLunaHsmMatrixD3`)**: D3.js cluster matrix tracking HA synchronization state, 24-hour PED tamper alarm history, and ML-KEM-1024 wrapping latency across the 4-node European HSM cluster (`EU-PQC-HA01`).
- **ZTNA PQC Telemetry & Device Health (`ZtnaPqcTelemetrySuite`, `ZtnaDeviceHealthDrawer`)**: Real-time ML-KEM-768 vs. AES-GCM tunnel latency gauge, geo-node encryption overhead heatmap, and continuous pre-access peer posture inspection.
- **Regional RPKI Trust Matrix & Hijack Alerts (`RegionalRpkiTrustMatrixD3`, `RpkiHijackAlertCenter`, `TopologyRpkiBgpOverlayD3`)**: D3.js APAC/EMEA/AMER ROA validation matrix with ASN path drill-down, live hijack alert bell/drawer, and one-click upstream route-map rejection via the Firewall Fleet.

### Supply Chain SBOM & Hardware Lifecycle Governance
- **SBOM Vulnerability Summary & Dependency Path (`PermissiveOssSbomCatalogView`, `SbomDependencyVulnerabilityPath`)**: Fleet-wide SBOM security posture scorecard paired with a Recharts Sankey **Dependency Vulnerability Path** mapping high-risk OSS packages to dependent hardware assets.
- **Hardware Inventory & Lifecycle Tracker (`HardwareInventoryLifecycleTracker`)**: Unified lifecycle visibility across Thales Luna HSM 7, NGFW appliances, OT gateways, server racks, firmware versions, SHA-256 integrity, and EOL timelines.

### Dual Persistence (Firestore + PostgreSQL) & GraphQL API
- **Interactive D3.js Threat Path & Evolution Timeline**: Attack-chain pulse isolation across VLANs/Purdue OT diodes and 12-hour threat evolution tracking.
- **VMware NSX-T 4.2 & NSX Advanced Control Plane**: Hypervisor DFW micro-segmentation, Tier-0 BGP/ECMP, ATP IDS/IPS, and Avi WAF Policy API previews.
- **Firebase Firestore** (`/firebase-blueprint.json`, `/firestore.rules`) for real-time operator sync and **PostgreSQL 16 + Drizzle ORM** (`/src/db/schema.ts`, `/sql/schema.sql`) for ACID forensic ledgers, PITR checkpoints, and GraphQL queries (`POST /api/graphql`, `GET /api/graphql/sdl`).

### Multi-Tenant Overlay Standards, RFC Graphics & IEEE Fabric Governance
- **Interactive RFC 7348 (VXLAN) & RFC 8926 (GENEVE) Protocol Graphics (`VxlanGeneveRfcDiagrams`)**: 32-bit word-aligned SVG header diagrams, Wire Stack & MTU overhead calculator (IPv4/IPv6, 802.1Q, ML-KEM-1024 PQC), VTEP/NVE data-path flow schematic, detailed RFC 7348 §5 byte-offset encapsulation breakdown table, BUM replication mode comparison (EVPN RFC 8365 vs. HER vs. IP Multicast), and vector SVG download.
- **GENEVE RFC 8926 §3.5 Option-TLV Negotiation Inspector (`GeneveTlvNegotiationInspector`)**: Live egress NVE peer capability negotiation (VMware NSX-T 4.2, Cilium eBPF/OVN, AWS GWLB, Legacy ASIC), fail-closed Critical (`C=1`) TLV drop evaluation, custom TLV composer, 32-bit wire hex dump, and JSON manifest export.
- **IETF RFC & IEEE 802/1588 Normative Standards Matrix (`OverlayRfcIeeeStandardsMatrix`)**: Filterable 26-specification matrix covering **17 IETF RFCs** (RFC 7348, 8926, 8927, 7637, 8300, 8986, 6935/6936, 8200/8201, 7432, 8365, 9135/9136, 5880/8971, 6811/8205/5082, 7938, 4303/7296, 9370, 8446) and **9 IEEE standards** (802.1Q, 802.1ad, 802.1AE MACsec, 802.1X/MKA, 802.1AX, 802.1Qbb/Qaz, 802.1AB, 802.3bs/ck/df, 1588v2 PTP) with SOC enforcement controls and CSV export.

For full defensive control mapping and Coverage Delta architecture details, see [`docs/ARTEX_ARCHITECTURE_GUIDE.md`](docs/ARTEX_ARCHITECTURE_GUIDE.md). For VXLAN/GENEVE bit-level wire layouts, TLV negotiation rules, and the complete IETF RFC & IEEE standards matrix, see [`docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md`](docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md).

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
├── Makefile                                  # Developer, PostgreSQL & Firestore automation targets
├── README.md                                 # Platform, ARTEX, HSM, SBOM, GraphQL & OSS DB documentation
├── docs/
│   ├── ARTEX_ARCHITECTURE_GUIDE.md           # ARTEX defensive primitives, Coverage Delta & topology guide
│   ├── OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md   # VXLAN RFC 7348, GENEVE RFC 8926 TLV & 26 IETF/IEEE specs
│   └── POSTGRESQL_SETUP.md                   # PostgreSQL 16 + Drizzle ORM setup documentation
├── firebase-blueprint.json                   # Authoritative Firestore JSON schema
├── firestore.rules                           # Eight-Pillar hardened Firestore Security Rules
├── security_spec.md                          # Firestore Payload-First security invariants
├── server.ts                                 # Express API, Gemini proxy, PostgreSQL/Drizzle & /api/graphql
├── sql/
│   ├── schema.sql                            # Version-controlled PostgreSQL 16 DDL mirror
│   └── scaleway_sovereign_setup.sql
└── src/
    ├── db/                                   # Drizzle ORM schema, pg.Pool client & repository
    ├── utils/
    │   ├── artexDefenseFramework.ts          # ARTEX defensive control correlation & fleet alignment engine
    │   └── firmwareIntegrity.ts              # Firmware SHA-256 & CycloneDX SBOM builder
    └── components/
        ├── SocActiveThreatFeedPanel.tsx      # Active Threat Feed with ARTEX Mapping & Mitigation tab
        ├── ArtexPlaybookRepository.tsx       # SOAR ARTEX category filter & Automated Efficacy Score ranking
        ├── ArtexSecurityFrameworkPanelD3.tsx # D3.js ARTEX defensive radar chart & gap inspector
        ├── ArtexGapAnalysisOverlayD3.tsx     # D3.js Coverage Delta matrix, radar & drill-down drawer
        ├── ArtexOperationalTopologyMapD3.tsx # D3.js node-to-node ARTEX coverage map with hover playbooks
        ├── ThalesLunaHsmMatrixD3.tsx         # D3.js European Luna HSM 7 HA, PED tamper & ML-KEM-1024 matrix
        ├── SbomDependencyVulnerabilityPath.tsx # Recharts Sankey OSS-to-Hardware vulnerability path graph
        ├── HardwareInventoryLifecycleTracker.tsx # Fleet hardware, HSM & EOL lifecycle tracker
        ├── RegionalRpkiTrustMatrixD3.tsx     # D3.js APAC/EMEA/AMER RPKI trust matrix & ASN drill-down
        ├── VxlanGeneveMultiTenancyGuide.tsx  # Multi-tenant overlay workbench (4-tier topologies & blueprints)
        ├── VxlanGeneveRfcDiagrams.tsx        # 32-bit RFC 7348/8926 SVG headers, MTU & BUM replication breakdown
        ├── GeneveTlvNegotiationInspector.tsx # Interactive RFC 8926 §3.5 Option-TLV peer negotiation inspector
        ├── OverlayRfcIeeeStandardsMatrix.tsx # Filterable 26-spec IETF RFC & IEEE 802/1588 standards catalog
        ├── SystemArchitectureView.tsx        # Multi-plane HA, PQC-ZTNA, eBPF & ARTEX blueprints
        └── TogafSocArchitectureMapPanel.tsx  # TOGAF / SABSA enterprise architecture governance map
```

---

## Security & Compliance Notes

- AegisCore strictly implements **defensive** ARTEX threat-control correlation, behavioral burst/signature detection, and automated containment playbooks—never offensive execution agents.
- Review and harden `firestore.rules` before broad production deployment (`make lint-rules` must pass with 0 errors).
- Keep all database credentials, OAuth secrets, and `GEMINI_API_KEY` strictly server-side; never prefix server secrets with `VITE_`.
