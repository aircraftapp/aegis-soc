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

### Threat Intelligence, Automated ASN/BGP Carrier Telemetry & Warranty-Safe SIEM Ingestion
- **Automated ASN & BGP Routing Origin Lookup (`ThreatIntelAsnLookupTool`)**: Automatically sweeps active ThreatIntelFeed IPv4/CIDR indicators to resolve origin ASNs, RPKI ROA validity, DFZ visibility, and upstream Tier-1 transit carriers, with interactive AS-Path SVG graphing, batch JSON export, and Firestore history sync.
- **Warranty-Safe Structured SIEM JSON Compliance Export (`ThreatIntelFeed`)**: Dedicated SIEM JSON compliance exporter supporting **Elastic ECS 8.11**, **Splunk HEC JSON**, **Microsoft Sentinel ASIM**, and **IBM QRadar LEEF-JSON**—embedding SHA-256 payload digests, automated BGP carrier telemetry, and a `ZERO_VOID_COMPLIANT` OEM warranty ingestion envelope.
- **Legacy (Under Active OEM Warranty) & Next-Gen Integration Guide (`LegacyNextGenWarrantyIntegrationGuide`)**: Interactive Knowledge Hub runbook and Markdown engineering guide detailing zero-void integration rules for OEM-warranted legacy platforms (Cisco, Fortinet, Juniper, Check Point, IBM z/OS, legacy Windows/AD, OT/SCADA PLCs, Thales HSM) alongside next-gen eBPF, NSX-T, PQC ZTNA, and SIEM pipelines.
- **Cyber Assurance & Cyber Insurance Underwriting Hub (`CyberInsuranceAssuranceHub`)**: Live Continuous Control Monitoring (CCM) readiness auditor across the 7 mandatory underwriting controls, comparative carrier dossier for **Chubb, Beazley, AXA XL, Coalition, Travelers, and Munich Re**, 6-framework assurance convergence (**NIST CSF 2.0, ISO 27001, SOC 2 Type II, Cyber Essentials Plus, DORA, NIS2**), **Lloyd’s LMA5567/LMA5569** cyber-war exclusion defense, interactive premium estimator, and SHA-256 sealed broker binder export.
- **Full-Circle EPC (360°) Turnkey Delivery Hub (`FullCircleEpcHub`)**: Interactive 8-phase closed-loop circular SVG lifecycle wheel (Feasibility → HLD/LLD Engineering → SBOM Procurement → Construction/FAT → Commissioning/SAT/TLPT → 24/7 O&M/XDR → Continuous Assurance/Insurance → NIST SP 800-88 Circular Refresh back to Phase 1), 32 interactive stage gates, 4 turnkey critical-infrastructure program blueprints, FIDIC payment/cyber-covenant schedule, and SHA-256 sealed EPC dossier exports.
- **ANSSI Certified & Atempo Sovereign Backup & Clean-Room Restore (`AnssiBackupRestorePanel`)**: Interactive ANSSI 3-2-1-1-0 non-AD-joined topology SVG, **Atempo suite (Tina · Miria · Lina)** telemetry connectors, automated 5-point recovery point validation sweeps, **SecNumCloud 3.2** (3DS OUTSCALE, Cloud Temple, OVHcloud) Compliance-Mode WORM vaults, **Eviden Trustway Proteccio / Thales HSM 7 & Prim’X CSPN** encryption, isolated Clean-Room AD Tier-0 Forest Recovery drill simulator, and tamper-evident SHA-256 hash-chained verification ledger export.
- **ECMP, IS-IS, OSPF & 26 Router Protocols Engineering Hub (`RoutingProtocolsEcmpHub`)**: Interactive catalog of **26 standardized routing and IEEE 802 fabric protocols** (IS-IS, OSPFv2/v3, OpenFabric, EIGRP, RIFT, Babel, RIPv2/ng, OLSRv2, BGP-4, MP-BGP/EVPN, FlowSpec, LISP, SR-MPLS, SRv6, LDP, RSVP-TE, BFD, VRRPv3/CARP, PIM-SM/SSM, BGP-LS, PCEP, IEEE 802.1aq SPB, TRILL, 802.1Q/MSTP, 802.1AX LACP, 802.1AE MACsec), 5-tuple ECMP/HRW/DLB hash & polarization simulator, IS-IS NSAP/NET Builder, SR-MPLS TI-LFA (<50ms) SVG failover diagram, OSPF Reference Bandwidth Cost Calculator (`100M`–`1Tbps`), OSPF 7-State Machine & LSA 1–11 matrix, MANRS/RFC 7454 security audit, and a **25-term Technical Glossary** with verified **IEEE DOIs, IETF RFC DOIs, and textbook ISBN-13s**.
- **Executive Marketing Showcase & 10-Slide Boardroom Presentation Deck (`ExecutivePresentationDeck`)**: Fullscreen widescreen 10-slide presentation suite launched from the landing page or TopNav with keyboard controls, speaker notes, slide overview grid, projector light/dark mode, live module jump links, and offline 16:9 PDF export.

For full defensive control mapping and Coverage Delta architecture details, see [`docs/ARTEX_ARCHITECTURE_GUIDE.md`](docs/ARTEX_ARCHITECTURE_GUIDE.md). For VXLAN/GENEVE bit-level wire layouts, TLV negotiation rules, and the complete IETF RFC & IEEE standards matrix, see [`docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md`](docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md). For integrating legacy systems under active OEM warranty with next-generation technologies and SIEM ingestion pipelines, see [`docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md`](docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md). For the full 5-tier High-Level Design (HLD), Low-Level Design (LLD) VLAN/VNI/port/crypto tables, and traceability matrix, see [`docs/HLD_AND_LLD_ARCHITECTURE_SPEC.md`](docs/HLD_AND_LLD_ARCHITECTURE_SPEC.md). For cyber insurance carrier research, underwriting control requirements, and CCM assurance framework mapping, see [`docs/CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md`](docs/CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md). For the 8-phase closed-loop turnkey EPC delivery specification and FIDIC cyber-covenant schedule, see [`docs/FULL_CIRCLE_EPC_DELIVERY_SPEC.md`](docs/FULL_CIRCLE_EPC_DELIVERY_SPEC.md). For ANSSI 3-2-1-1-0, Atempo (Tina/Miria/Lina), SecNumCloud 3.2, CSPN, and Clean-Room AD Forest Recovery architecture, see [`docs/ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md`](docs/ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md). For the complete 26-protocol ECMP/WCMP/DLB, IS-IS, OSPF, and IEEE/DOI/ISBN technical glossary research guide, see [`docs/ROUTING_PROTOCOLS_ECMP_ISIS_RESEARCH.md`](docs/ROUTING_PROTOCOLS_ECMP_ISIS_RESEARCH.md).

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
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md              # PR verification, security & zero-void OEM warranty checklist
│   └── ISSUE_TEMPLATE/                       # Bug report, feature/compliance request & security hardening templates
├── ARCHITECTURE.md                           # GitHub system topology (Mermaid), planes & /docs master index
├── CHANGELOG.md                              # Keep a Changelog versioned release history
├── CODE_OF_CONDUCT.md                        # Contributor Covenant v2.1 community standards
├── CONTRIBUTING.md                           # Local setup, defensive scope & PR submission guidelines
├── Makefile                                  # Developer, PostgreSQL & Firestore automation targets
├── README.md                                 # Platform, ARTEX, HSM, SBOM, GraphQL & OSS DB documentation
├── SECURITY.md                               # ISO 29147 coordinated vulnerability disclosure & security guarantees
├── docs/
│   ├── ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md       # ANSSI 3-2-1-1-0, Atempo (Tina/Miria/Lina), SecNumCloud 3.2 & Clean-Room
│   ├── ARTEX_ARCHITECTURE_GUIDE.md                       # ARTEX defensive primitives, Coverage Delta & topology guide
│   ├── CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md            # Top cyber insurers, 7 underwriting controls, CCM & LMA5567 guide
│   ├── FULL_CIRCLE_EPC_DELIVERY_SPEC.md                  # 8-phase 360° closed-loop EPC, FIDIC milestones & NIST 800-88 circularity
│   ├── HLD_AND_LLD_ARCHITECTURE_SPEC.md                  # 5-tier High-Level Design (HLD), LLD VLAN/VNI/port/crypto & traceability
│   ├── LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md  # Zero-void OEM warranty legacy & next-gen SIEM integration guide
│   ├── OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md               # VXLAN RFC 7348, GENEVE RFC 8926 TLV & 26 IETF/IEEE specs
│   ├── POSTGRESQL_SETUP.md                               # PostgreSQL 16 + Drizzle ORM setup documentation
│   └── ROUTING_PROTOCOLS_ECMP_ISIS_RESEARCH.md           # 26-protocol ECMP/IS-IS/OSPF research, 25-term glossary & IEEE/DOI/ISBNs
├── firebase-blueprint.json                   # Authoritative Firestore JSON schema
├── firestore.rules                           # Eight-Pillar hardened Firestore Security Rules
├── security_spec.md                          # Firestore Payload-First security invariants
├── server.ts                                 # Express API, Gemini proxy, PostgreSQL/Drizzle & /api/graphql
├── sql/
│   ├── schema.sql                            # Version-controlled PostgreSQL 16 DDL mirror
│   └── scaleway_sovereign_setup.sql
└── src/
    ├── data/
    │   ├── anssiAtempoTelemetryData.ts       # Atempo Tina/Miria/Lina connectors, validation checks & SHA-256 log data
    │   ├── routingProtocolsData.ts           # 26 standardized routing & IEEE 802 protocols, ECMP/WCMP/DLB & MANRS controls
    │   └── routingGlossaryAndStandards.ts    # 25-term glossary, verified IEEE/RFC DOIs, textbook ISBN-13s & OSPF tables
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
        ├── ArchitectureHldLldBlueprintPanel.tsx # Interactive 5-tier HLD SVG, LLD network/daemon/crypto specs & traceability
        ├── AnssiBackupRestorePanel.tsx         # ANSSI 3-2-1-1-0, Atempo telemetry connectors, validation & SHA-256 log
        ├── RoutingProtocolsEcmpHub.tsx         # 26-protocol ECMP/WCMP/DLB, IS-IS, OSPF & IEEE/DOI/ISBN Glossary Hub
        ├── ExecutivePresentationDeck.tsx       # Fullscreen 10-slide boardroom presentation deck & widescreen PDF export
        ├── CyberInsuranceAssuranceHub.tsx      # Live CCM underwriting readiness, top 6 insurers, LMA5567 & broker binder
        ├── FullCircleEpcHub.tsx                # Interactive 360° Full-Circle EPC wheel, stage gates, FIDIC & circular exports
        ├── LegacyNextGenWarrantyIntegrationGuide.tsx # Interactive Legacy (Under Warranty) & Next-Gen SIEM integration hub
        ├── ThreatIntelAsnLookupTool.tsx        # Automated ASN/BGP routing origin & upstream carrier telemetry sweep
        ├── SystemArchitectureView.tsx          # Multi-plane HLD/LLD, HA, PQC-ZTNA, eBPF & ARTEX blueprints
        └── TogafSocArchitectureMapPanel.tsx    # TOGAF / SABSA enterprise architecture governance map
```

---

## Security & Compliance Notes

- AegisCore strictly implements **defensive** ARTEX threat-control correlation, behavioral burst/signature detection, and automated containment playbooks—never offensive execution agents.
- Review and harden `firestore.rules` before broad production deployment (`make lint-rules` must pass with 0 errors).
- Keep all database credentials, OAuth secrets, and `GEMINI_API_KEY` strictly server-side; never prefix server secrets with `VITE_`.

---

## GitHub Governance & Community Documentation

- [System Architecture & Diagrams](ARCHITECTURE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy & Vulnerability Disclosure](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Release Changelog](CHANGELOG.md)
- [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md)

