# AegisCore XDR & Unified Multi-OS Firewall Command Center

Enterprise autonomous SOC orchestration platform uniting **15,000+ multi-tenant firewalls** across **OpenBSD PF**, **FreeBSD IPFW/dummynet**, **Linux eBPF/nftables**, **Cilium/Tetragon**, **Stormshield SNS**, **OPNsense**, **VMware NSX-T 4.2 (DFW + Tier-0/T1)**, **VMware NSX Advanced (ATP Distributed IDS/IPS + NSX-ALB / Avi WAF)**, **Thales Luna Network HSM 7 & Open-Source HSMs (Nitrokey NetHSM / CrypTech)**, **Quantum Key Distribution (ETSI GS QKD 014)**, and **NIST FIPS 203–206 Post-Quantum Cryptography**—purpose-built for **Central Banks & FMIs**, **Tier-1 & Commercial Banks**, **Insurance & Reinsurance Carriers**, **Asset Managers / CCPs**, and **Global Multinational Corporations (MNCs)** with a **20-Flow Verified Matrix of Flows**, synchronized **D3.js** volumetric telemetry, **AI Agent Threat-Hunting**, **ARTEX Defensive Framework**, **Firebase Firestore**, **PostgreSQL 16 (Drizzle ORM)**, and a **GraphQL API**.

---

## Table of Contents

- [Architecture Diagrams (ASCII)](#architecture-diagrams-ascii)
- [Key Capabilities](#key-capabilities)
- [Firewall & Sensor Deployment Guide](#firewall--sensor-deployment-guide)
  - [1. OpenBSD PF (CARP + pfsync + Native MPLS `ldpd`/`mpe0` + Dynamic Tables)](#1-openbsd-pf-carp--pfsync--native-mpls-ldpdmpe0--dynamic-tables)
  - [2. FreeBSD IPFW & Dummynet (CARP HA + MPLS `ng_mpls`/FRR + Table Enforcement)](#2-freebsd-ipfw--dummynet-carp-ha--mpls-ng_mplsfrr--table-enforcement)
  - [3. Linux eBPF / XDP & nftables (MPLS Kernel Forwarding, XDP `0x8847` Filter & VRRP/UCARP HA)](#3-linux-ebpf--xdp--nftables-mpls-kernel-forwarding-xdp-0x8847-filter--vrrpucarp-ha)
  - [4. Commercial Firewalls (Zero-Void OEM Warranty, HA & MPLS PE-CE Integration)](#4-commercial-firewalls-zero-void-oem-warranty-ha--mpls-pe-ce-integration)
- [Open-Source Database & GraphQL Architecture Matrix](#open-source-database--graphql-architecture-matrix)
- [Developer Setup & Local Quickstart](#developer-setup--local-quickstart)
- [Repository Structure](#repository-structure)
- [Security & Compliance Notes](#security--compliance-notes)

---

## Architecture Diagrams (ASCII)

### 1. End-to-End 5-Tier Multi-OS XDR, PQC/QKD & AI Agent Platform

```text
+===================================================================================================+
|                        TIER 1: MULTI-OS PERIMETER & COMMERCIAL NGFW FLEET                         |
|  +-----------------+  +-----------------+  +------------------+  +-----------------------------+  |
|  |   OpenBSD PF    |  |  FreeBSD IPFW   |  | Linux eBPF / XDP |  | PAN-OS / FortiGate / Cisco  |  |
|  | CARP/pfsync/MPLS|  | CARP/ng_mpls/tbl|  | SR-MPLS/nft/Cili |  | Stormshield SNS / NSX-T 4.2 |  |
|  +--------+--------+  +--------+--------+  +--------+---------+  +--------------+--------------+  |
+===========|====================|====================|===========================|=================+
            |                    |                    |                           |
            v                    v                    v                           v
+===================================================================================================+
|             TIER 2: QUANTUM-RESILIENT CRYPTOGRAPHY, PQC & OPTICAL QKD TRUST PLANE                 |
|  +---------------------------------------+     +-----------------------------------------------+  |
|  | Optical Quantum Channel (QKD BB84/CV) |---->|  Thales Luna Network HSM 7 (FIPS 140-3 L3)    |  |
|  | ETSI GS QKD 014 KME REST API          |     |  HKDF-SHA384( QKD_Key || ML-KEM-1024_SS )     |  |
|  +---------------------------------------+     |  FIPS 203 ML-KEM | FIPS 204 ML-DSA | SLH-DSA  |  |
|                                                +----------------------+------------------------+  |
+=======================================================================|===========================+
                                                                        |
                                                                        v
+===================================================================================================+
|          TIER 3: LIVE TELEMETRY INGEST, GPU DPI OFFLOAD & AI AGENT THREAT-HUNTING ENGINE          |
|  +-------------------------------+     +-------------------------------------------------------+  |
|  | Live Telemetry Stream Drawer  |---->|  AI Agent Threat-Hunting Rule Engine (6+ Rules)       |  |
|  | - Glowing SVG Node Indicators |     |  - Deep Threat Hunter   - Predictive Modeler (Sigma)  |  |
|  | - 60s Burst Density Chart     |     |  - Log/Packet Collector - SOAR Autonomous Responder   |  |
|  | - BlueField-3 / TensorRT DPI  |     |  - Synthesizes pfctl / ipfw / nft / PAN-OS Directives |  |
|  +-------------------------------+     +---------------------------+---------------------------+  |
+====================================================================|==============================+
                                                                     |
                                                                     v
+===================================================================================================+
|         TIER 4: DEFENSIVE OPERATIONS, BLACK OPS DECEPTION & COMPLIANCE GOVERNANCE PLANE           |
|  +-------------------------+  +-------------------------------+  +-----------------------------+  |
|  | Black Ops Defensive HUD |  | ARTEX / MITRE / NIST / EBIOS  |  | ANSSI 3-2-1-1-0 & Atempo    |  |
|  | - EMCON Silent Drop     |  | - NIST CSF 2.0 & SP 800-53    |  | - Tina / Miria / Lina Sync  |  |
|  | - MITRE Engage Decoys   |  | - ANSSI EBIOS-RM / NIS2       |  | - SecNumCloud 3.2 WORM      |  |
|  | - ASN Geofencing Filter |  | - DORA Art. 9/17/19 / TLPT    |  | - Clean-Room AD Recovery    |  |
|  +-------------------------+  +-------------------------------+  +-----------------------------+  |
+===================================================================================================+
                                                 |
                                                 v
+===================================================================================================+
|                  TIER 5: DUAL PERSISTENCE, GRAPHQL & SOVEREIGN CLOUD BACKPLANE                    |
|  +---------------------------+  +----------------------------+  +------------------------------+  |
|  | Firebase Firestore        |  | PostgreSQL 16 + Drizzle    |  | Sovereign Multi-Cloud & EPC  |  |
|  | - Real-Time SOC Sync      |  | - ACID Forensic Ledger     |  | - Oracle OCI / Azure / GCP   |  |
|  | - Eight-Pillar Rules      |  | - PITR Rollback Checkpoints|  | - 1 GW Waterless AI DC       |  |
|  | - Legal Evidence Vault    |  | - /api/graphql & SDL API   |  | - 3DS OUTSCALE / OVHcloud    |  |
|  +---------------------------+  +----------------------------+  +------------------------------+  |
+===================================================================================================+
```

### 2. AI Agent Automated Threat-Hunting Rule Engine & Containment Loop

```text
  [OpenBSD / FreeBSD / Linux / PAN-OS / FortiGate / Cisco / EDR / ThalesHSM Telemetry Events]
                                             |
                                             v
                      +---------------------------------------------+
                      |  LiveTelemetryStreamDrawer (60s Ring Buffer)|
                      |  - Click any event -> "Build AI Hunt Rule"  |
                      +----------------------+----------------------+
                                             |
                                             v
                      +---------------------------------------------+
                      |    AiAgentThreatHuntRuleEngine Evaluator    |
                      |  - Platform Scope Filter (8 OS / Sensors)   |
                      |  - Logic Gate: ALL (AND) / ANY (OR)         |
                      |  - Predicates: severity, proto, dstPort,    |
                      |    anomalyDelta (sigma), message, MITRE     |
                      +----------------------+----------------------+
                                             |
                           +-----------------+-----------------+
                           | Match Detected                    | No Match
                           v                                   v
            +------------------------------+        [Continue 6s Background
            | Multi-OS Directive Synthesis |         Heartbeat Sweep]
            +--------------+---------------+
                           |
        +------------------+------------------+------------------+
        |                  |                  |                  |
        v                  v                  v                  v
  [OpenBSD PF]      [FreeBSD IPFW]     [Linux nftables]   [Commercial NGFW]
  pfctl -t <drop>   ipfw table 99      nft add element    PAN-OS / FortiGate
  -T add <SRC_IP>   add <SRC_IP> 1     hunt_drop <IP>     address-group commit
        |                  |                  |                  |
        +------------------+------------------+------------------+
                                   |
                                   v
        +---------------------------------------------------------+
        | SOAR Enforcement + Global Deny-List + SHA-256 WORM Log  |
        | Exportable as Sigma-compatible YAML (.yml) & JSON       |
        +---------------------------------------------------------+
```

### 3. Hybrid PQC (NIST FIPS 203–206) + Quantum Key Distribution (ETSI GS QKD 014) Trust Chain

```text
   Site A (Sovereign Core DC)                                Site B (Partner / Cloud Interconnect)
  +---------------------------+                             +------------------------------------+
  | QKD Alice (BB84 / CV-QKD) |===== Quantum Fiber Ch =====>| QKD Bob (Single-Photon Detector)   |
  | Local KME (ETSI QKD 014)  |<---- Classic Auth Ch ------>| Remote KME (ETSI QKD 014)          |
  +-------------+-------------+                             +------------------+-----------------+
                | REST mTLS (enc_keys)                                         | REST mTLS (dec_keys)
                v                                                              v
  +---------------------------+                             +------------------------------------+
  | Thales Luna HSM 7 (FIPS3) |                             | Thales Luna HSM 7 (FIPS 140-3 L3)  |
  |  1. Fetch QKD_Key (256b)  |                             |  1. Fetch QKD_Key (matching ID)    |
  |  2. Run ML-KEM-1024 KEM   |<--- FIPS 203 Ciphertext --->|  2. Decapsulate ML-KEM-1024 SS     |
  |  3. Hybrid Key Derivation:|                             |  3. Hybrid Key Derivation:         |
  |     K_session = HKDF(     |                             |     K_session = HKDF(              |
  |       QKD_Key || ML-KEM ) |                             |       QKD_Key || ML-KEM )          |
  |  4. Sign with ML-DSA-87   |                             |  4. Verify ML-DSA-87 / SLH-DSA     |
  +-------------+-------------+                             +------------------+-----------------+
                |                                                              |
                +============ AES-256-GCM / WireGuard PQC Tunnel ==============+
                              (Immune to Harvest-Now-Decrypt-Later)
```

### 4. 1 GW Waterless AI Data Center & Full-Circle 360° Turnkey EPC Lifecycle

```text
                         +----------------------------------------+
                         |   Phase 1: Concept & Feasibility       |
                         |   1 GW Air-Cooled / Zero-Water Design  |
                         |   Dry Coolers · Closed-Loop · WUE 0.00 |
                         +-------------------+--------------------+
                                             |
              +------------------------------+------------------------------+
              |                                                             v
   +----------+-------------------+                               +---------+--------------------+
   | Phase 8: NIST SP 800-88      |                               | Phase 2: HLD / LLD Blueprint |
   | Circular Refresh & Crypto    |                               | Multi-OS PF/eBPF + PQC/QKD   |
   | Erasure -> Feeds Phase 1     |                               | OCI / Azure / GCP Interconn. |
   +----------+-------------------+                               +---------+--------------------+
              ^                                                             |
              |                                                             v
   +----------+-------------------+                               +---------+--------------------+
   | Phase 7: Continuous CCM      |                               | Phase 3: SBOM Procurement    |
   | DORA / NIS2 / Cyber Insur.   |                               | CycloneDX · Zero-Void OEM    |
   | Chubb / Beazley / AXA XL     |                               | Thales HSM 7 · GPUs / DPUs   |
   +----------+-------------------+                               +---------+--------------------+
              ^                                                             |
              |                                                             v
   +----------+-------------------+                               +---------+--------------------+
   | Phase 6: 24/7 XDR O&M        |                               | Phase 4: Construction & FAT  |
   | AI Agent Threat Hunt Engine  |<------------------------------| Phase 5: SAT, Red Team &     |
   | Atempo 3-2-1-1-0 WORM Vault  |                               |          DORA TLPT Sign-Off  |
   +------------------------------+                               +------------------------------+
```

### 5. Threat Intel & Governance Framework Convergence

```text
  +--------------------+     +--------------------+     +---------------------+
  |  MITRE ATT&CK /    |     |  NIST CSF 2.0 &    |     |  ANSSI EBIOS-RM /   |
  |  MITRE Engage      |     |  NIST SP 800-53    |     |  NIS2 / DORA / LPM  |
  +---------+----------+     +---------+----------+     +----------+----------+
            |                          |                           |
            +--------------------------+---------------------------+
                                       |
                                       v
            +------------------------------------------------------+
            |    AegisCore ARTEX Defensive Control Engine          |
            |    (ARTEX-DC-01 through ARTEX-DC-06)                 |
            |    + Live Coverage Delta & Gap Analysis Overlay      |
            |    + SHA-256 Sealed Evidence & Broker Binder Export  |
            +------------------------------------------------------+
```

### 6. CARP + `pfsync` Stateful HA & MPLS / SR-MPLS Sovereign Transport Backbone

```text
         [ Untrusted WAN / IXP Peering — Drop External EtherType 0x8847 MPLS Spoofing ]
                                     |                     |
                        +------------+---------------------+------------+
                        |         Shared CARP VIP (vhid 1, Proto 112)   |
                        v                                               v
        +-------------------------------+               +-------------------------------+
        | OpenBSD / FreeBSD Primary PE  |=== pfsync0 ===| OpenBSD / FreeBSD Standby PE  |
        | - carp0 (advskew 0, MASTER)   |  VLAN 4090    | - carp0 (advskew 100, BACKUP) |
        | - PF / IPFW stateful tables   |  IPsec ESP    | - Sub-1.2s zero-drop takeover |
        | - mpe0 / rdomain 10 (VRF)     |  Proto 240    | - Synced BGP / LDP / SR-MPLS  |
        +---------------+---------------+               +---------------+---------------+
                        | MPLS Label Push (0x8847)                      | MPLS Label Push (0x8847)
                        | ldpd(8) / FRR SR-MPLS + TI-LFA (<50ms FRR)    |
                        v                                               v
        +===============================================================================+
        |         SOVEREIGN MPLS / SR-MPLS CORE BACKBONE (L3VPN · EVPN · PQC)           |
        |   [PE-Paris mpe0] <==== LSP / SR-MPLS + IEEE 802.1AE MACsec ====> [PE-FRA1]   |
        |   - Per-Tenant VRF / rdomain Isolation (Banking · Healthcare · OT Purdue)     |
        |   - Linux eBPF/XDP 0x8847 Boundary Guard + TI-LFA <50ms Path Protection       |
        +===============================================================================+
```

---

## Key Capabilities

### AI Agent Automated Threat-Hunting Rule Engine & Live Telemetry Stream
- **AI Agent Automated Threat-Hunting Rule Engine (`AiAgentThreatHuntRuleEngine`)**: Dedicated engine inside the **AI Agent SOAR Center** that continuously evaluates live multi-OS telemetry across **OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables, Palo Alto PAN-OS, Fortinet FortiGate, Cisco FTD, EDR sensors, and Thales Luna HSM 7**. Supports custom AND/OR rule authoring, Sigma anomaly thresholds, live hunt sweeps, synthesized multi-OS containment commands (`pfctl`, `ipfw`, `nft`, `PAN-OS`), one-click SOAR/perimeter enforcement, and Sigma-compatible YAML/JSON rule exports.
- **Live Telemetry Stream Drawer (`LiveTelemetryStreamDrawer`)**: Features subtle glowing SVG node indicators per OS/severity, smooth staggered entrance keyframe animations, a 60-second burst density chart with NVIDIA BlueField-3/TensorRT GPU scoring offload toggle, and one-click **Build AI Hunt Rule** event pivoting directly into the threat-hunting composer.
- **Black Ops Defensive HUD & ASN Geofencing (`BlackOpsDefensiveHud`, `ThreatIntelFeed`)**: EMCON covert silent-drop / honey-sinkhole posture switcher, MITRE Engage canary decoys, quick-action high-risk ASN geofencing dropdown, pulsing severity badges for updated critical IOCs, and SHA-256 sealed WORM forensic dossiers.

### ARTEX Defensive Security Framework Integration
- **Active Threat Feed (`SocActiveThreatFeedPanel`)**: Correlates live telemetry IOCs (IPv4, Domain, SHA-256, and Thales Luna HSM 7 faults) against **MITRE ATT&CK** and **ARTEX Defensive Control Categories (`ARTEX-DC-01`–`ARTEX-DC-06`)**, with a dedicated **ARTEX Mitigation** tab inside the incident modal for behavioral signatures and interactive control enforcement.
- **ARTEX Playbook Repository (`ArtexPlaybookRepository`)**: Embedded in the **AI Agent SOAR Center**, enabling SOC engineers to filter playbooks by ARTEX category (**Boundary Defense**, **Internal Segmentation**, **Runtime Containment**, **Cryptographic Custody**) and visually rank them by their real-time **Automated Efficacy Score** against current incident telemetry.
- **ARTEX Security Framework Radar & Gap-Analysis Overlay (`ArtexSecurityFrameworkPanelD3`, `ArtexGapAnalysisOverlayD3`)**: D3.js radar visualization and full-screen Gap-Analysis overlay that computes real-time **Coverage Deltas** by auditing live firewall rules and EDR `preventionPolicy` flags against required ARTEX control primitives, complete with a **Coverage Delta Drill-Down Drawer** triggered by clicking any radar node to inspect missing firewall rules, EDR policies, and system settings.
- **ARTEX Operational Topology Map (`ArtexOperationalTopologyMapD3`)**: D3.js node-to-node control coverage graph across Perimeter Ingress, Core & Segmentation, EDR Workload Hosts, and Sovereign HSM/ZTNA Trust tiers—flagging `Gap` nodes in red and `Full Coverage` nodes in emerald, with immediate hover mitigation playbook suggestions.

### Post-Quantum Cryptography, QKD, Thales Luna HSM 7 & RPKI Security
- **Hybrid PQC + Quantum Key Distribution (QKD)**: Implements **NIST FIPS 203 (ML-KEM-1024)**, **FIPS 204 (ML-DSA-87)**, **FIPS 205 (SLH-DSA)**, and **ETSI GS QKD 014** optical KME key-mixing across the landing page, architecture blueprints, and PQC Readiness Scorecard.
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

### Central Bank, Banking, Insurance, Financial Institutions & Global MNC Resilience Suite
- **6-Sector Institutional Operations Command (`CentralBankOpsCommandView`)**: Scoped operational controls across **Central Banks & FMIs** (ECB TARGET2/T2S, Fedwire, RBI RTGS, Wholesale CBDC), **Tier-1 & Commercial Banks** (SWIFT CSP, DORA, Basel III, NYDFS), **Insurance & Reinsurance Carriers** (Solvency II, EIOPA, NAIC, IFRS 17), **Asset Managers / CCPs / Payment Processors** (SEC Reg SCI 2h RTO, MiFID II RTS 25, FIX/Margining), and **Multinational Corporations (MNCs)** (SAP S/4HANA Global Treasury, 40+ subsidiary VRF isolation, SEC Form 8-K).
- **DORA Art. 28–30 Third-Party ICT Concentration Risk & Register of Information (`ThirdPartyIctConcentrationPanel`)**: Tracks Critical & Important Functions (CIFs), LEI identifiers, fourth-party subcontractor chains, `>=35%` SPOF concentration alerts, live **72-hour sovereign failover exit drills**, custom provider onboarding, and SHA-256 sealed **ESA DORA RoI JSON** exports.
- **Cross-Border Data Residency & Sanctions Firewall Guard (`CrossBorderResidencySanctionsPanel`)**: Pre-flight transfer evaluator across **EU GDPR/Schrems II, India RBI Data Localization/DPDP, Switzerland FINMA Art. 47, China PIPL, US NYDFS/SEC, UK PRA, Singapore MAS, and OFAC/EU/UN Sanctions**, synthesizing OpenBSD PF / nftables directives and pushing one-click geo-egress blocks to the Global Deny List.
- **Cross-Sector Cyber Resilience Stress Testing & Systemic Contagion Simulator (`CrossSectorStressTestPanel`)**: Interactive disruption drills across all 5 institutional sectors measuring achieved RTO vs. statutory Maximum Tolerable Downtime (MTD), financial/solvency loss avoided ($M), contagion nodes shielded, and SHA-256 signed supervisory attestations.
- **Four-Eyes Policy Diff/Rollback, Global Deny-List, War Room & Settlement-Aware Escalation (`src/components/banking/*`)**: Cryptographically signed firewall snapshots, `<850ms` global deny-list fan-out, live DORA/ECB/RBI statutory countdown timers, 10-framework recurring compliance evidence scheduler, and settlement-window quiet-hour overrides.

### 15,000+ Hyperscale Fleet 20-Flow Matrix & Interactive D3.js Firewall Card Telemetry
- **20-Flow Verified Matrix of Flows for 15,000+ Firewalls (`SecuritySolutionsFlowMatrix`, `MatrixOfFlowsComplianceVerifier`)**: Binds 20 architectural flows (including 15,000+ Fleet Control-Plane Sync across 32 shards, Multi-Tenant VRF/VXLAN EVPN Anti-Leak `VRF-1010..6060`, Sub-Second Global Deny-List Fan-Out, Central Bank Clearing Rails, Insurance Solvency II Claims Guard, and MNC Global Treasury/ERP Conduit) directly to deterministic 15,000+ fleet telemetry with `0` cross-tenant leaks, interactive Tenant VRF scoping, per-row node coverage & shard fan-out SLAs, and 7-framework compliance verification with Advisories-Only filtering.
- **Interactive D3.js Firewall Card Telemetry & Direct Quarantine (`FirewallRuleHitTrendD3`, `FirewallPolicyRowMiniTrendD3`, `FirewallZoneMicrosegPanel`, `firewallPolicyAuditExport.ts`)**: Synchronized dual-axis D3.js crosshairs and exact hit-count coordinate readouts across card trends and per-row mini-trends, dynamic `1h / 6h / 12h / 24h` time-window toggles, toggleable 24-hour volumetric anomaly threshold lines, glowing anomaly peak pulses, header quick-filter IP/CIDR inputs, one-click per-row source IP quarantine into the Global Deny List, and SHA-256 + ECDSA-P256 signed JSON ruleset & volumetric log audit exports.

### Threat Intelligence, Hyperscale 1 GW Waterless EPC & Sovereign Cloud Governance
- **Automated ASN & BGP Routing Origin Lookup (`ThreatIntelAsnLookupTool`)**: Automatically sweeps active ThreatIntelFeed IPv4/CIDR indicators to resolve origin ASNs, RPKI ROA validity, DFZ visibility, and upstream Tier-1 transit carriers, with interactive AS-Path SVG graphing, batch JSON export, and Firestore history sync.
- **Warranty-Safe Structured SIEM JSON Compliance Export (`ThreatIntelFeed`)**: Dedicated SIEM JSON compliance exporter supporting **Elastic ECS 8.11**, **Splunk HEC JSON**, **Microsoft Sentinel ASIM**, and **IBM QRadar LEEF-JSON**—embedding SHA-256 payload digests, automated BGP carrier telemetry, and a `ZERO_VOID_COMPLIANT` OEM warranty ingestion envelope.
- **Legacy (Under Active OEM Warranty) & Next-Gen Integration Guide (`LegacyNextGenWarrantyIntegrationGuide`)**: Interactive Knowledge Hub runbook and Markdown engineering guide detailing zero-void integration rules for OEM-warranted legacy platforms (Cisco, Fortinet, Juniper, Check Point, IBM z/OS, legacy Windows/AD, OT/SCADA PLCs, Thales HSM) alongside next-gen eBPF, NSX-T, PQC ZTNA, and SIEM pipelines.
- **Cyber Assurance & Cyber Insurance Underwriting Hub (`CyberInsuranceAssuranceHub`)**: Live Continuous Control Monitoring (CCM) readiness auditor across the 7 mandatory underwriting controls, comparative carrier dossier for **Chubb, Beazley, AXA XL, Coalition, Travelers, and Munich Re**, 6-framework assurance convergence (**NIST CSF 2.0, ISO 27001, SOC 2 Type II, Cyber Essentials Plus, DORA, NIS2**), **Lloyd’s LMA5567/LMA5569** cyber-war exclusion defense, interactive premium estimator, and SHA-256 sealed broker binder export.
- **Full-Circle EPC (360°) & 1 GW Waterless Hyperscale AI Data Center Hub (`FullCircleEpcHub`, `GreenDataCenterDashboard`)**: Interactive 8-phase closed-loop circular SVG lifecycle wheel (Feasibility → HLD/LLD Engineering → SBOM Procurement → Construction/FAT → Commissioning/SAT/TLPT → 24/7 O&M/XDR → Continuous Assurance/Insurance → NIST SP 800-88 Circular Refresh back to Phase 1), 1 GW zero-water air-cooled/closed-loop cooling blueprints, sovereign hybrid cloud interconnects (**Oracle OCI, Microsoft Azure, Google Cloud, 3DS OUTSCALE, OVHcloud**), FIDIC payment/cyber-covenant schedule, and SHA-256 sealed EPC dossier exports.
- **ANSSI Certified & Atempo Sovereign Backup & Clean-Room Restore (`AnssiBackupRestorePanel`)**: Interactive ANSSI 3-2-1-1-0 non-AD-joined topology SVG, **Atempo suite (Tina · Miria · Lina)** telemetry connectors, automated 5-point recovery point validation sweeps, **SecNumCloud 3.2** (3DS OUTSCALE, Cloud Temple, OVHcloud) Compliance-Mode WORM vaults, **Eviden Trustway Proteccio / Thales HSM 7 & Prim’X CSPN** encryption, isolated Clean-Room AD Tier-0 Forest Recovery drill simulator, and tamper-evident SHA-256 hash-chained verification ledger export.
- **ECMP, IS-IS, OSPF & 26 Router Protocols Engineering Hub (`RoutingProtocolsEcmpHub`)**: Interactive catalog of **26 standardized routing and IEEE 802 fabric protocols** (IS-IS, OSPFv2/v3, OpenFabric, EIGRP, RIFT, Babel, RIPv2/ng, OLSRv2, BGP-4, MP-BGP/EVPN, FlowSpec, LISP, SR-MPLS, SRv6, LDP, RSVP-TE, BFD, VRRPv3/CARP, PIM-SM/SSM, BGP-LS, PCEP, IEEE 802.1aq SPB, TRILL, 802.1Q/MSTP, 802.1AX LACP, 802.1AE MACsec), 5-tuple ECMP/HRW/DLB hash & polarization simulator, IS-IS NSAP/NET Builder, SR-MPLS TI-LFA (<50ms) SVG failover diagram, OSPF Reference Bandwidth Cost Calculator (`100M`–`1Tbps`), OSPF 7-State Machine & LSA 1–11 matrix, MANRS/RFC 7454 security audit, and a **25-term Technical Glossary** with verified **IEEE DOIs, IETF RFC DOIs, and textbook ISBN-13s**.
- **Executive Marketing Showcase & 10-Slide Boardroom Presentation Deck (`ExecutivePresentationDeck`)**: Fullscreen widescreen 10-slide presentation suite launched from the landing page or TopNav with keyboard controls, speaker notes, slide overview grid, projector light/dark mode, live module jump links, and offline 16:9 PDF export.

For Central Bank, Commercial Bank, Insurance/Reinsurance, CCP, and Global MNC operational resilience controls, see [`docs/FINANCIAL_MNC_RESILIENCE_SPEC.md`](docs/FINANCIAL_MNC_RESILIENCE_SPEC.md). For full defensive control mapping and Coverage Delta architecture details, see [`docs/ARTEX_ARCHITECTURE_GUIDE.md`](docs/ARTEX_ARCHITECTURE_GUIDE.md). For VXLAN/GENEVE bit-level wire layouts, TLV negotiation rules, and the complete IETF RFC & IEEE standards matrix, see [`docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md`](docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md). For integrating legacy systems under active OEM warranty with next-generation technologies and SIEM ingestion pipelines, see [`docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md`](docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md). For the full 5-tier High-Level Design (HLD), Low-Level Design (LLD) VLAN/VNI/port/crypto tables, and traceability matrix, see [`docs/HLD_AND_LLD_ARCHITECTURE_SPEC.md`](docs/HLD_AND_LLD_ARCHITECTURE_SPEC.md). For cyber insurance carrier research, underwriting control requirements, and CCM assurance framework mapping, see [`docs/CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md`](docs/CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md). For the 8-phase closed-loop turnkey EPC delivery specification and FIDIC cyber-covenant schedule, see [`docs/FULL_CIRCLE_EPC_DELIVERY_SPEC.md`](docs/FULL_CIRCLE_EPC_DELIVERY_SPEC.md). For ANSSI 3-2-1-1-0, Atempo (Tina/Miria/Lina), SecNumCloud 3.2, CSPN, and Clean-Room AD Forest Recovery architecture, see [`docs/ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md`](docs/ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md). For the complete 26-protocol ECMP/WCMP/DLB, IS-IS, OSPF, and IEEE/DOI/ISBN technical glossary research guide, see [`docs/ROUTING_PROTOCOLS_ECMP_ISIS_RESEARCH.md`](docs/ROUTING_PROTOCOLS_ECMP_ISIS_RESEARCH.md).

---

## Firewall & Sensor Deployment Guide

All perimeter and workload firewalled nodes feed telemetry into AegisCore XDR over **mTLS + WireGuard PQC (ML-KEM-1024)** and receive deterministic block directives synthesized by the **AI Agent Threat-Hunting Rule Engine** and **Black Ops Defensive HUD**.

```text
  +--------------------+    +--------------------+    +---------------------+    +------------------------+
  | OpenBSD 7.6+ PF    |    | FreeBSD 14.x IPFW  |    | Linux 6.6+ eBPF/nft |    | Commercial NGFWs       |
  | - /etc/pf.conf     |    | - /etc/ipfw.rules  |    | - /etc/nftables.conf|    | - PAN-OS EDL / API     |
  | - pfctl tables     |    | - ipfw table 99    |    | - XDP BPF drop map  |    | - FortiOS Threat Feed  |
  | - pflog0 -> syslog |    | - ipfw0 / ng_netfl |    | - Tetragon / Cilium |    | - Cisco FMC / NSX-T    |
  +---------+----------+    +---------+----------+    +----------+----------+    +-----------+------------+
            |                         |                          |                           |
            +-------------------------+--------------------------+---------------------------+
                                      | Syslog TLS / IPFIX / REST / eBPF RingBuf
                                      v
                      +-----------------------------------------------+
                      |   AegisCore XDR Ingestion & AI Hunt Engine    |
                      |   - Evaluates multi-OS rules & Sigma deltas   |
                      |   - Pushes signed containment directives      |
                      +-----------------------------------------------+
```

---

### 1. OpenBSD PF (CARP + `pfsync` + Native MPLS `ldpd`/`mpe0` + Dynamic Tables)

AegisCore orchestrates OpenBSD edge gateways using persistent PF tables (`<aegis_hunt_drop>`, `<bruteforce>`, `<blackops_silent_drop>`) with **EMCON silent-drop** (`set block-policy drop`), active/standby (or `carpnodes` active/active) **CARP + `pfsync`** failover, and native kernel **MPLS label switching** (`mpe(4)`, `mpw(4)`, `ldpd(8)`, and `rdomain` VRF isolation).

#### Step 1.1 — Enable Packet Forwarding, CARP Preemption & MPLS Forwarding (`/etc/sysctl.conf`)
```bash
# /etc/sysctl.conf
net.inet.ip.forwarding=1
net.inet6.ip6.forwarding=1
net.inet.ip.mforwarding=1        # Enable native OpenBSD kernel MPLS forwarding
net.mpls.ttl=255
net.inet.carp.allow=1
net.inet.carp.preempt=1          # Fail over all CARP groups atomically if any interface drops
net.inet.carp.log=2

# Apply sysctl live
sysctl net.inet.ip.forwarding=1 net.inet.ip.mforwarding=1 net.inet.carp.preempt=1

# Enable PF, pflogd, OpenBGPd, and native MPLS LDP daemon
rcctl enable pf pflogd bgpd ldpd
```

#### Step 1.2 — Configure CARP VIPs, Dedicated `pfsync` Link & MPLS PE (`mpe0` / `ldpd`)
```bash
# /etc/hostname.carp0 (Primary node: advskew 0; Standby node: advskew 100)
inet 198.51.100.1 255.255.255.0 198.51.100.255 vhid 1 carpdev ix0 advskew 0 pass "REDACTED_CARP_HMAC_SECRET"

# /etc/hostname.pfsync0 (Dedicated VLAN 4090 crossover sync link, protected by IPsec ESP)
up syncdev ix2 syncpeer 172.31.254.2

# /etc/hostname.ix3 (MPLS core-facing interface carrying EtherType 0x8847)
inet 10.250.10.1 255.255.255.252 mpls up

# /etc/hostname.mpe0 (MPLS PE L3VPN interface bound to isolated tenant rdomain 10)
rdomain 10
mplslabel 10042
inet 10.40.10.1 255.255.255.0
up
```

```conf
# /etc/ldpd.conf — Native OpenBSD MPLS Label Distribution Protocol (RFC 5036)
router-id 10.255.0.1

address-family ipv4 {
  interface ix3
  transport-address 10.255.0.1
}
```

#### Step 1.3 — Configure Hardened `/etc/pf.conf` (CARP, `pfsync`, MPLS & Dynamic Tables)
```pf
# /etc/pf.conf — AegisCore XDR Perimeter, CARP HA & MPLS Profile
ext_if  = "ix0"
int_if  = "ix1"
sync_if = "ix2"
mpls_if = "ix3"

# EMCON Silent-Drop: Zero TCP-RST / ICMP reflection to hostile scanners
set block-policy drop
set skip on lo0
set state-defaults pflow

# Dynamic AegisCore SOAR & AI Threat-Hunting Tables
table <aegis_hunt_drop> persist file "/etc/pf.tables/aegis_hunt_drop.txt"
table <bruteforce> persist
table <blackops_silent_drop> persist

# Scrub & normalize ingress traffic
match in all scrub (no-df random-id max-mss 1440)

# Allow CARP (IP Proto 112) & pfsync (IP Proto 240) strictly on authorized links
pass quick on $sync_if proto pfsync keep state (no-sync)
pass quick on { $ext_if $int_if } proto carp keep state (no-sync)

# Allow authenticated LDP (TCP/UDP 646) strictly on trusted MPLS core interface
pass quick on $mpls_if proto { tcp udp } port 646 keep state (no-sync)

# Fail-closed default deny
block log all

# Immediate silent drop for AegisCore quarantined & AI-hunted sources
block drop in quick on $ext_if from { <aegis_hunt_drop>, <bruteforce>, <blackops_silent_drop> } to any
block drop out quick on $ext_if from any to { <aegis_hunt_drop>, <blackops_silent_drop> }

# Adaptive SSH bastion rate-limit feeding <bruteforce>
pass in on $ext_if proto tcp to (carp0) port 22 \
    keep state (max-src-conn 15, max-src-conn-rate 5/30, overload <bruteforce> flush global)

# Outbound stateful permit + mTLS telemetry to AegisCore collector
pass out on $ext_if proto { tcp udp icmp } modulate state
```

#### Step 1.4 — Validate, Load & Verify CARP + MPLS + Dynamic Containment
```bash
# Prepare table directory & validate syntax before loading
mkdir -p /etc/pf.tables && touch /etc/pf.tables/aegis_hunt_drop.txt
pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf
rcctl start ldpd bgpd

# Verify CARP master/backup election & MPLS label forwarding table (LFIB)
ifconfig carp0
ldpctl show fib
route -T 10 show -mpls

# Dynamic runtime quarantine (synthesized by AegisCore AI Hunt Engine)
pfctl -t aegis_hunt_drop -T add 185.220.101.45

# Expire entries older than 24 hours via cron
pfctl -t aegis_hunt_drop -T expire 86400

# Stream pflog0 to AegisCore SIEM/XDR collector
tcpdump -n -e -ttt -l -i pflog0 | logger -t pflog -p local0.info
```

---

### 2. FreeBSD IPFW & Dummynet (CARP HA + MPLS `ng_mpls`/FRR + Table Enforcement)

FreeBSD gateways combine **IPFW stateful filtering**, **CARP virtual IP failover**, **table 99** dynamic O(log n) radix-tree drops, **dummynet** traffic shaping, and **Netgraph `ng_mpls` + FRRouting `ldpd`/SR-MPLS** for carrier-grade L3VPN/VNET segmentation.

#### Step 2.1 — Enable IPFW, Dummynet, CARP & MPLS Modules (`/etc/rc.conf` & `/etc/sysctl.conf`)
```bash
sysrc firewall_enable="YES"
sysrc firewall_script="/etc/ipfw.rules"
sysrc firewall_logging="YES"
sysrc dummynet_enable="YES"
sysrc gateway_enable="YES"
sysrc frr_enable="YES"

# FreeBSD CARP VIP on ixl0 (Primary: advskew 0; Standby: advskew 100)
sysrc ifconfig_ixl0_alias0="inet vhid 1 advskew 0 pass REDACTED_CARP_SECRET alias 198.51.100.1/24"

# Load kernel modules immediately (IPFW, Dummynet, CARP & Netgraph MPLS)
kldload ipfw dummynet carp ng_mpls
sysctl net.inet.carp.allow=1 net.inet.carp.preempt=1
```

#### Step 2.2 — Deploy `/etc/ipfw.rules` (CARP Permit, MPLS Boundary Guard & Dummynet)
```sh
#!/bin/sh
# /etc/ipfw.rules — AegisCore XDR FreeBSD Perimeter, CARP HA & MPLS Profile
cmd="ipfw -q add"
ext_if="ixl0"
mpls_if="ixl1"

ipfw -q -f flush

# Create AegisCore dynamic deny & rate-limit tables
ipfw -q table 99 create type addr   # AI Hunt Engine drop table
ipfw -q table 98 create type addr   # Dummynet SYN/DDoS throttle table

# Dummynet pipe (5 Mbps cap for suspicious burst ASNs)
ipfw pipe 10 config bw 5Mbit/s queue 40 gred 0.002/10/30/0.1

# Loopback & anti-spoofing
$cmd 00010 allow all from any to any via lo0
$cmd 00020 deny ip from any to 127.0.0.0/8
$cmd 00030 deny ip from 127.0.0.0/8 to any

# Permit CARP (IP Proto 112) for sub-second HA VIP election & LDP (646) on MPLS core link
$cmd 00035 allow carp from any to any via $ext_if
$cmd 00038 allow tcp from any to any 646 via $mpls_if
$cmd 00039 allow udp from any to any 646 via $mpls_if

# Immediate AegisCore AI Hunt Engine table drop (logged to security.info)
$cmd 00050 deny log ip from "table(99)" to any in via $ext_if
$cmd 00055 deny log ip from any to "table(99)" out via $ext_if

# Throttle suspicious burst sources via Dummynet pipe 10
$cmd 00060 pipe 10 ip from "table(98)" to any in via $ext_if

# Stateful inspection
$cmd 00100 check-state :default
$cmd 00200 allow tcp from any to me 443 in via $ext_if setup limit src-addr 40
$cmd 00300 allow ip from me to any out via $ext_if keep-state :default

# Fail-closed catch-all
$cmd 65500 deny log all from any to any
```

#### Step 2.3 — Activate, Verify CARP & Operate Dynamic Tables
```bash
chmod 700 /etc/ipfw.rules
service ipfw start

# Inspect CARP VHID state (MASTER / BACKUP) & FRR MPLS label table
ifconfig ixl0 | grep carp
vtysh -c "show mpls table"

# Dynamic containment command synthesized by AegisCore
ipfw table 99 add 185.220.101.45 1

# Inspect live drop counters & table entries
ipfw table 99 list
ipfw -a list 50
```

---

### 3. Linux eBPF / XDP & `nftables` (MPLS Kernel Forwarding, XDP `0x8847` Filter & VRRP/UCARP HA)

Linux 6.6+ edge routers and Kubernetes/bare-metal workload nodes pair **nftables** (with native timeout sets), **kernel MPLS / SR-MPLS label forwarding (`mpls_router`, `mpls_iptunnel`)**, **VRRP/`ucarp` + `conntrackd`** HA parity with BSD CARP/`pfsync`, and **eBPF/XDP + Cilium Tetragon** for wire-speed packet drops (including untrusted-edge MPLS EtherType `0x8847` anti-spoofing) and fileless kernel syscall detection.

#### Step 3.1 — Kernel Hardening, MPLS Forwarding & `nftables` Base Policy (`/etc/nftables.conf`)
```bash
# Install nftables, eBPF tooling, FRRouting (SR-MPLS/LDP) & HA daemons (Debian/Ubuntu)
sudo apt-get update && sudo apt-get install -y nftables bpftool iproute2 frr keepalived conntrackd

# Load Linux MPLS kernel data-plane modules
sudo modprobe mpls_router mpls_iptunnel
printf "mpls_router\nmpls_iptunnel\n" | sudo tee /etc/modules-load.d/aegiscore-mpls.conf

# Enable IP forwarding, MPLS label space (1M labels) & hardened BPF JIT
cat <<'EOF' | sudo tee /etc/sysctl.d/99-aegiscore-net.conf
net.ipv4.ip_forward = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.core.bpf_jit_enable = 1
net.core.bpf_jit_harden = 2
net.mpls.platform_labels = 1048575
net.mpls.conf.eth1.input = 1
net.mpls.conf.lo.input = 1
EOF
sudo sysctl --system

# Example SR-MPLS / MPLS label push route on trusted core link (eth1)
sudo ip route replace 10.40.20.0/24 encap mpls 16002/20042 via 10.250.10.2 dev eth1
```

```nft
#!/usr/sbin/nft -f
# /etc/nftables.conf — AegisCore XDR Linux Perimeter & Dynamic Hunt Sets
flush ruleset

table inet aegiscore_filter {
  set hunt_drop {
    type ipv4_addr
    flags interval, timeout
    timeout 24h
  }

  set asn_geofence_drop {
    type ipv4_addr
    flags interval
  }

  chain input {
    type filter hook input priority 0; policy drop;

    iif "lo" accept
    ct state invalid drop
    ct state established,related accept

    # Drop externally injected MPLS frames (EtherType 0x8847/0x8848) on untrusted WAN edge
    iifname "eth0" meta protocol { mpls-uc, mpls-mc } counter log prefix "AEGIS_MPLS_SPOOF_DROP: " drop

    # Permit VRRP / UCARP HA failover (IP Proto 112) & conntrackd state sync on dedicated link
    iifname "eth2" ip protocol 112 accept

    # Immediate AegisCore AI Hunt Engine & ASN Geofence drop
    ip saddr @hunt_drop counter log prefix "AEGIS_HUNT_DROP: " drop
    ip saddr @asn_geofence_drop counter drop

    # Management SSH & HTTPS with burst rate limits
    tcp dport 22 ct state new limit rate 5/minute accept
    tcp dport 443 ct state new accept
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "eth0" meta protocol { mpls-uc, mpls-mc } counter drop
    ct state established,related accept
    ip saddr @hunt_drop counter drop
    ip daddr @hunt_drop counter drop
  }

  chain output {
    type filter hook output priority 0; policy accept;
    ip daddr @hunt_drop counter log prefix "AEGIS_C2_EGRESS_DROP: " drop
  }
}
```

#### Step 3.2 — Activate `nftables` & Runtime Containment
```bash
sudo nft -c -f /etc/nftables.conf
sudo systemctl enable --now nftables

# Dynamic 24-hour containment synthesized by AegisCore AI Hunt Engine
sudo nft add element inet aegiscore_filter hunt_drop { 185.220.101.45 timeout 24h }
sudo nft list set inet aegiscore_filter hunt_drop
```

#### Step 3.3 — Deploy Cilium Tetragon eBPF Runtime Sensor (Fileless Kernel & EDR Telemetry)
```bash
# Install Cilium Tetragon via Helm on Kubernetes or bare-metal systemd daemon
helm repo add cilium https://helm.cilium.io && helm repo update
helm install tetragon cilium/tetragon -n kube-system \
  --set tetragon.exportFilename="/var/run/cilium/tetragon/tetragon.log" \
  --set tetragon.enableProcessCred=true \
  --set tetragon.enableProcessNs=true

# Verify live eBPF syscall telemetry (memfd_create, ptrace, execve)
kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact
```

---

### 4. Commercial Firewalls (Zero-Void OEM Warranty, HA & MPLS PE-CE Integration)

AegisCore integrates with commercial NGFW appliances strictly through **vendor-supported APIs, External Dynamic Lists (EDLs), MPLS L3VPN PE-CE VRF peering, native HA active/passive clusters, and read-only Syslog/CEF/IPFIX telemetry**—preserving **100% OEM hardware and software warranty compliance** (never modifying appliance OS filesystems or running unsupported agents).

| Vendor / Platform | Enforcement Mechanism | HA & MPLS / VRF Peering | Telemetry Feed to AegisCore | Zero-Void Warranty Method |
| :--- | :--- | :--- | :--- | :--- |
| **Palo Alto PAN-OS / Panorama** | External Dynamic List (EDL) + XML/REST API Address Group | HA1/HA2 Active-Passive + Multi-VR MPLS PE-CE BGP | Syslog over TLS (CEF/LEEF) | Official EDL polling & PAN-OS REST API |
| **Fortinet FortiGate (FortiOS)** | External Threat Feed Connector + FortiOS REST API | FGCP Active-Passive HA + MPLS/BGP VPNv4 VRF | Syslog TLS / FortiAnalyzer Webhook | Native Security Fabric Connector |
| **Cisco Secure Firewall (FTD/FMC)** | FMC REST API Dynamic Network Object Group | FTD HA Failover + VRF-Aware MPLS Core Peering | eStreamer / Syslog TLS (RFC 5424) | Cisco FMC v7+ REST API (`api/fmc_config`) |
| **Stormshield SNS / SMC** | SMC REST API Blocklist Group | Native Active/Passive HA + Tagged MPLS PE Uplinks | Syslog TLS (WELF / CEF) | Official Stormshield SMC API |
| **VMware NSX-T 4.2 (DFW + ATP)** | NSX Policy API (`policy/api/v1`) Group & DFW Rule | Tier-0 Active-Active ECMP + EVPN / MPLS L3VPN Uplink | IPFIX + NSX Intelligence / Syslog | Native NSX-T Policy API |

#### 4.1 — Palo Alto Networks PAN-OS (EDL + CLI/API Block Directive)
```bash
# PAN-OS CLI / Panorama — Subscribe to AegisCore Dynamic Blocklist EDL
configure
set shared external-list aegis-hunt-edl type ip url https://aegiscore.internal/api/edl/hunt-drop.txt
set shared external-list aegis-hunt-edl type ip recurring five-minute
set rulebase security rules aegis-soar-block from untrust to any source aegis-hunt-edl application any service any action deny log-end yes

# Or direct static address-group injection (synthesized by AegisCore):
set address-group aegis-hunt-hr-mos-001 static [ 185.220.101.45/32 ]
commit
```

#### 4.2 — Fortinet FortiGate (FortiOS External Threat Feed + REST API)
```bash
# FortiOS CLI — Configure AegisCore External IP Threat Feed (5-min refresh)
config system external-resource
  edit "aegis-hunt-drop"
    set type address
    set resource "https://aegiscore.internal/api/edl/hunt-drop.txt"
    set refresh-rate 5
  next
end

config firewall policy
  edit 100
    set name "AegisCore-SOAR-Deny"
    set srcintf "wan1"
    set dstintf "any"
    set srcaddr "aegis-hunt-drop"
    set dstaddr "all"
    set action deny
    set schedule "always"
    set service "ALL"
    set logtraffic all
  next
end
```

#### 4.3 — Cisco Secure Firewall (FMC REST API Dynamic Object Sync)
```bash
# Push quarantined host to Cisco FMC Dynamic Object via official REST API
curl -k -X POST "https://${FMC_HOST}/api/fmc_config/v1/domain/${DOMAIN_UUID}/object/dynamicobjects/${DYN_OBJ_ID}/mappings" \
  -H "X-auth-access-token: ${FMC_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"add":[{"mappings":["185.220.101.45/32"]}]}'
```

#### 4.4 — VMware NSX-T 4.2 Distributed Firewall (Policy API)
```bash
# Patch an NSX-T quarantine security group via official Policy API
curl -X PATCH "https://${NSX_MGR}/policy/api/v1/infra/domains/default/groups/aegis-hunt-quarantine" \
  -H "Authorization: Bearer ${NSX_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "display_name": "aegis-hunt-quarantine",
    "expression": [{"resource_type": "IPAddressExpression", "ip_addresses": ["185.220.101.45"]}]
  }'
```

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

## Developer Setup & Local Quickstart

### 1. System Prerequisites

| Dependency | Minimum Version | Purpose |
| :--- | :--- | :--- |
| **Node.js** | `20.x` LTS (or `22.x`) | Express backend (`server.ts`), Vite 8 bundler, TypeScript 7 |
| **npm** | `10.x` | Dependency installation & workspace scripts |
| **Docker** *(optional)* | `24+` | Instant local PostgreSQL 16 container (`make db-docker-up`) |
| **PostgreSQL CLI (`psql`)** *(optional)* | `16+` | Direct SQL schema initialization (`sql/schema.sql`) & backups |
| **Firebase CLI** *(optional)* | `13+` | Deploying `firestore.rules` to your own Firebase project |

### 2. Clone & Install Dependencies

```bash
git clone https://github.com/<your-org>/aegiscore-xdr.git
cd aegiscore-xdr

# Install all runtime and dev dependencies
npm install
# or: make install
```

### 3. Configure Environment Variables (`.env`)

Copy `.env.example` to `.env` and set only the server-side secrets you need (never commit `.env` and never prefix private secrets with `VITE_`):

```bash
cp .env.example .env
```

```env
# --- Core AI & Platform ---
GEMINI_API_KEY="your_gemini_api_key"
VITE_GOOGLE_MAPS_API_KEY=""

# --- PostgreSQL 16 (Local Docker, Cloud SQL Auth Proxy, or Scaleway) ---
SQL_HOST=localhost
SQL_PORT=5432
SQL_DB_NAME=aegiscore_xdr
SQL_USER=aegis_app
SQL_PASSWORD=change_me_app_pw
SQL_ADMIN_USER=postgres
SQL_ADMIN_PASSWORD=aegiscore_local_dev

# --- Optional Server-Side SIEM & Threat Intel Connectors ---
SPLUNK_HEC_TOKEN=
QRADAR_SEC_TOKEN=
ELASTIC_SIEM_API_KEY=
MISP_BASE_URL=
MISP_API_KEY=
OTX_API_KEY=

# --- Optional Server-Side Sovereign OIDC (Keycloak / Authentik / GitHub) ---
OIDC_CLIENT_ID=
OIDC_CLIENT_SECRET=
OIDC_PROVIDER_AUTH_URL=
OIDC_TOKEN_URL=
OIDC_USERINFO_URL=
```

### 4. Initialize Local PostgreSQL 16 *(Optional)*

```bash
# Option A: Single PostgreSQL 16 Alpine container
make db-docker-up

# Option B: Full tuned Docker Compose forensic stack
make db-compose-up

# Apply SQL DDL schema & seed baseline assets (or push via Drizzle Kit)
make db-sql-init
make db-seed
# or: make db-drizzle-push
```

### 5. Run, Lint, Test Rules & Build

```bash
# Start unified Express API + Vite dev server on http://localhost:3000
npm run dev
# or: make dev

# Verify live API health & GraphQL Schema SDL
curl -fsS http://localhost:3000/api/health
make graphql-sdl

# Validate Firestore security rules (must report 0 errors)
make lint-rules

# Type-check full TypeScript project (tsc --noEmit)
npm run lint
# or: make lint

# Build optimized production bundle to ./dist
npm run build
# or: make build

# Start production server (serves Express APIs + compiled ./dist SPA)
npm run start
```

### 6. Developer `Makefile` Reference

| Target | Command | Description |
| :--- | :--- | :--- |
| `make install` | `npm install` | Install all npm dependencies |
| `make dev` | `npm run dev` | Start unified Express + Vite dev server on port `3000` |
| `make lint` | `tsc --noEmit` | Run strict TypeScript validation |
| `make lint-rules` | `npx eslint firestore.rules` | Audit Firestore Security Rules with Firebase ESLint plugin |
| `make build` | `vite build` | Build production SPA bundle into `dist/` |
| `make db-docker-up` | `docker run ... postgres:16-alpine` | Boot local PostgreSQL 16 container on port `5432` |
| `make db-sql-init` | `psql ... -f sql/schema.sql` | Apply relational forensic DDL schema |
| `make db-drizzle-push` | `drizzle-kit push` | Synchronize Drizzle ORM schema (`src/db/schema.ts`) |
| `make db-backup` | `pg_dump -Fc ...` | Export compressed database archive to `backups/` |
| `make graphql-sdl` | `curl /api/graphql/sdl` | Print live GraphQL SDL from running server |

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
│   ├── FINANCIAL_MNC_RESILIENCE_SPEC.md                  # Central Banks, Banks, Insurance, CCPs & MNCs resilience + 20-flow 15k+ matrix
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
    │   ├── centralBankOpsData.ts             # 6-sector institutional policy diff, war room, evidence & escalation models
    │   ├── enterpriseFinancialResilienceData.ts # DORA RoI ICT concentration, cross-border residency & stress-test models
    │   ├── routingProtocolsData.ts           # 26 standardized routing & IEEE 802 protocols, ECMP/WCMP/DLB & MANRS controls
    │   └── routingGlossaryAndStandards.ts    # 25-term glossary, verified IEEE/RFC DOIs, textbook ISBN-13s & OSPF tables
    ├── db/                                   # Drizzle ORM schema, pg.Pool client & repository
    ├── utils/
    │   ├── artexDefenseFramework.ts          # ARTEX defensive control correlation & fleet alignment engine
    │   ├── firewallPolicyAuditExport.ts      # SHA-256 + ECDSA-P256 signed firewall ruleset & volumetric log exporter
    │   ├── firmwareIntegrity.ts              # Firmware SHA-256 & CycloneDX SBOM builder
    │   └── hyperscaleFirewallFleet.ts        # Deterministic 15,000+ multi-tenant, 6-region, 10-OS firewall fleet engine
    └── components/
        ├── banking/
        │   ├── ThirdPartyIctConcentrationPanel.tsx     # DORA Art. 28–30 RoI, 4th-party SPOF alerts & 72h exit drills
        │   ├── CrossBorderResidencySanctionsPanel.tsx  # GDPR/RBI/FINMA/PIPL/OFAC transfer evaluator & fleet egress blocker
        │   ├── CrossSectorStressTestPanel.tsx          # TIBER-EU / Solvency II / SEC Reg SCI / MNC ERP contagion simulator
        │   ├── PolicyDiffRollbackPanel.tsx             # Four-eyes signed firewall snapshot diff & instant rollback
        │   ├── GlobalDenyListManagerPanel.tsx          # Bulk IOC ingestion & sub-second 15,000+ fleet deny-list fan-out
        │   ├── IncidentWarRoomPanel.tsx                # Statutory 2h/4h/6h/72h reporting clocks & shift handoff briefs
        │   ├── ComplianceEvidenceSchedulerPanel.tsx    # 10-framework recurring supervisory evidence scheduler
        │   └── AlertRoutingEscalationPanel.tsx         # Settlement-window & SWIFT quiet-hour override escalation matrix
        ├── CentralBankOpsCommandView.tsx               # Unified Central Bank, Banking, Insurance, CCP & MNC Command Suite
        ├── SecuritySolutionsFlowMatrix.tsx             # 20-flow 15,000+ fleet Matrix of Flows, VRF anti-leak & QKD widget
        ├── MatrixOfFlowsComplianceVerifier.tsx         # 7-framework automated flow compliance engine & advisories filter
        ├── FirewallRuleHitTrendD3.tsx                  # Synchronized D3.js volumetric trend crosshairs & threshold toggles
        ├── FirewallPolicyRowMiniTrendD3.tsx            # Per-row interactive D3.js mini-trend sparklines & XY hover readout
        ├── SocActiveThreatFeedPanel.tsx                # Active Threat Feed with ARTEX Mapping & Mitigation tab
        ├── ArtexPlaybookRepository.tsx                 # SOAR ARTEX category filter & Automated Efficacy Score ranking
        ├── ArtexSecurityFrameworkPanelD3.tsx           # D3.js ARTEX defensive radar chart & gap inspector
        ├── ArtexGapAnalysisOverlayD3.tsx               # D3.js Coverage Delta matrix, radar & drill-down drawer
        ├── ArtexOperationalTopologyMapD3.tsx           # D3.js node-to-node ARTEX coverage map with hover playbooks
        ├── ThalesLunaHsmMatrixD3.tsx                   # D3.js European Luna HSM 7 HA, PED tamper & ML-KEM-1024 matrix
        ├── SbomDependencyVulnerabilityPath.tsx         # Recharts Sankey OSS-to-Hardware vulnerability path graph
        ├── HardwareInventoryLifecycleTracker.tsx       # Fleet hardware, HSM & EOL lifecycle tracker
        ├── RegionalRpkiTrustMatrixD3.tsx               # D3.js APAC/EMEA/AMER RPKI trust matrix & ASN drill-down
        ├── VxlanGeneveMultiTenancyGuide.tsx            # Multi-tenant overlay workbench (4-tier topologies & blueprints)
        ├── VxlanGeneveRfcDiagrams.tsx                  # 32-bit RFC 7348/8926 SVG headers, MTU & BUM replication breakdown
        ├── GeneveTlvNegotiationInspector.tsx           # Interactive RFC 8926 §3.5 Option-TLV peer negotiation inspector
        ├── OverlayRfcIeeeStandardsMatrix.tsx           # Filterable 26-spec IETF RFC & IEEE 802/1588 standards catalog
        ├── ArchitectureHldLldBlueprintPanel.tsx        # Interactive 5-tier HLD SVG, LLD network/daemon/crypto specs & traceability
        ├── AnssiBackupRestorePanel.tsx                 # ANSSI 3-2-1-1-0, Atempo telemetry connectors, validation & SHA-256 log
        ├── RoutingProtocolsEcmpHub.tsx                 # 26-protocol ECMP/WCMP/DLB, IS-IS, OSPF & IEEE/DOI/ISBN Glossary Hub
        ├── ExecutivePresentationDeck.tsx               # Fullscreen 10-slide boardroom presentation deck & widescreen PDF export
        ├── CyberInsuranceAssuranceHub.tsx              # Live CCM underwriting readiness, top 6 insurers, LMA5567 & broker binder
        ├── FullCircleEpcHub.tsx                        # Interactive 360° Full-Circle EPC wheel, stage gates, FIDIC & circular exports
        ├── LegacyNextGenWarrantyIntegrationGuide.tsx   # Interactive Legacy (Under Warranty) & Next-Gen SIEM integration hub
        ├── ThreatIntelAsnLookupTool.tsx                # Automated ASN/BGP routing origin & upstream carrier telemetry sweep
        ├── SystemArchitectureView.tsx                  # Multi-plane HLD/LLD, HA, PQC-ZTNA, eBPF & ARTEX blueprints
        └── TogafSocArchitectureMapPanel.tsx            # TOGAF / SABSA enterprise architecture governance map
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

