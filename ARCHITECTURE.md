# AegisCore XDR — System & Repository Architecture

This document provides a top-level architectural map of **AegisCore XDR & Unified Multi-OS Firewall Command Center** for engineers, architects, auditors, and GitHub contributors.

---

## High-Level System Topology

```mermaid
flowchart TB
    subgraph Client["React 19 + TypeScript + Vite SPA (Tailwind CSS v4)"]
        LP["Executive Landing Page & C-Suite Bankability"]
        SOC["SOC Operations · Threat Intel · Global ASN Map · SIEM Hub"]
        ARCH["HLD / LLD Blueprints · Full-Circle EPC (360°) · VXLAN / GENEVE / EVPN"]
        DEF["15,000+ Multi-OS Firewalls · 20-Flow Matrix · EDR/XDR · ZTNA/PAM · TLPT"]
        GOV["Central Banks, Banks, Insurance & MNC Ops · DORA RoI · Residency · Legal Vault"]
    end

    subgraph Server["Unified Express Server (server.ts · Port 3000)"]
        API["REST & AI Proxy Routes (/api/*)"]
        GQL["Authenticated GraphQL API (/api/graphql · /api/graphql/sdl)"]
    end

    subgraph Persistence["Dual Sovereign Persistence Layer"]
        FS["Firebase Auth (Google Sign-In) & Firestore\n(Eight-Pillar firestore.rules)"]
        PG["PostgreSQL 16 + Drizzle ORM\n(ACID Forensic Ledger & PITR Checkpoints)"]
    end

    Client -->|HTTPS / Bearer ID Token| Server
    Client -->|Real-Time onSnapshot| FS
    Server -->|Drizzle ORM Parameterized Queries| PG
```

---

## Core Architectural Planes

| Plane | Primary Modules | Key Technical Capabilities |
| :--- | :--- | :--- |
| **1. Operations & Threat Intelligence** | `SocOverview`, `ThreatIntelFeed`, `ThreatIntelAsnLookupTool`, `SiemIntegrationHub`, `TelecomCarrierSecurityHub` | Automated ASN/BGP carrier telemetry sweeps, interactive world routing map, warranty-safe SIEM JSON compliance exports (ECS, Splunk HEC, Sentinel ASIM, QRadar LEEF), 5G SA carrier defense. |
| **2. Architecture, Overlay & Turnkey EPC** | `SystemArchitectureView`, `ArchitectureHldLldBlueprintPanel`, `FullCircleEpcHub`, `VxlanGeneveRfcDiagrams`, `GeneveTlvNegotiationInspector` | 5-tier HLD & LLD blueprints, 360° 8-phase closed-loop EPC lifecycle (FIDIC + NIST SP 800-88 circularity), RFC 7348 VXLAN / RFC 8926 GENEVE / EVPN overlay engineering. |
| **3. Perimeter, 15,000+ Fleet & Zero Trust** | `FirewallFleetView`, `SecuritySolutionsFlowMatrix`, `MatrixOfFlowsComplianceVerifier`, `EdrXdrTelemetryView`, `ZtnaManagementConsole`, `OtItPqcFileGateway` | 15,000+ multi-tenant firewall orchestration across 6 regions/32 shards/10 OS platforms, 20-flow verified Matrix of Flows with VRF anti-leak audit, synchronized D3.js volumetric crosshairs & one-click IP quarantine, signed JSON audit packages, ML-KEM-1024 PQC enclaves, and DORA TLPT emulation. |
| **4. Central Bank, Banking, Insurance & MNC Resilience** | `CentralBankOpsCommandView`, `ThirdPartyIctConcentrationPanel`, `CrossBorderResidencySanctionsPanel`, `CrossSectorStressTestPanel`, `CyberInsuranceAssuranceHub`, `DoraComplianceDashboard`, `Nis2RecyfGovernanceHub`, `LegalEvidenceVault` | Four-eyes policy diff/rollback, global deny-list fan-out, statutory war room clocks, DORA Art. 28–30 ICT Concentration Risk Register of Information (RoI), cross-border data residency & sanctions guard (GDPR, RBI, FINMA, PIPL, OFAC), cross-sector stress testing (TIBER-EU, Solvency II, SEC Reg SCI, MNC ERP), cyber insurance CCM, and Ed25519/SHA-256 judicial chain of custody. |
| **5. Supply Chain, Lifecycle & ESG** | `PhysicalHardwareAuditView`, `HardwareInventoryLifecycleTracker`, `PermissiveOssSbomCatalogView`, `GreenDataCenterDashboard` | CycloneDX/SPDX SBOM vulnerability paths, TPM 2.0 PCR0/7 attestation, OEM warranty tracking, PUE/carbon-aware green datacenter governance. |

---

## Detailed Engineering Specifications (`/docs`)

- **[Central Bank, Banking, Insurance, Financial Institutions & MNC Resilience Spec](docs/FINANCIAL_MNC_RESILIENCE_SPEC.md)** — Six-sector institutional controls (Central Banks, Tier-1 Banks, Insurers/Reinsurers, Asset Managers/CCPs, Global MNCs), DORA Art. 28 RoI ICT concentration risk, cross-border data residency/sanctions guard, stress testing, and 20-flow 15,000+ firewall matrix.
- **[ANSSI Certified & Atempo Sovereign Backup & Restore Guide](docs/ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md)** — ANSSI 3-2-1-1-0 non-AD-joined topology, Atempo (Tina/Miria/Lina), SecNumCloud 3.2 Compliance-Mode WORM, Eviden Trustway Proteccio / Prim'X CSPN, and Clean-Room AD Forest Recovery.
- **[ARTEX Defensive Architecture Guide](docs/ARTEX_ARCHITECTURE_GUIDE.md)** — Defensive control categories, Coverage Delta computation, and D3 operational topology.
- **[HLD & LLD Architecture Specification](docs/HLD_AND_LLD_ARCHITECTURE_SPEC.md)** — 5-tier High-Level Design, VLAN/VNI/port/daemon/crypto Low-Level Design, and traceability matrix.
- **[Full-Circle EPC (360°) Delivery Specification](docs/FULL_CIRCLE_EPC_DELIVERY_SPEC.md)** — 8-phase closed-loop EPC stages, FIDIC commercial milestones, turnkey blueprints, and circular decommissioning.
- **[Cyber Assurance & Insurance Underwriting Guide](docs/CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md)** — Market research on top enterprise insurers, 7 mandatory underwriting controls, 6 assurance frameworks, and LMA5567 mitigation.
- **[Legacy (Under OEM Warranty) & Next-Gen Integration Guide](docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md)** — Zero-void integration architecture for OEM-warranted infrastructure and SIEM pipelines.
- **[Overlay RFC & IEEE Standards Guide](docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md)** — VXLAN RFC 7348, GENEVE RFC 8926 Option-TLV negotiation, and 26 IETF/IEEE normative controls.
- **[PostgreSQL 16 & Drizzle Setup](docs/POSTGRESQL_SETUP.md)** — Local Docker, Scaleway Sovereign PostgreSQL, and Cloud SQL schema provisioning.
- **[Firestore Security Specification](security_spec.md)** — Eight-Pillar `firestore.rules` invariants and payload validation rules.
