# Changelog

All notable changes to **AegisCore XDR & Unified Multi-OS Firewall Command Center** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [2.5.0] — Central Bank, Banking, Insurance & MNC Resilience Suite + 15,000+ Fleet 20-Flow Matrix

### Added
- **Central Bank, Banking, Insurance, Asset Manager & MNC Resilience Operations (`CentralBankOpsCommandView`, `src/data/enterpriseFinancialResilienceData.ts`)**:
  - Expanded institutional scope across **6 entity tiers**: Central Banks & FMIs, Tier-1 & Commercial Banks, Insurance & Reinsurance (Solvency II / EIOPA / NAIC / IFRS 17), Multinational Corporations (MNC Global SAP/ERP Treasury), and Non-Bank FIs (Asset Managers, CCPs, FIX Trading & SEC Reg SCI).
  - **DORA Art. 28–30 Third-Party ICT Concentration Risk & Register of Information (`ThirdPartyIctConcentrationPanel`)**: Tracks Critical & Important Functions (CIFs), LEIs, 4th-party subcontractors, `>=35%` single-provider SPOF concentration alerts, live **72-hour sovereign exit failover drills**, custom provider onboarding, and SHA-256 sealed **ESA DORA RoI JSON** exports.
  - **Cross-Border Data Residency & Sanctions Firewall Guard (`CrossBorderResidencySanctionsPanel`)**: Pre-flight evaluator across **EU GDPR/Schrems II, India RBI Localization/DPDP, Switzerland FINMA Art. 47, China PIPL, US NYDFS/SEC, UK PRA, Singapore MAS, and OFAC/EU/UN Sanctions**, synthesizing OpenBSD PF / nftables rules and pushing one-click geo-egress blocks directly to the Global Deny List.
  - **Cross-Sector Cyber Resilience Stress Testing & Systemic Contagion Simulator (`CrossSectorStressTestPanel`)**: 5 severe-but-plausible scenarios (TARGET2/CBDC freeze, SWIFT Alliance wiper, Solvency II claims ransomware, MNC 42-subsidiary SAP lateral ransomware, CCP FIX/margin-call dislocation) with toggleable countermeasures, RTO vs. statutory MTD scoring, avoided financial loss ($M), and signed supervisory JSON attestations.
  - **Institutional Operations Specification**: Added `docs/FINANCIAL_MNC_RESILIENCE_SPEC.md`.
- **20-Flow Verified Matrix of Flows for 15,000+ Firewalls (`SecuritySolutionsFlowMatrix`, `MatrixOfFlowsComplianceVerifier`)**:
  - Added 6 hyperscale & institutional flows: 15,000+ Fleet Policy Sync & CARP/pfsync HA (32 shards), Multi-Tenant VRF/VXLAN EVPN & BGP FlowSpec Anti-Leak (`VRF-1010..6060`), Sub-Second Global Deny-List Fan-Out (`<850ms` p99), Central Bank & Interbank Payment Rails Guard, Insurance/Solvency II Claims Enclave Guard, and MNC Global Treasury/ERP Data-Residency Conduit.
  - Added live deterministic 15,000+ fleet capacity verification strip (`15,012` nodes, `0` cross-tenant leaks), interactive Tenant VRF scoping, per-row firewall coverage & shard fan-out SLAs, and fixed compliance verifier framework filtering, advisories-only toggling, and PQC/telemetry checks.
- **Interactive D3.js Firewall Card Volumetric Telemetry & Direct Quarantine (`FirewallRuleHitTrendD3`, `FirewallPolicyRowMiniTrendD3`, `FirewallZoneMicrosegPanel`, `firewallPolicyAuditExport.ts`)**:
  - Added synchronized dual-axis D3.js hover crosshairs and exact comma-formatted coordinate readouts across card trends and per-row mini-trends, dynamic `1h / 6h / 12h / 24h` time-window toggles, toggleable 24-hour volumetric anomaly threshold lines, glowing anomaly peak pulses, header quick-filter IP/CIDR inputs, per-row one-click source IP quarantine into the Global Deny List, and SHA-256 + ECDSA-P256 signed JSON ruleset & volumetric log audit exports.

---

## [2.4.1] — Routing Protocols Hub, Boardroom Presentation Deck & ANSSI Atempo Backup

### Added
- **ECMP, IS-IS, OSPF & 26 Router Protocols Engineering Hub (`RoutingProtocolsEcmpHub`, `src/data/routingProtocolsData.ts`, `src/data/routingGlossaryAndStandards.ts`)**:
  - Cataloged **26 standardized protocols** across 6 families: IGP Link-State (`IS-IS`, `OSPFv2`, `OSPFv3`, `OpenFabric`), IGP Distance-Vector & Fabric (`EIGRP`, `RIFT`, `Babel`, `RIPv2/RIPng`, `OLSRv2`), EGP & Overlay (`BGP-4`, `MP-BGP/EVPN`, `BGP FlowSpec`, `LISP`), MPLS & Segment Routing (`SR-MPLS`, `SRv6`, `MPLS LDP`, `RSVP-TE`), Fast Failover/First-Hop/Multicast (`BFD`, `VRRPv3/CARP`, `PIM-SM/SSM`), and IEEE 802/SDN (`BGP-LS`, `PCEP`, `IEEE 802.1aq SPB`, `TRILL`, `IEEE 802.1Q/RSTP/MSTP`, `IEEE 802.1AX LACP`, `IEEE 802.1AE MACsec`).
  - Interactive **ECMP · WCMP · DLB Lab** with live 5-tuple hash simulator, Spine-2 link-failure churn comparison (HRW ~25% vs. Modulo-N ~75%), hash polarization toggle, and firewall symmetry toggle.
  - Deep-dive **IS-IS & OSPF** engineering workbench featuring the interactive IS-IS NSAP/NET Builder, SR-MPLS TI-LFA (<50ms) SVG failover diagram, IS-IS TLV Catalog, interactive **OSPF Reference Bandwidth Cost Calculator (`100M`–`1Tbps`)**, OSPF 7-State Neighbor Machine, OSPF LSA Types 1–11 table, and OSPF Area Types Matrix.
  - Dedicated **Glossary, IEEE / DOI & ISBN** tab with 25 cross-referenced technical terms and 18 verified **IEEE Xplore DOIs**, **IETF RFC DOIs**, and authoritative textbook **ISBN-13s** with one-click copyable IEEE citations and updated `docs/ROUTING_PROTOCOLS_ECMP_ISIS_RESEARCH.md`.
- **Executive Marketing Showcase & 10-Slide Boardroom Presentation Suite (`ExecutivePresentationDeck`, `LandingPage`)**: Fullscreen widescreen presentation deck with keyboard navigation, speaker notes, slide grid, projector light/dark mode, live module links, and offline 16:9 PDF export, alongside enhanced marketing showcase CSS in `src/index.css`.
- **ANSSI Certified & Atempo Sovereign Backup & Clean-Room Restore (`AnssiBackupRestorePanel`, `src/data/anssiAtempoTelemetryData.ts`)**: Added ANSSI 3-2-1-1-0 non-AD-joined SVG topology, live **Atempo (Tina · Miria · Lina)** & **Eviden Proteccio** telemetry connectors, automated 5-point recovery point validation sweeps, tamper-evident SHA-256 hash-chained verification ledger view with JSON/CSV export, **SecNumCloud 3.2** Compliance-Mode Object Lock, interactive Clean-Room AD Tier-0 Forest Recovery drill simulator, and `docs/ANSSI_CERTIFIED_BACKUP_AND_RESTORE_GUIDE.md`.
- **GitHub Repository Governance & Templates**: Added `ARCHITECTURE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, Pull Request template, and structured GitHub Issue templates (`.github/ISSUE_TEMPLATE/`).

---

## [2.4.0] — Full-Circle EPC (360°) & Cyber Assurance / Insurance Hub

### Added
- **Full-Circle EPC (360°) Turnkey Delivery Hub (`FullCircleEpcHub`)**:
  - Interactive 8-phase closed-loop circular SVG lifecycle wheel (Feasibility → HLD/LLD Engineering → SBOM Procurement → Construction/FAT → Commissioning/SAT/TLPT → 24/7 O&M/XDR → Continuous Assurance/Insurance → NIST SP 800-88 Circular Refresh → Phase 1).
  - 32 interactive stage-gate verification items, 4 critical-infrastructure turnkey blueprints (50 MW Sovereign Tier-IV AI Datacenter, Subsea Fiber & 5G SA Carrier Core, Critical Energy Grid & Nuclear SMR Substation, Smart Maritime Port Corridor), FIDIC commercial/cyber-covenant milestones, and SHA-256 sealed JSON/Markdown exports.
- **Cyber Assurance & Cyber Insurance Underwriting Hub (`CyberInsuranceAssuranceHub`)**:
  - Live Continuous Control Monitoring (CCM) readiness auditor across the 7 mandatory underwriting controls to eliminate attestation-gap claim denials.
  - Comparative underwriting intelligence dossiers for **Chubb, Beazley, AXA XL, Coalition, Travelers, and Munich Re**.
  - 6-framework assurance convergence (**NIST CSF 2.0, ISO/IEC 27001, SOC 2 Type II, Cyber Essentials Plus, EU DORA, NIS2**) and **Lloyd's LMA5567 / LMA5569** cyber-war exclusion mitigation matrix.
  - Interactive premium & retention estimator plus SHA-256 sealed broker binder (`.json`) and CFO renewal brief (`.md`) exports.
- Documentation specifications: `docs/FULL_CIRCLE_EPC_DELIVERY_SPEC.md` and `docs/CYBER_ASSURANCE_AND_INSURANCE_GUIDE.md`.

---

## [2.3.0] — HLD / LLD Blueprints, Interactive ASN World Map & Warranty-Safe SIEM Integration

### Added
- **HLD & LLD Architecture Blueprint Panel (`ArchitectureHldLldBlueprintPanel`)** and `docs/HLD_AND_LLD_ARCHITECTURE_SPEC.md` detailing 5-tier HLD flows, LLD VLAN/VNI/port/daemon/crypto specs, and traceability matrices.
- **Interactive Global ASN Routing Origin & Peer Map** inside `ThreatIntelFeed` with smooth pulsing ingestion transitions, Tier-1 transit arcs, and layer toggles.
- **Automated ASN / BGP Sweep & Overlay Fabric Containment (`ThreatIntelAsnLookupTool`)** supporting `EVPN_VXLAN`, `GENEVE_TLV`, `SRV6_USID`, `EBPF_NATIVE`, and `VXLAN_GPE_NSH` CLI synthesis.
- **Legacy (Under Active OEM Warranty) & Next-Gen Integration Guide (`LegacyNextGenWarrantyIntegrationGuide`)** and `docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md` plus `ZERO_VOID_COMPLIANT` SIEM JSON compliance exports (ECS, Splunk HEC, Sentinel ASIM, QRadar LEEF-JSON).

---

## [2.2.0] — IAM/PAM, Geopolitical Red Team, Overlay RFC/IEEE Standards & Firestore Persistence

### Added
- **Firebase Auth (Google Sign-In) & Firestore Persistence** governed by `firebase-blueprint.json` and Eight-Pillar `firestore.rules`.
- **VXLAN (RFC 7348) & GENEVE (RFC 8926) Protocol Diagrams (`VxlanGeneveRfcDiagrams`)**, interactive TLV negotiation inspector (`GeneveTlvNegotiationInspector`), and 26-spec IETF/IEEE standards catalog (`OverlayRfcIeeeStandardsMatrix`).
- **IAM / PAM JIT Vaulting**, **Red Team TLPT Operations**, **NIS2 / ANSSI RéCyF Governance Hub**, **EU DORA CISO Dashboard**, and **C-Suite Executive Landing Page**.

---

## [2.1.0] — ARTEX Defensive Framework, Thales Luna HSM 7, RPKI & PostgreSQL/GraphQL

### Added
- **ARTEX Defensive Control Correlation & D3.js Gap Analysis** (`ArtexSecurityFrameworkPanelD3`, `ArtexGapAnalysisOverlayD3`, `ArtexOperationalTopologyMapD3`, `ArtexPlaybookRepository`).
- **Thales Luna HSM 7 Cluster Matrix (`ThalesLunaHsmMatrixD3`)**, **Regional RPKI Trust Matrix (`RegionalRpkiTrustMatrixD3`)**, and **SBOM Dependency Vulnerability Path (`SbomDependencyVulnerabilityPath`)**.
- **Dual Persistence**: PostgreSQL 16 + Drizzle ORM (`src/db/`, `sql/schema.sql`) and authenticated GraphQL API (`/api/graphql`, `/api/graphql/sdl`).
