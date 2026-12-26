import React, { useEffect, useState } from 'react';
import { jsPDF } from 'jspdf';
import {
  ChevronLeft,
  ChevronRight,
  X,
  Download,
  Maximize2,
  Minimize2,
  Grid,
  MessageSquareText,
  ArrowUpRight,
  Printer,
  Sun,
  Moon,
  CheckCircle2,
  ShieldCheck,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { AegisCoreLogo } from './AegisCoreLogo';

interface SlideMetric {
  value: string;
  label: string;
  accent?: 'cyan' | 'emerald' | 'amber' | 'slate';
}

interface PresentationSlide {
  id: string;
  number: string;
  kicker: string;
  title: string;
  subtitle: string;
  highlights: { heading: string; detail: string }[];
  metrics: SlideMetric[];
  liveModuleTab: AppNavTab;
  liveModuleLabel: string;
  speakerNotes: string;
}

export const EXECUTIVE_SLIDES: PresentationSlide[] = [
  {
    id: 'cover',
    number: '01',
    kicker: 'Executive Briefing · Sovereign Cyber Defense Platform',
    title: 'AegisCore XDR & Unified Multi-OS Firewall Command Center',
    subtitle:
      'Deterministic defense across 15,000+ OpenBSD, FreeBSD, Linux eBPF/XDP, and NSX-T firewalls with Pre-Flight Dry-Run policy simulation, Open-Source HSM (Nitrokey NetHSM / CrypTech) ML-DSA-65 cryptographic provenance, RBAC/ABAC/PAM governance, and a 20-flow verified compliance matrix.',
    highlights: [
      {
        heading: '+15,000 Multi-Tenant Firewalls & Pre-Flight Dry-Run Simulator',
        detail: 'Orchestrates OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, Cilium, and VMware NSX-T 4.2 across isolated VRFs/VNIs with VXLAN/GENEVE inspection and single-packet + 5-payload dry-run validation before production commit.',
      },
      {
        heading: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 & ML-DSA-65 Provenance Export',
        detail: 'Live dual-HA health fluctuation telemetry, 4-tier NIST FIPS 204 ML-DSA-65 certificate chain verification, NIST SP 800-88 partition zeroization logs, and SHA-256 verified JSON provenance artifacts.',
      },
      {
        heading: '13-Flow Verified Security Matrix & TOGAF 10 / ArchiMate 3.2 Blueprints',
        detail: 'Continuously verifies 13 architectural flows across 7 EU/ISO frameworks with inline dry-run simulation and exports native TOGAF 10, ArchiMate 3.2 XML, vector SVG, and GIF89a artifacts.',
      },
    ],
    metrics: [
      { value: '15,000+', label: 'Multi-Tenant VRF/VNI Firewalls', accent: 'cyan' },
      { value: '< 1.2 s', label: 'Ransomware SOAR Containment', accent: 'emerald' },
      { value: 'FIPS 140-3 L3', label: 'Open-Source HSM (NetHSM / CrypTech) & ML-DSA-65', accent: 'amber' },
      { value: '13 Flows', label: 'Verified Matrix of Flows', accent: 'slate' },
    ],
    liveModuleTab: 'overview',
    liveModuleLabel: 'Open Live SOC Overview',
    speakerNotes:
      'Open with the core thesis: CISOs and critical infrastructure operators are forced to stitch together 15+ disconnected tools across firewalls, EDR, PQC/QKD, sovereign hyperscalers, backup, and compliance. AegisCore XDR unifies deterministic security operations with cryptographic auditability.',
  },
  {
    id: 'threat-imperative',
    number: '02',
    kicker: 'Market Context · Why Legacy Security Fails',
    title: 'Four Converging Risks Facing Critical Enterprises & Carriers',
    subtitle:
      'Perimeter fragmentation, silent BGP/routing hijacks, destructive backup wipers, and Harvest-Now-Decrypt-Later quantum collection demand an integrated command architecture.',
    highlights: [
      {
        heading: 'Fragmented Multi-OS Firewalls & OT Silos',
        detail: 'Policy drift between Linux/BSD edge gateways, commercial appliances, and industrial SCADA networks leaves exploitable lateral-movement corridors.',
      },
      {
        heading: 'Backup Targeting & Unverified Restores',
        detail: '93% of ransomware operators attempt to destroy AD-joined backup catalogs; unverified snapshots fail during real Tier-0 forest recovery.',
      },
      {
        heading: 'Routing Hijacks & Subsea/Carrier Disruption',
        detail: 'Unvalidated BGP announcements, ECMP hash polarization, and slow IGP convergence expose high-bandwidth backbones to stealth interception and outages.',
      },
    ],
    metrics: [
      { value: '3m 20s', label: 'Early Predictive Breach Lead', accent: 'emerald' },
      { value: '99.999%', label: 'Target Backbone Availability', accent: 'cyan' },
      { value: '0', label: 'AD-Joined Backup Surfaces', accent: 'amber' },
      { value: '72h / 24h', label: 'NIS2 & DORA Reporting SLAs', accent: 'slate' },
    ],
    liveModuleTab: 'threat_intel',
    liveModuleLabel: 'Inspect Live Threat Intel & ASN Map',
    speakerNotes:
      'Emphasize the operational gap: attackers move across routing, identity, endpoints, and backups simultaneously. Point out that regulators (DORA/NIS2) and cyber insurers now require verifiable continuous control monitoring rather than annual PDF questionnaires.',
  },
  {
    id: 'architecture',
    number: '03',
    kicker: 'Platform Core · 6-Tier PQC & QKD HLD/LLD Blueprint',
    title: '6-Tier Multi-OS Firewall, eBPF/XDP, PQC & Optical/EuroQCI QKD Architecture',
    subtitle:
      'Full interactive 6-Tier High-Level Design (HLD) and 10-Segment Low-Level Design (LLD) covering packet fast-path, FIPS 203–206 + HQC-192 hybrid PQC, ETSI GS QKD 014/015 optical/satellite key distribution, and BSI CatKDF failover.',
    highlights: [
      {
        heading: '+15,000 Multi-Tenant Fleet, VXLAN/GENEVE & Pre-Flight Dry-Run Sandbox',
        detail: 'Compiles validated rules across OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, VMware NSX-T 4.2, and Cilium with pre-flight CIDR/port/SPIFFE packet simulation, 3-wave canary rollouts, and 24-bit VNI isolation.',
      },
      {
        heading: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 & Optical/EuroQCI QKD Backbone',
        detail: 'Pairs FIPS 140-3 L3 HSM-7 clusters (live health fluctuation tickers, ML-DSA-65 cert chain proofs, JSON provenance exports) with ETSI GS QKD 014/015 links and ML-KEM-1024 + HQC-192 BSI CatKDF.',
      },
      {
        heading: 'TOGAF 10 ADM, ArchiMate 3.2 XML, SVG & GIF89a Exports',
        detail: 'Export live HLD/LLD topologies, EU Sovereign DC blueprints (3DS OUTSCALE, OVHcloud, Exoscale), Purdue IT/OT zones, and HSM-7 zeroization flows directly to ArchiMate 3.2 XML, SVG, or animated GIF89a.',
      },
    ],
    metrics: [
      { value: '15,000+ Nodes', label: '3-Wave Canary Multi-Tenant Fleet', accent: 'cyan' },
      { value: 'RFC 7348 / 8926', label: 'VXLAN & GENEVE TLV Guard', accent: 'emerald' },
      { value: '< 20 ms', label: 'QBER > 11% Auto-Failover', accent: 'amber' },
      { value: 'ETSI 014/015', label: 'EuroQCI & Optical QKD API', accent: 'slate' },
    ],
    liveModuleTab: 'architecture',
    liveModuleLabel: 'Explore 6-Tier PQC & QKD HLD/LLD',
    speakerNotes:
      'Use this slide for CTOs and Security Architects. Click "Explore 6-Tier PQC & QKD HLD/LLD" during live demos to walk through all 6 HLD tiers including the optical/EuroQCI QKD layer, BSI CatKDF combiner, and HA CARP/pfsync failover.',
  },
  {
    id: 'ai-soar-redteam',
    number: '04',
    kicker: 'Autonomous Operations · Detection to Containment',
    title: 'Predictive Behavioral Modeling, AI SOAR & Red/Purple Team TLPT',
    subtitle:
      'Unsupervised anomaly detection (Isolation Forest, GMM, DBSCAN) detects stealthy kill-chain divergence early and forecasts blast radius before executing automated containment.',
    highlights: [
      {
        heading: 'Zero Trust Agents & Autonomous Ransomware Containment SOAR',
        detail: 'Continuous SPIFFE/SPIRE workload attestation paired with automated ransomware playbooks that quarantine compromised endpoints across OpenBSD PF, Linux nftables/eBPF, NSX-T DFW, and VXLAN/GENEVE VTEPs in under 1.2 seconds.',
      },
      {
        heading: 'IT Campus ↔ DMZ ↔ OT SCADA Microsegmentation & 1-Click RTBH',
        detail: 'Blocks lateral SMB/WMI/Modbus traversal across Purdue zones, correlates CyberArk, WALLIX, and Illumio PCE v2, and triggers atomic OpenBGPD/FRR RTBH (65535:666) drops directly from Geo-IP & ASN telemetry.',
      },
      {
        heading: 'SIEM Interoperability & ArchiMate / SVG Reporting',
        detail: 'Native OTLP, CEF, LEEF, ECS, UDM, and KQL forwarders for Splunk, Sentinel, Google SecOps, Sekoia.io, Wazuh, and OpenSearch—plus one-click SVG and ArchiMate 3.1 XML visual exports.',
      },
    ],
    metrics: [
      { value: '< 1.2 s', label: 'Multi-OS Ransomware Isolate', accent: 'cyan' },
      { value: 'Purdue L0–L5', label: 'IT / DMZ / OT Zero-Trust Zones', accent: 'emerald' },
      { value: 'SPIFFE SVID', label: 'Workload Identity Attestation', accent: 'amber' },
      { value: '14+', label: 'Native SIEM Connectors', accent: 'slate' },
    ],
    liveModuleTab: 'soar',
    liveModuleLabel: 'Launch AI SOAR & Playbooks',
    speakerNotes:
      'Highlight safety: CISOs worry about automated blocking causing self-inflicted outages. AegisCore solves this with sandbox pre-flight validation and impact forecasting before committing rules.',
  },
  {
    id: 'routing-ecmp-isis',
    number: '05',
    kicker: 'Backbone Resilience · Network Control Plane',
    title: 'ECMP, WCMP/DLB, IS-IS, OSPF & Complete Router Protocols Lab',
    subtitle:
      'Deep engineering intelligence across 26 standardized routing and IEEE 802 fabric protocols — with interactive ECMP hashing, IS-IS NSAP/TI-LFA, OSPF Cost/LSA tables, and a verified IEEE/DOI/ISBN glossary.',
    highlights: [
      {
        heading: 'ECMP, Resilient Hashing (HRW) & DLB Flowlet Switching',
        detail: 'Eliminates stateful firewall drops during spine link failures (25% vs. 75% flow churn), prevents multi-tier hash polarization, and balances AI/RDMA elephant flows.',
      },
      {
        heading: 'IS-IS (ISO 10589), OSPFv2/v3 (RFC 2328/5340) & TI-LFA',
        detail: 'NSAP/NET builder, modular TLVs, <50ms SR-MPLS/SRv6 TI-LFA convergence, OSPF reference-bandwidth cost calculator, 7-state machine, and LSA Types 1–11.',
      },
      {
        heading: 'Zero-Trust Routing Security & Verified IEEE / DOI / ISBN Glossary',
        detail: 'Enforces RPKI ROV, ASPA/BGPsec, TCP-AO, GTSM, IEEE 802.1AE MACsec, and cross-references 25 technical terms to verified IEEE DOIs, IETF RFC DOIs, and authoritative textbook ISBN-13s.',
      },
    ],
    metrics: [
      { value: '26', label: 'Router & IEEE Protocols', accent: 'cyan' },
      { value: '< 50 ms', label: 'IS-IS TI-LFA Convergence', accent: 'emerald' },
      { value: '25 Terms', label: 'IEEE / DOI / ISBN Glossary', accent: 'amber' },
      { value: '8/8', label: 'MANRS / RFC 7454 Controls', accent: 'slate' },
    ],
    liveModuleTab: 'routing_protocols',
    liveModuleLabel: 'Open ECMP, IS-IS & Routing Lab',
    speakerNotes:
      'Great technical differentiator for telecom carriers, cloud providers, and large enterprises. Show the live 5-tuple ECMP simulator toggling Spine-2 failure and polarization, plus the IS-IS NET builder.',
  },
  {
    id: 'anssi-atempo-backup',
    number: '06',
    kicker: 'Ransomware Survivability · Sovereign Recovery',
    title: 'ANSSI-Certified & Atempo Sovereign Backup & Clean-Room Restore',
    subtitle:
      'Implements ANSSI 3-2-1-1-0 non-AD-joined backup isolation with live Atempo telemetry connectors (Tina, Miria, Lina), SecNumCloud 3.2 Compliance-Mode WORM, and SHA-256 restore logs.',
    highlights: [
      {
        heading: 'Atempo Telemetry Connectors & SecNumCloud 3.2 WORM',
        detail: 'Live mTLS 1.3 telemetry across Atempo Tina (SRA), Miria (Object Lock), Lina (CDP), and Eviden Trustway Proteccio / Prim’X CSPN HSM key management.',
      },
      {
        heading: 'Automated 5-Point Recovery Point Validation',
        detail: 'Continuously verifies SHA-256 block hashes, WORM Compliance lock, HSM unwrap, YARA/EDR clean-room scan, and boot/PITR dry-run across every snapshot.',
      },
      {
        heading: 'Tamper-Evident Cryptographic Verification Log',
        detail: 'Every connector poll, snapshot sweep, and isolated VLAN 999 clean-room restore is sealed in a sequential SHA-256 hash chain exportable in JSON/CSV for PRA/PCA audits.',
      },
    ],
    metrics: [
      { value: '3-2-1-1-0', label: 'ANSSI Offline Air-Gap Model', accent: 'emerald' },
      { value: '4 Engines', label: 'Atempo & Proteccio Connectors', accent: 'cyan' },
      { value: '25 / 25', label: 'Automated Validation Checks', accent: 'amber' },
      { value: 'SHA-256', label: 'Hash-Chained Audit Ledger', accent: 'slate' },
    ],
    liveModuleTab: 'anssi_backup',
    liveModuleLabel: 'Open ANSSI & Atempo Backup Hub',
    speakerNotes:
      'Crucial for French/EU sovereign accounts and DORA Article 11-12 compliance. Demonstrate how running an automated recovery point validation sweep immediately appends a cryptographically linked entry to the verification log.',
  },
  {
    id: 'cyber-insurance',
    number: '07',
    kicker: 'Financial Resilience · Underwriting & Assurance',
    title: 'Cyber Insurance Underwriting Readiness & Continuous Assurance',
    subtitle:
      'Maps live AegisCore security telemetry directly onto carrier underwriting mandates (Chubb, Beazley, AXA XL, Coalition, Travelers, Munich Re) to lower premiums and prevent claim denials.',
    highlights: [
      {
        heading: 'Continuous Control Monitoring (CCM) for Insurers',
        detail: 'Replaces static annual questionnaires with live cryptographic proof of FIDO2 MFA, EDR coverage, PAM/JIT, offline WORM backups, and 72h critical CVE patching.',
      },
      {
        heading: 'Lloyd’s LMA5567 / LMA5569 War Exclusion Clarity',
        detail: 'Maintains forensic chain-of-custody and attribution logs protecting policyholders against contested state-sponsored attribution clauses.',
      },
      {
        heading: 'Premium Estimator & Broker Binder Export',
        detail: 'Quantifies expected premium credits (18%–35%) as each control gap closes and exports an underwriter-ready evidence dossier in one click.',
      },
    ],
    metrics: [
      { value: '-18 to -35%', label: 'Target Renewal Premium Delta', accent: 'emerald' },
      { value: '6 Tiers', label: 'Global Carrier Matrices', accent: 'cyan' },
      { value: 'CCM Live', label: 'Underwriter Attestation', accent: 'amber' },
      { value: 'LMA5567', label: 'Policy Exclusion Coverage', accent: 'slate' },
    ],
    liveModuleTab: 'cyber_insurance',
    liveModuleLabel: 'Open Cyber Insurance Hub',
    speakerNotes:
      'CFOs and Boards immediately connect with this slide: AegisCore pays for itself in part through demonstrable cyber insurance premium reduction and ironclad claim defensibility.',
  },
  {
    id: 'full-circle-epc',
    number: '08',
    kicker: 'Turnkey Infrastructure · 1 GW Waterless AI Campus & Closed-Loop EPC',
    title: 'Full-Circle EPC (360°): 1 GW Waterless Sovereign AI Campus & Critical Infra',
    subtitle:
      'End-to-end 8-phase Engineering, Procurement, Construction, Commissioning (FAT/SAT/PAC/FAC), Cyber Operations, and Circular Decommissioning aligned with FIDIC Silver & Yellow Books — engineered for zero-water AI factories.',
    highlights: [
      {
        heading: '1 GW Waterless (Zero-WUE) AI Campus Blueprint',
        detail: 'Closed-loop dielectric immersion & dry coolers achieving WUE 0.00 L/kWh (zero municipal potable water draw), phased from 100 MW modular/containerized skids to a 1 GW purpose-built multi-hall campus.',
      },
      {
        heading: '5 Turnkey Blueprints & Tri-Hyperscaler Interconnects',
        detail: 'Covers 1 GW Waterless AI Campuses, Tier-IV Sovereign DCs, Subsea CLS, 5G Cores, and Nuclear SMR/OT Grids — with sovereign interconnects to Oracle OCI EU, Microsoft Azure Bleu, Google S3NS, OUTSCALE, Scaleway & OVHcloud.',
      },
      {
        heading: 'Bankable FEL-1/2 Readiness & Escrowed FIDIC Proof',
        detail: 'Links land/grid/CAPEX approval gates and 6-Tier PQC/QKD HLD/LLD milestones directly to project finance DSCR covenants and SHA-256 acceptance dossiers.',
      },
    ],
    metrics: [
      { value: '1 GW', label: 'Phased Zero-WUE AI Campus', accent: 'cyan' },
      { value: '0.00 L/kWh', label: 'Waterless Closed-Loop Cooling', accent: 'emerald' },
      { value: '8 Phases', label: '32 Mandatory FIDIC Stage Gates', accent: 'amber' },
      { value: 'Tri-Cloud', label: 'Oracle · Microsoft · Google + EU', accent: 'slate' },
    ],
    liveModuleTab: 'full_circle_epc',
    liveModuleLabel: 'Open Full-Circle EPC Hub',
    speakerNotes:
      'Ideal for infrastructure funds, gigawatt AI project owners, and EPC prime contractors. Highlight the 1 GW Waterless (WUE 0.00 L/kWh) phased delivery model and multi-cloud sovereign landing zones.',
  },
  {
    id: 'security-policy-ops',
    number: '09',
    kicker: 'Operational Governance · PSSI, Level-1 Controls & Technical MCO',
    title: 'Security Policy Operations, Level-1 Audits, Waivers & Technical MCO Hub',
    subtitle:
      'Operationalizes all 14 enterprise cybersecurity engineering and governance mandates in 5 strictly separated languages — from PSSI policy enforcement and waiver adjudication to MCO supervision, technical advisory, and team leadership.',
    highlights: [
      {
        heading: 'PSSI Enforcement, Level-1 Periodic Controls & Waivers',
        detail: 'Tracks continuous policy compliance controls, risk-scored exception/waiver approvals with expiry timers, internal/external audit findings, and remediation closure SLAs.',
      },
      {
        heading: '24/7 Infrastructure MCO & Innovation Watch',
        detail: 'Supervises security infrastructure operational maintenance (MCO), incident/problem resolution, deployment guides & standards authoring, and cost/performance innovation proposals.',
      },
      {
        heading: 'Technical Architecture & Multi-Team Leadership',
        detail: 'Serves as implementation authority across SOC, network, cloud (Oracle/Microsoft/Google/EU), and IAM teams with structured RACI ownership and live tooling inventory.',
      },
    ],
    metrics: [
      { value: '14 Workflows', label: 'End-to-End PSSI & MCO Scope', accent: 'cyan' },
      { value: 'Level-1', label: 'Periodic Policy Control Engine', accent: 'emerald' },
      { value: '5 Languages', label: 'Strict EN · FR · DE · ES · JA', accent: 'amber' },
      { value: 'Audit-Ready', label: 'Waivers, Guides & RACI Logs', accent: 'slate' },
    ],
    liveModuleTab: 'security_policy_ops',
    liveModuleLabel: 'Open Security Policy & MCO Hub',
    speakerNotes:
      'Demonstrates daily operational discipline beyond tools: policy enforcement, Level-1 periodic checks, formal waiver governance, infrastructure MCO, audit closure, standards guides, and technical team leadership.',
  },
  {
    id: 'compliance-esg',
    number: '10',
    kicker: 'Regulatory Dominance · Multi-Cloud Sovereignty & Zero-Water ESG',
    title: 'DORA, NIS2 RéCyF, Tri-Hyperscaler Sovereignty & Zero-WUE Green DC ESG',
    subtitle:
      'Unifies European regulatory compliance, court-admissible eIDAS/ISO 27037 forensic evidence, permissive open-source SBOM governance, sovereign multi-cloud SLA monitoring, and waterless datacenter ESG telemetry.',
    highlights: [
      {
        heading: 'Tri-Hyperscaler & EU Sovereign Cloud Governance',
        detail: 'Unified SLA & sovereignty monitoring across Oracle OCI EU Sovereign/Alloy, Microsoft Azure Cloud for Sovereignty/Bleu, Google Cloud/S3NS, 3DS OUTSCALE, Scaleway, OVHcloud, and IONOS.',
      },
      {
        heading: 'DORA, ANSSI NIS2 RéCyF & Legal Evidence Vault',
        detail: 'Automated 24h/72h incident clocks, Ed25519 + ML-DSA-65 digital signatures, and immutable chain-of-custody compliant with ISO/IEC 27037 and French CPC Art. 202.',
      },
      {
        heading: 'Zero-Water Green DC ESG & Permissive OSS SBOM',
        detail: 'Tracks PUE (1.10–1.18), WUE 0.00 L/kWh waterless immersion blocks, CSRD/EU Taxonomy carbon intensity, and CycloneDX/SPDX zero-GPL permissive SBOM verification.',
      },
    ],
    metrics: [
      { value: 'NIS2 + DORA', label: 'Dual EU Compliance Ready', accent: 'emerald' },
      { value: '8 Clouds', label: 'Oracle·MSFT·Google + EU Sov', accent: 'cyan' },
      { value: '0.00 WUE', label: 'Waterless Green DC Telemetry', accent: 'amber' },
      { value: 'CycloneDX', label: 'Zero-GPL Permissive SBOM', accent: 'slate' },
    ],
    liveModuleTab: 'dora_compliance',
    liveModuleLabel: 'Open DORA & Governance Hub',
    speakerNotes:
      'Reinforce European digital sovereignty across both French/EU clouds and sovereign hyperscaler enclaves (Oracle OCI EU, Microsoft Bleu, Google S3NS) paired with zero-water ESG telemetry.',
  },
  {
    id: 'threat-sync-hsm-vault-uspto',
    number: '11',
    kicker: 'Autonomous Threat Intelligence · Hardware Custody & Patent Moat',
    title: 'CVE / Zero-Day / Dark-Web Sync Agents, HSM Encrypted Vault & USPTO IP Suite',
    subtitle:
      'Combines continuous server-side intelligence synchronization, scheduled MISP/STIX/TAXII sharing, FIPS 140-3 L3 encrypted HSM backup verification, 60fps cross-border surge telemetry, and 35 U.S.C. § 111 USPTO patent filing documentation.',
    highlights: [
      {
        heading: '3 Autonomous Sync Agents & Automated MISP / STIX / TAXII Scheduler',
        detail: 'Server-managed collectors harvest NVD/CISA KEV CVEs, Zero-Day PoCs, and Dark-Web DLS leaks with SHA-256 receipts, dispatching verified indicators on recurring 5m–24h schedules to FS-ISAC, CERT-EU, and central-bank SOCs while auto-adjusting ZTNA trust scores.',
      },
      {
        heading: 'Thales Luna HSM-7 / Nitrokey NetHSM Cluster & Encrypted Backup Vault',
        detail: 'Automated cryptographic partition TTL key rotation paired with a Web Crypto PBKDF2 + AES-256-GCM Encrypted Backup Vault Viewer, tamper-detection drills, and 3-of-5 Shamir custodian recovery logs.',
      },
      {
        heading: 'USPTO Patent Office Documentation Suite & High-FPS Telemetry Engines',
        detail: 'Generates server-signed SHA-256 37 CFR § 1.77 utility specifications, 37 CFR § 1.84 vector drawings (FIG. 1–3), and Form PTO/SB/08a IDS / PTO/AIA/14 ADS packages alongside 60fps geodesic surge maps and GPU-composited DPI spike particle matrices.',
      },
    ],
    metrics: [
      { value: '3 Agents', label: 'CVE · Zero-Day · Dark Web', accent: 'cyan' },
      { value: 'MISP / TAXII', label: 'Automated Verified Scheduler', accent: 'emerald' },
      { value: 'AES-256-GCM', label: 'HSM-7 / NetHSM Backup Vault', accent: 'amber' },
      { value: '37 CFR § 1.77', label: 'Signed USPTO Filing Suite', accent: 'slate' },
    ],
    liveModuleTab: 'uspto_ip_office',
    liveModuleLabel: 'Open USPTO IP & Filing Suite',
    speakerNotes:
      'Connects operational differentiation with defensible intellectual property: investors and bank boards see real autonomous threat sync agents, verifiable HSM backup cryptography, and patent-pending USPTO documentation.',
  },
  {
    id: 'commercial-cta',
    number: '12',
    kicker: 'Next Steps · Commercial Deployment & 90-Day Pilot',
    title: 'Fast-Track 90-Day Sovereign Pilot & Enterprise Licensing',
    subtitle:
      'Deploy AegisCore XDR non-disruptively in shadow telemetry mode within 72 hours, validate ROI, PSSI Level-1 controls, and cyber-insurance gap closure in 30 days, and move to full autonomous enforcement by Day 90.',
    highlights: [
      {
        heading: 'Days 1–30: Non-Disruptive Discovery & Baseline Audit',
        detail: 'Connect existing firewalls, EDR, multi-cloud enclaves (Oracle/Microsoft/Google/OUTSCALE), and Atempo backups to generate your first SHA-256 DORA, NIS2, and PSSI readiness score.',
      },
      {
        heading: 'Days 31–60: Sandbox Validation & Clean-Room Drill',
        detail: 'Run pre-flight SOAR containment simulations, validate 6-Tier PQC/QKD failover policies, verify 5-point Atempo recovery points, and test RPKI ROV routing resilience.',
      },
      {
        heading: 'Days 61–90: Production Enforcement & Board Sign-Off',
        detail: 'Activate autonomous containment, lock in cyber-insurance renewal credits, and deliver boardroom financial ROI, EPC readiness, and Zero-WUE ESG audit reports.',
      },
    ],
    metrics: [
      { value: '72 Hours', label: 'Shadow Deployment Time', accent: 'cyan' },
      { value: '< 6 Months', label: 'Typical CISO ROI Payback', accent: 'emerald' },
      { value: 'SEPA / PO', label: 'Stripe, SEPA & Chorus Pro', accent: 'amber' },
      { value: '24/7 SOC', label: 'Dedicated Sovereign Support', accent: 'slate' },
    ],
    liveModuleTab: 'billing',
    liveModuleLabel: 'Open Licensing & Investor Room',
    speakerNotes:
      'Close with a clear ask: propose the 90-day shadow-to-enforcement pilot on one production perimeter plus one sovereign cloud enclave. Offer to export the 11-slide PDF deck right now and send it to the executive committee.',
  },
];

interface ExecutivePresentationDeckProps {
  onClose: () => void;
  onJumpToModule: (tab: AppNavTab) => void;
  initialSlideIndex?: number;
}

export function exportExecutiveDeckPdf(): void {
  const doc = new jsPDF({
    orientation: 'landscape',
    unit: 'pt',
    format: [960, 540], // True 16:9 widescreen slide canvas
  });

  EXECUTIVE_SLIDES.forEach((slide, idx) => {
    if (idx > 0) doc.addPage([960, 540], 'landscape');

    // Deep slate widescreen backdrop
    doc.setFillColor(10, 15, 28);
    doc.rect(0, 0, 960, 540, 'F');

    // Subtle top accent hairline
    doc.setFillColor(34, 211, 238);
    doc.rect(0, 0, 960, 4, 'F');

    // Header row: Brand + Slide Number
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(103, 232, 249);
    doc.text('AEGISCORE XDR  ·  EXECUTIVE PRESENTATION', 48, 42);

    doc.setFont('helvetica', 'normal');
    doc.setTextColor(148, 163, 184);
    doc.text(`SLIDE ${slide.number} / ${String(EXECUTIVE_SLIDES.length).padStart(2, '0')}`, 840, 42);

    // Kicker
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(52, 211, 153);
    doc.text(slide.kicker.toUpperCase(), 48, 78);

    // Title
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(26);
    doc.setTextColor(248, 250, 252);
    const titleLines = doc.splitTextToSize(slide.title, 864);
    doc.text(titleLines, 48, 112);

    const afterTitleY = 112 + titleLines.length * 30;

    // Subtitle
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(12.5);
    doc.setTextColor(203, 213, 225);
    const subLines = doc.splitTextToSize(slide.subtitle, 864);
    doc.text(subLines, 48, afterTitleY + 4);

    // 3 Highlight Columns
    const cardsTop = Math.max(210, afterTitleY + subLines.length * 18 + 20);
    const cardW = 274;
    const cardGap = 21;
    slide.highlights.forEach((item, hIdx) => {
      const cx = 48 + hIdx * (cardW + cardGap);
      doc.setFillColor(15, 23, 42);
      doc.setDrawColor(51, 65, 85);
      doc.roundedRect(cx, cardsTop, cardW, 178, 8, 8, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(12);
      doc.setTextColor(241, 245, 249);
      const hLines = doc.splitTextToSize(`${hIdx + 1}. ${item.heading}`, cardW - 28);
      doc.text(hLines, cx + 14, cardsTop + 26);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(10.5);
      doc.setTextColor(148, 163, 184);
      const dLines = doc.splitTextToSize(item.detail, cardW - 28);
      doc.text(dLines, cx + 14, cardsTop + 26 + hLines.length * 16 + 8);
    });

    // Bottom 4-Metric Proof Strip
    const stripY = 424;
    doc.setDrawColor(30, 41, 59);
    doc.line(48, stripY, 912, stripY);

    const colW = 864 / 4;
    slide.metrics.forEach((m, mIdx) => {
      const mx = 48 + mIdx * colW;
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(19);
      if (m.accent === 'emerald') doc.setTextColor(52, 211, 153);
      else if (m.accent === 'amber') doc.setTextColor(251, 191, 36);
      else if (m.accent === 'cyan') doc.setTextColor(34, 211, 238);
      else doc.setTextColor(241, 245, 249);
      doc.text(m.value, mx, stripY + 34);

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(10);
      doc.setTextColor(148, 163, 184);
      doc.text(m.label, mx, stripY + 52);
    });

    // Footer
    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `AegisCore XDR Sovereign Security Platform  ·  Confidential Executive Deck  ·  ${new Date().toISOString().slice(0, 10)}`,
      48,
      516
    );
  });

  doc.save(`AegisCore_XDR_Executive_Presentation_${new Date().toISOString().slice(0, 10)}.pdf`);
}

export const ExecutivePresentationDeck: React.FC<ExecutivePresentationDeckProps> = ({
  onClose,
  onJumpToModule,
  initialSlideIndex = 0,
}) => {
  const [currentIdx, setCurrentIdx] = useState<number>(
    Math.max(0, Math.min(EXECUTIVE_SLIDES.length - 1, initialSlideIndex))
  );
  const [showNotes, setShowNotes] = useState<boolean>(false);
  const [showGrid, setShowGrid] = useState<boolean>(false);
  const [isFullscreen, setIsFullscreen] = useState<boolean>(false);
  const [deckLightMode, setDeckLightMode] = useState<boolean>(false);
  const [pdfNotice, setPdfNotice] = useState<string | null>(null);

  const slide = EXECUTIVE_SLIDES[currentIdx];

  const goNext = () => setCurrentIdx((i) => Math.min(EXECUTIVE_SLIDES.length - 1, i + 1));
  const goPrev = () => setCurrentIdx((i) => Math.max(0, i - 1));

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'ArrowRight' || e.key === ' ' || e.key === 'PageDown') {
        e.preventDefault();
        setShowGrid(false);
        setCurrentIdx((i) => Math.min(EXECUTIVE_SLIDES.length - 1, i + 1));
      } else if (e.key === 'ArrowLeft' || e.key === 'PageUp') {
        e.preventDefault();
        setShowGrid(false);
        setCurrentIdx((i) => Math.max(0, i - 1));
      } else if (e.key === 'Escape') {
        if (showGrid) {
          setShowGrid(false);
        } else {
          onClose();
        }
      } else if (e.key.toLowerCase() === 's') {
        setShowNotes((v) => !v);
      } else if (e.key.toLowerCase() === 'g') {
        setShowGrid((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, showGrid]);

  useEffect(() => {
    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const toggleFullscreen = async () => {
    try {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch {
      // Ignore if iframe restricts Fullscreen API
    }
  };

  const handleDownloadPdf = () => {
    exportExecutiveDeckPdf();
    setPdfNotice('Downloaded 10-slide widescreen Executive Presentation PDF');
    window.setTimeout(() => setPdfNotice(null), 3500);
  };

  const progressPct = Math.round(((currentIdx + 1) / EXECUTIVE_SLIDES.length) * 100);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="AegisCore Executive Presentation Deck"
      className={`fixed inset-0 z-50 flex flex-col overflow-hidden ${
        deckLightMode
          ? 'bg-slate-100 text-slate-900'
          : 'bg-slate-950 text-slate-100'
      }`}
    >
      {/* Top Presenter Control Bar (hidden on print) */}
      <header
        className={`print:hidden h-14 px-4 sm:px-6 border-b flex items-center justify-between gap-4 shrink-0 ${
          deckLightMode
            ? 'bg-white border-slate-200'
            : 'bg-slate-950/95 border-slate-800'
        }`}
      >
        <div className="flex items-center gap-3 min-w-0">
          <AegisCoreLogo size="sm" />
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight truncate">
              AegisCore Executive Deck
            </div>
            <div
              className={`text-[11px] font-mono tabular-nums ${
                deckLightMode ? 'text-slate-500' : 'text-slate-400'
              }`}
            >
              Slide {slide.number} / {String(EXECUTIVE_SLIDES.length).padStart(2, '0')} · {progressPct}%
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0 overflow-x-auto no-scrollbar">
          <button
            type="button"
            onClick={() => setShowGrid((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              showGrid
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-400'
                : deckLightMode
                ? 'bg-slate-50 border-slate-300 text-slate-700 hover:bg-slate-100'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
            }`}
            title="Slide overview grid (G)"
          >
            <Grid className="w-3.5 h-3.5" />
            <span className="hidden md:inline">Slides</span>
          </button>

          <button
            type="button"
            onClick={() => setShowNotes((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              showNotes
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-400'
                : deckLightMode
                ? 'bg-slate-50 border-slate-300 text-slate-700 hover:bg-slate-100'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
            }`}
            title="Toggle speaker notes (S)"
          >
            <MessageSquareText className="w-3.5 h-3.5" />
            <span className="hidden md:inline">Notes</span>
          </button>

          <button
            type="button"
            onClick={() => setDeckLightMode((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              deckLightMode
                ? 'bg-slate-50 border-slate-300 text-slate-700 hover:bg-slate-100'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
            }`}
            title="Toggle projector light/dark mode"
          >
            {deckLightMode ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
            <span className="hidden lg:inline">{deckLightMode ? 'Dark' : 'Light'}</span>
          </button>

          <button
            type="button"
            onClick={() => window.print()}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              deckLightMode
                ? 'bg-slate-50 border-slate-300 text-slate-700 hover:bg-slate-100'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
            }`}
            title="Print slide"
          >
            <Printer className="w-3.5 h-3.5" />
            <span className="hidden xl:inline">Print</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadPdf}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export PDF</span>
          </button>

          <button
            type="button"
            onClick={() => void toggleFullscreen()}
            className={`hidden sm:inline-flex items-center p-1.5 rounded-lg border transition-colors cursor-pointer ${
              deckLightMode
                ? 'bg-slate-50 border-slate-300 text-slate-700 hover:bg-slate-100'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
            }`}
            aria-label="Toggle fullscreen"
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={onClose}
            className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              deckLightMode
                ? 'bg-slate-900 text-white border-slate-900 hover:bg-slate-800'
                : 'bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800'
            }`}
          >
            <X className="w-3.5 h-3.5" />
            <span>Exit</span>
          </button>
        </div>
      </header>

      {/* Progress Hairline */}
      <div className={`print:hidden h-0.5 w-full shrink-0 ${deckLightMode ? 'bg-slate-200' : 'bg-slate-900'}`}>
        <div
          className="h-full bg-cyan-500 transition-[width] duration-200"
          style={{ width: `${progressPct}%` }}
        />
      </div>

      {pdfNotice && (
        <div className="print:hidden px-6 py-2 bg-emerald-950/90 border-b border-emerald-800 text-xs font-mono text-emerald-300 flex items-center justify-center gap-2 shrink-0">
          <CheckCircle2 className="w-3.5 h-3.5" />
          <span>{pdfNotice}</span>
        </div>
      )}

      {/* Main Presentation Stage */}
      <div className="flex-1 overflow-y-auto flex items-center justify-center p-4 sm:p-8 lg:p-10">
        {showGrid ? (
          <div className="w-full max-w-6xl space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold">All 10 Executive Slides</h2>
              <button
                type="button"
                onClick={() => setShowGrid(false)}
                className="text-xs text-cyan-400 hover:underline cursor-pointer"
              >
                Return to Slide {slide.number}
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
              {EXECUTIVE_SLIDES.map((s, idx) => {
                const active = idx === currentIdx;
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => {
                      setCurrentIdx(idx);
                      setShowGrid(false);
                    }}
                    className={`p-3.5 rounded-xl border text-left transition-colors cursor-pointer flex flex-col justify-between min-h-[130px] ${
                      active
                        ? 'border-cyan-500 bg-cyan-500/10'
                        : deckLightMode
                        ? 'border-slate-300 bg-white hover:border-cyan-500'
                        : 'border-slate-800 bg-slate-900 hover:border-slate-700'
                    }`}
                  >
                    <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                      Slide {s.number}
                    </div>
                    <div className="text-xs font-semibold leading-snug mt-2 line-clamp-3">
                      {s.title}
                    </div>
                    <div
                      className={`text-[10px] font-mono mt-3 truncate ${
                        deckLightMode ? 'text-slate-500' : 'text-slate-400'
                      }`}
                    >
                      {s.metrics[0]?.value} · {s.metrics[0]?.label}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        ) : (
          <article
            key={slide.id}
            className={`presentation-slide-enter w-full max-w-6xl rounded-2xl border p-6 sm:p-10 lg:p-12 flex flex-col justify-between min-h-[540px] ${
              deckLightMode
                ? 'bg-white border-slate-200 shadow-sm'
                : 'bg-slate-900/95 border-slate-800 marketing-hero-grid'
            }`}
          >
            {/* Slide Header */}
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-xs font-mono">
                  <span className="text-cyan-400 font-semibold">{slide.number}</span>
                  <span aria-hidden="true" className="text-slate-500">·</span>
                  <span className={deckLightMode ? 'text-slate-600' : 'text-slate-400'}>
                    {slide.kicker}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onJumpToModule(slide.liveModuleTab);
                  }}
                  className={`print:hidden inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    deckLightMode
                      ? 'bg-slate-100 hover:bg-slate-200 border-slate-300 text-slate-900'
                      : 'bg-slate-950/80 hover:bg-slate-800 border-cyan-500/40 text-cyan-300'
                  }`}
                >
                  <span>{slide.liveModuleLabel}</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>

              <h1
                className="font-bold tracking-tight leading-[1.12]"
                style={{
                  fontSize: 'clamp(1.75rem, 3.1vw, 2.75rem)',
                  textWrap: 'balance',
                }}
              >
                {slide.title}
              </h1>

              <p
                className={`text-sm sm:text-base max-w-4xl leading-relaxed ${
                  deckLightMode ? 'text-slate-600' : 'text-slate-300'
                }`}
              >
                {slide.subtitle}
              </p>
            </div>

            {/* 3 Strategic Pillar Blocks */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5 my-8">
              {slide.highlights.map((item, idx) => (
                <div
                  key={item.heading}
                  className={`rounded-xl border p-5 space-y-2 ${
                    deckLightMode
                      ? 'bg-slate-50 border-slate-200'
                      : 'bg-slate-950/75 border-slate-800'
                  }`}
                >
                  <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                    0{idx + 1}.
                  </div>
                  <h2 className="text-sm sm:text-base font-semibold leading-snug">
                    {item.heading}
                  </h2>
                  <p
                    className={`text-xs sm:text-sm leading-relaxed ${
                      deckLightMode ? 'text-slate-600' : 'text-slate-400'
                    }`}
                  >
                    {item.detail}
                  </p>
                </div>
              ))}
            </div>

            {/* 4-Column Quantified Proof Strip */}
            <div
              className={`pt-6 border-t grid grid-cols-2 lg:grid-cols-4 gap-5 ${
                deckLightMode ? 'border-slate-200' : 'border-slate-800'
              }`}
            >
              {slide.metrics.map((m) => (
                <div key={m.label}>
                  <div
                    className={`text-xl sm:text-2xl font-bold font-mono tabular-nums ${
                      m.accent === 'emerald'
                        ? deckLightMode
                          ? 'text-emerald-700'
                          : 'text-emerald-400'
                        : m.accent === 'amber'
                        ? deckLightMode
                          ? 'text-amber-700'
                          : 'text-amber-400'
                        : m.accent === 'cyan'
                        ? deckLightMode
                          ? 'text-sky-700'
                          : 'text-cyan-300'
                        : deckLightMode
                        ? 'text-slate-900'
                        : 'text-slate-100'
                    }`}
                  >
                    {m.value}
                  </div>
                  <div
                    className={`text-xs mt-1 ${
                      deckLightMode ? 'text-slate-600' : 'text-slate-400'
                    }`}
                  >
                    {m.label}
                  </div>
                </div>
              ))}
            </div>
          </article>
        )}
      </div>

      {/* Optional Speaker Notes Panel */}
      {showNotes && !showGrid && (
        <div
          className={`print:hidden px-6 py-3.5 border-t shrink-0 ${
            deckLightMode
              ? 'bg-amber-50 border-amber-200 text-slate-800'
              : 'bg-slate-900 border-slate-800 text-slate-200'
          }`}
        >
          <div className="max-w-6xl mx-auto flex items-start gap-3 text-xs leading-relaxed">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold text-cyan-400 mr-2">Presenter Notes:</span>
              <span>{slide.speakerNotes}</span>
            </div>
          </div>
        </div>
      )}

      {/* Bottom Slide Navigation Footer */}
      <footer
        className={`print:hidden h-14 px-4 sm:px-6 border-t flex items-center justify-between gap-4 shrink-0 ${
          deckLightMode
            ? 'bg-white border-slate-200'
            : 'bg-slate-950 border-slate-800'
        }`}
      >
        <div
          className={`hidden sm:flex items-center gap-3 text-[11px] font-mono ${
            deckLightMode ? 'text-slate-500' : 'text-slate-500'
          }`}
        >
          <span>Keys: ← / → Navigate</span>
          <span aria-hidden="true">·</span>
          <span>G Slide Grid</span>
          <span aria-hidden="true">·</span>
          <span>S Speaker Notes</span>
          <span aria-hidden="true">·</span>
          <span>Esc Exit</span>
        </div>

        {/* Slide Index Dots (interactive buttons) */}
        <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar">
          {EXECUTIVE_SLIDES.map((s, idx) => (
            <button
              key={s.id}
              type="button"
              onClick={() => {
                setCurrentIdx(idx);
                setShowGrid(false);
              }}
              aria-label={`Go to slide ${idx + 1}: ${s.title}`}
              className={`h-2 rounded-full transition-all cursor-pointer ${
                idx === currentIdx
                  ? 'w-6 bg-cyan-400'
                  : deckLightMode
                  ? 'w-2 bg-slate-300 hover:bg-slate-400'
                  : 'w-2 bg-slate-700 hover:bg-slate-500'
              }`}
            />
          ))}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={goPrev}
            disabled={currentIdx === 0}
            className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors disabled:opacity-40 cursor-pointer whitespace-nowrap ${
              deckLightMode
                ? 'bg-slate-50 border-slate-300 text-slate-800 hover:bg-slate-100'
                : 'bg-slate-900 border-slate-800 text-slate-200 hover:bg-slate-800'
            }`}
          >
            <ChevronLeft className="w-3.5 h-3.5" />
            <span>Previous</span>
          </button>
          <button
            type="button"
            onClick={goNext}
            disabled={currentIdx === EXECUTIVE_SLIDES.length - 1}
            className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors disabled:opacity-40 cursor-pointer whitespace-nowrap"
          >
            <span>Next</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </footer>
    </div>
  );
};
