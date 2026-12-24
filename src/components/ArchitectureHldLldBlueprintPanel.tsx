import React, { useMemo, useRef, useState } from 'react';
import {
  Atom,
  CheckCircle2,
  Cpu,
  Database,
  Download,
  FileJson,
  FileText,
  GitBranch,
  KeyRound,
  Layers,
  Lock,
  Network,
  Radio,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { EdrSensor, FirewallNode } from '../types/security';

type DesignViewMode = 'hld' | 'lld' | 'traceability';
type LldSectionTab = 'network_overlay' | 'daemons_kernel' | 'crypto_sequences' | 'siem_warranty';

interface HldTierSpec {
  id: string;
  code: string;
  title: string;
  zone: string;
  summary: string;
  components: string[];
  trustBoundary: string;
  slaTarget: string;
  compliance: string[];
  y: number;
  accent: string;
}

const HLD_TIERS: HldTierSpec[] = [
  {
    id: 'tier-1-ingress',
    code: 'HLD-T1',
    title: 'External Ingress, Anycast BGP & Global CTI Perimeter',
    zone: 'Untrusted WAN / Internet DFZ (RFC 6811 RPKI)',
    summary:
      'Dual-homed 100GbE Anycast BGP/ECMP edge routers with 150ms BFD peer withdrawal, RPKI ROA validation, automated ASN/carrier origin lookup, and volumetric XDP scrubbing.',
    components: [
      'Dual Spine FRR/OpenBGPD Routers (AS65100)',
      'RPKI rpki-client RTR Validator (15m sync)',
      'Automated ASN & Upstream Carrier Telemetry Engine',
      '100GbE SmartNIC TCAM Pre-Filter (28 ns)',
    ],
    trustBoundary: 'WAN Edge -> DMZ Perimeter (Strict GTSM TTL=255 + TCP-AO BGP Auth)',
    slaTarget: '200 Gbps aggregate · 450 ms BFD drain · 99.995% edge uptime',
    compliance: ['NIS2 Art. 21(2)(c)', 'DORA Art. 11', 'RFC 6811 / 8205'],
    y: 26,
    accent: '#f43f5e',
  },
  {
    id: 'tier-2-enforcement',
    code: 'HLD-T2',
    title: 'Multi-OS Firewall HA (CARP/pfsync) & MPLS / Overlay Fabric',
    zone: 'Enforcing Data Plane (CARP · MPLS/SR-MPLS · VXLAN · GENEVE · BGP EVPN · SRv6 · eBPF)',
    summary:
      'Active-Active / CARP HA policy enforcement uniting OpenBSD PF (CARP + pfsync + native MPLS mpe0/ldpd), FreeBSD IPFW/VNET (CARP + ng_mpls), Linux eBPF/XDP (mpls_router + 0x8847 guard), and VMware NSX-T 4.2 across MPLS/SR-MPLS L3VPN, EVPN-VXLAN, GENEVE TLV, and SRv6 uSID overlays.',
    components: [
      'OpenBSD 7.6+ pf(4) CARP + pfsync(4) & Native MPLS mpe(4)/ldpd(8)',
      'Debian 12 eBPF/XDP 1M-LRU Drop Ring (42 Mpps) + MPLS 0x8847 Boundary Guard',
      'FreeBSD 14.1 CARP + VNET Jails + ng_mpls / FRR SR-MPLS + Capsicum(4)',
      'VMware NSX-T 4.2 DFW + MPLS L3VPN / BGP EVPN Type-5 / GENEVE TLV',
    ],
    trustBoundary: 'Perimeter DMZ -> MPLS VRF / Tenant Micro-Segments / Purdue OT Level 3.5 Diode',
    slaTarget: '84 ns XDP drop · < 50ms SR-MPLS TI-LFA · < 1.2s CARP failover',
    compliance: ['ANSSI RéCyF', 'LPM OIV', 'IEC 62443-3-3', 'PCI-DSS v4.0.1'],
    y: 112,
    accent: '#38bdf8',
  },
  {
    id: 'tier-3-control',
    code: 'HLD-T3',
    title: 'Zero-Trust IAM/PAM, PQC Control Plane (FIPS 203–206 + HQC) & HSM Custody',
    zone: 'Sovereign Control Quorum (FIPS 140-3 L3 · ML-KEM · ML-DSA · SLH-DSA · FN-DSA · HQC)',
    summary:
      '3-node Raft Policy Decision Point (OPA/Rego), 4-tier Post-Quantum PKI backed by Open-Source HSM (Nitrokey NetHSM / CrypTech) HA, crypto-agile HQC-192 backup KEM, FN-DSA-1024 compact RPKI signing, SPIFFE/SPIRE workload SVIDs, and 2-of-3 Break-Glass PAM.',
    components: [
      'qg-pdp 3-Node Raft Quorum (85K decisions/sec · OPA/Rego WASM)',
      'qg-pki + Dual Open-Source HSM (Nitrokey NetHSM / CrypTech) (ML-DSA-87 Root · FN-DSA-1024 BGPsec)',
      'qg-psk OOB ML-KEM-1024 + HQC-192 Agile WireGuard/IKEv2 Rotator (300s)',
      'IdP SCIM/OIDC Federation + JIT PAM Session Vault + CycloneDX 1.6 CBOM',
    ],
    trustBoundary: 'Control Plane -> Data Plane (mTLS ML-DSA-65 + X25519MLKEM768 + 1h X.509 SVIDs)',
    slaTarget: '1.8 ms policy eval · 0.18 ms HSM sign · 180s PEP cache survival',
    compliance: ['NIST FIPS 203/204/205/206', 'NIST IR 8545 HQC', 'ANSSI Phase 2 PQC', 'CNSA 2.0'],
    y: 198,
    accent: '#a855f7',
  },
  {
    id: 'tier-4-mediation',
    code: 'HLD-T4',
    title: 'Warranty-Safe Legacy Bridge, SOAR & SIEM Mediation Bus',
    zone: 'Zero-Void Telemetry & Autonomous Containment Fabric',
    summary:
      'Unifies brownfield OEM-warranted appliances (Cisco, Fortinet, Juniper, IBM z/OS, OT PLCs) via passive TAP/Syslog-TLS/Data-Diode with next-gen OTLP/eBPF into SHA-256 SIEM exports.',
    components: [
      'Zero-Void Legacy Collector (Syslog-TLS / IPFIX / SNMPv3 / Optical TAP)',
      'ARTEX Defensive Control Correlation & SOAR Engine',
      'SIEM JSON Compliance Exporter (ECS 8.11 · Splunk HEC · Sentinel · QRadar)',
      'Out-of-Band EDL & BGP RTBH / EVPN RT-5 Broker',
    ],
    trustBoundary: 'Legacy OEM Zone -> SOC Analytics (Read-Only / Unidirectional Diode)',
    slaTarget: '0 OEM kernel modifications · < 15s EDL/BGP rollback SLA',
    compliance: ['NIS2 24h/72h CSIRT', 'DORA Art. 17', 'ISO 27001 A.8.15'],
    y: 284,
    accent: '#10b981',
  },
  {
    id: 'tier-5-persistence',
    code: 'HLD-T5',
    title: 'Dual Persistence, GraphQL API & WORM Evidence Locker',
    zone: 'ACID Forensic Ledger & Multi-Device SOC State',
    summary:
      'Firebase Firestore with Eight-Pillar security rules for real-time operator presence paired with PostgreSQL 16 + Drizzle ORM, GraphQL API, and SLH-DSA Merkle WORM audit storage.',
    components: [
      'Firebase Firestore + Google OAuth (Eight-Pillar Rules)',
      'PostgreSQL 16 + Drizzle ORM ACID Forensic Ledger',
      'Unified Express API + /api/graphql SDL Endpoint',
      'qg-audit SLH-DSA-SHA2-128s WORM Merkle Evidence Locker',
    ],
    trustBoundary: 'Application Tier -> Encrypted Storage (TLS 1.3 + KEK HSM Wrapping)',
    slaTarget: '250K signed events/sec · 72h NVMe outage buffer · 7-yr WORM',
    compliance: ['DORA Art. 25', 'CERT-In 180d', 'GDPR Sovereign EU'],
    y: 370,
    accent: '#f59e0b',
  },
  {
    id: 'tier-6-quantum-qkd',
    code: 'HLD-T6',
    title: 'Quantum Key Distribution (QKD) Optical & EuroQCI Satellite Plane',
    zone: 'Physics-Based Quantum Channel & ETSI GS QKD 014/015/020 KMS',
    summary:
      'Inter-datacenter metro dark-fiber DV-QKD/CV-QKD, 600 km untrusted-relay MDI-QKD/Twin-Field TF-QKD trunks, and ESA EAGLE-1 / EuroQCI LEO satellite downlinks fused via BSI CatKDF Triple-Hybrid combiner with sub-20 ms failover to NIST ML-KEM-1024 on QBER > 11%.',
    components: [
      'DV-QKD (Decoy-State BB84) & CV-QKD Metro Dark Fiber (< 80 km, 1550 nm / 1310 nm)',
      'MDI-QKD & Twin-Field TF-QKD Long-Haul Backbone (400–600 km untrusted relay)',
      'ESA EAGLE-1 / EuroQCI LEO Optical Ground Station (1,200+ km sovereign link)',
      'qg-qkd-kme ETSI GS QKD 014/015 KMS + BSI CatKDF Triple-Hybrid Key Combiner',
    ],
    trustBoundary: 'Quantum Optical Fiber / LEO Link -> ETSI 014 KMS (QBER > 11% Auto-Failover to ML-KEM-1024)',
    slaTarget: '4.8 Mbps metro SKR · QBER < 2.1% · < 20 ms PQC failover',
    compliance: ['ETSI GS QKD 014/015/020', 'BSI TR-02102 CatKDF', 'EuroQCI / ANSSI PQC+QKD', 'ISO/IEC 23837'],
    y: 456,
    accent: '#ec4899',
  },
  {
    id: 'tier-7-ot-it-quantum-gw',
    code: 'HLD-T7',
    title: 'Bidirectional OT & IT Quantum Gateway (Protocol Rupture · ISA 62443 SL-4)',
    zone: 'Purdue L3.5 Quantum DMZ (Zero TCP Bridge · ML-KEM-1024 · ETSI GS QKD 014)',
    summary:
      'Terminates industrial ModBus/TCP, IEC 60870-5-104, and OPC-UA sessions inside an OpenBSD pledge(2)/unveil(2) protocol-break buffer, seals sanitized telemetry with ML-DSA-87, and re-encrypts IT SOC streams via BSI CatKDF (X25519 + ML-KEM-1024 + ETSI 014) while requiring M-of-N HSM quorum tokens for authorized IT->OT maintenance.',
    components: [
      'qg-ot-rupture-qgw Bidirectional OT<->IT Protocol Rupture & Quantum Re-Encryption Proxy',
      'OpenBSD PF / relayd Zero-Routed Purdue L3.5 Air-Gap Splice (Block FC 05/06/15/16)',
      'BSI CatKDF Triple-Hybrid Trunk (X25519 + ML-KEM-1024 + ETSI GS QKD 014 Optical Pool)',
      'M-of-N ML-DSA-87 HSM Maintenance Quorum Gate & OPC-UA / IEC-104 Deep Schema Sanitizer',
    ],
    trustBoundary: 'OT Zone 0/1 PLCs <-> Purdue L3.5 Quantum Protocol Rupture <-> IT SOC / SIEM',
    slaTarget: 'Zero TCP bridging · < 1.8 ms sanitization & ML-DSA-87 seal · < 20 ms QKD->PQC failover',
    compliance: ['ISA/IEC 62443-3-3 SL-4', 'NIST FIPS 203/204', 'ETSI GS QKD 014', 'ANSSI LPM OIV / NIS2'],
    y: 542,
    accent: '#14b8a6',
  },
];

const HLD_TIERS_FR: HldTierSpec[] = [
  {
    id: 'tier-1-ingress',
    code: 'HLD-T1',
    title: 'Entrée externe, BGP Anycast & Périmètre CTI mondial',
    zone: 'WAN non fiable / Internet DFZ (RFC 6811 RPKI)',
    summary:
      'Routeurs de bordure 100GbE Anycast BGP/ECMP redondés avec retrait BFD 150 ms, validation RPKI ROA, détection automatisée d’ASN/opérateur et filtrage volumétrique XDP.',
    components: [
      'Routeurs Spine FRR/OpenBGPD redondés (AS65100)',
      'Validateur RPKI rpki-client RTR (synchro 15 min)',
      'Moteur de télémétrie ASN & opérateurs de transit',
      'Pré-filtre TCAM SmartNIC 100GbE (28 ns)',
    ],
    trustBoundary: 'Bordure WAN -> DMZ Périmétrique (GTSM TTL=255 + TCP-AO BGP)',
    slaTarget: '200 Gbit/s agrégé · bascule BFD 450 ms · 99,995 % disponibilité',
    compliance: ['NIS2 Art. 21(2)(c)', 'DORA Art. 11', 'RFC 6811 / 8205'],
    y: 26,
    accent: '#f43f5e',
  },
  {
    id: 'tier-2-enforcement',
    code: 'HLD-T2',
    title: 'Pare-feu Multi-OS HA (CARP/pfsync) & Fabrique MPLS / Overlay',
    zone: 'Plan de données (CARP · MPLS/SR-MPLS · VXLAN · GENEVE · BGP EVPN · SRv6 · eBPF)',
    summary:
      'Filtrage haute disponibilité Actif-Actif / CARP combinant OpenBSD PF (CARP + pfsync + MPLS natif mpe0/ldpd), FreeBSD IPFW/VNET (CARP + ng_mpls), Linux eBPF/XDP (mpls_router + garde 0x8847) et VMware NSX-T 4.2 sur dorsales MPLS/SR-MPLS L3VPN, EVPN-VXLAN, GENEVE TLV et SRv6 uSID.',
    components: [
      'Cluster OpenBSD 7.6+ pf(4) CARP + pfsync(4) & MPLS natif mpe(4)/ldpd(8)',
      'Anneau eBPF/XDP Debian 12 1M-LRU (42 Mpps) + filtre anti-spoofing MPLS 0x8847',
      'Jails FreeBSD 14.1 CARP + VNET + ng_mpls / FRR SR-MPLS + Capsicum(4)',
      'VMware NSX-T 4.2 DFW + MPLS L3VPN / BGP EVPN Type-5 / GENEVE TLV',
    ],
    trustBoundary: 'DMZ Périmétrique -> VRF MPLS / Micro-segments / Diode OT Purdue N3.5',
    slaTarget: '84 ns blocage XDP · < 50 ms SR-MPLS TI-LFA · < 1,2 s bascule CARP',
    compliance: ['ANSSI RéCyF', 'LPM OIV', 'IEC 62443-3-3', 'PCI-DSS v4.0.1'],
    y: 112,
    accent: '#38bdf8',
  },
  {
    id: 'tier-3-control',
    code: 'HLD-T3',
    title: 'IAM/PAM Zero-Trust, Plan de contrôle PQC (FIPS 203–206 + HQC) & HSM',
    zone: 'Quorum souverain (FIPS 140-3 N3 · ML-KEM · ML-DSA · SLH-DSA · FN-DSA · HQC)',
    summary:
      'Quorum Raft PDP 3 nœuds (OPA/Rego), PKI post-quantique 4 niveaux sur Open-Source HSM (Nitrokey NetHSM / CrypTech) HA, KEM de secours HQC-192, signatures compactes FN-DSA-1024, SVID SPIFFE/SPIRE et PAM 2-sur-3.',
    components: [
      'Quorum Raft qg-pdp 3 nœuds (85K décisions/s · OPA/Rego WASM)',
      'qg-pki + Double Open-Source HSM (Nitrokey NetHSM / CrypTech) (Racine ML-DSA-87 · FN-DSA-1024 BGPsec)',
      'qg-psk Rotateur OOB ML-KEM-1024 + HQC-192 WireGuard/IKEv2 (300 s)',
      'Fédération IdP SCIM/OIDC + Bastion PAM JIT + CBOM CycloneDX 1.6',
    ],
    trustBoundary: 'Plan de contrôle -> Plan de données (mTLS ML-DSA-65 + X25519MLKEM768)',
    slaTarget: '1,8 ms évaluation · 0,18 ms signature HSM · cache PEP 180 s',
    compliance: ['NIST FIPS 203/204/205/206', 'NIST IR 8545 HQC', 'ANSSI Phase 2 PQC', 'CNSA 2.0'],
    y: 198,
    accent: '#a855f7',
  },
  {
    id: 'tier-4-mediation',
    code: 'HLD-T4',
    title: 'Passerelle OEM sans perte de garantie, SOAR & Bus SIEM',
    zone: 'Télémétrie non intrusive & Confinement autonome',
    summary:
      'Fédère les équipements sous garantie constructeur (Cisco, Fortinet, Juniper, IBM z/OS, automates OT) via TAP optique/Syslog-TLS/Diode avec OTLP/eBPF vers des exports SIEM scellés SHA-256.',
    components: [
      'Collecteur non intrusif (Syslog-TLS / IPFIX / SNMPv3 / TAP Optique)',
      'Moteur de corrélation défensive ARTEX & Playbooks SOAR',
      'Exportateur SIEM JSON (ECS 8.11 · Splunk HEC · Sentinel · QRadar)',
      'Courtier EDL hors bande & BGP RTBH / EVPN RT-5',
    ],
    trustBoundary: 'Zone OEM existante -> Analytique SOC (Lecture seule / Diode)',
    slaTarget: '0 modification noyau OEM · rollback EDL/BGP < 15 s',
    compliance: ['NIS2 24h/72h CSIRT', 'DORA Art. 17', 'ISO 27001 A.8.15'],
    y: 284,
    accent: '#10b981',
  },
  {
    id: 'tier-5-persistence',
    code: 'HLD-T5',
    title: 'Double persistance, API GraphQL & Coffre de preuves WORM',
    zone: 'Registre forensique ACID & État SOC multi-postes',
    summary:
      'Firebase Firestore sécurisé par règles à huit piliers pour la présence SOC temps réel, couplé à PostgreSQL 16 + Drizzle ORM, API GraphQL et archivage WORM signé SLH-DSA.',
    components: [
      'Firebase Firestore + OAuth Google (Règles huit piliers)',
      'PostgreSQL 16 + Drizzle ORM Registre forensique ACID',
      'API Express unifiée + point de terminaison /api/graphql',
      'qg-audit Coffre de preuves WORM Merkle SLH-DSA-SHA2-128s',
    ],
    trustBoundary: 'Couche applicative -> Stockage chiffré (TLS 1.3 + KEK HSM)',
    slaTarget: '250K événements signés/s · tampon NVMe 72 h · WORM 7 ans',
    compliance: ['DORA Art. 25', 'CERT-In 180 j', 'RGPD Souverain UE'],
    y: 370,
    accent: '#f59e0b',
  },
  {
    id: 'tier-6-quantum-qkd',
    code: 'HLD-T6',
    title: 'Plan Optique de Distribution Quantique de Clés (QKD) & Satellite EuroQCI',
    zone: 'Canal quantique physique & KMS ETSI GS QKD 014/015/020',
    summary:
      'Fibre noire métropolitaine DV-QKD/CV-QKD, dorsales longue distance 600 km MDI-QKD/Twin-Field TF-QKD sans relais de confiance et liaisons LEO ESA EAGLE-1 / EuroQCI fusionnées par BSI CatKDF avec bascule < 20 ms vers ML-KEM-1024 si QBER > 11 %.',
    components: [
      'DV-QKD (BB84 états leurres) & CV-QKD fibre noire (< 80 km, 1550 / 1310 nm)',
      'Dorsale longue distance MDI-QKD & TF-QKD (400–600 km sans nœud de confiance)',
      'Station sol optique LEO ESA EAGLE-1 / EuroQCI (> 1 200 km souverain)',
      'qg-qkd-kme KMS ETSI GS QKD 014/015 + Combinateur Triple-Hybride BSI CatKDF',
    ],
    trustBoundary: 'Fibre quantique / Lien LEO -> KMS ETSI 014 (Bascule auto ML-KEM-1024 si QBER > 11 %)',
    slaTarget: '4,8 Mbit/s SKR métro · QBER < 2,1 % · bascule PQC < 20 ms',
    compliance: ['ETSI GS QKD 014/015/020', 'BSI TR-02102 CatKDF', 'EuroQCI / ANSSI PQC+QKD', 'ISO/IEC 23837'],
    y: 456,
    accent: '#ec4899',
  },
  {
    id: 'tier-7-ot-it-quantum-gw',
    code: 'HLD-T7',
    title: 'Passerelle Quantique Bidirectionnelle OT & IT (Rupture Protocolaire · ISA 62443 SL-4)',
    zone: 'DMZ Quantique Purdue N3.5 (Zéro Pont TCP · ML-KEM-1024 · ETSI GS QKD 014)',
    summary:
      'Termine les sessions industrielles ModBus/TCP, IEC 60870-5-104 et OPC-UA dans un tampon de rupture protocolaire OpenBSD pledge(2)/unveil(2), scelle la télémétrie assainie en ML-DSA-87 et rechiffre le flux vers le SOC IT via BSI CatKDF (X25519 + ML-KEM-1024 + ETSI 014), avec quorum HSM M-sur-N obligatoire pour toute maintenance IT->OT.',
    components: [
      'qg-ot-rupture-qgw Proxy Bidirectionnel de Rupture Protocolaire & Rechiffrement Quantique OT<->IT',
      'OpenBSD PF / relayd Coupure Routage Purdue N3.5 (Blocage ModBus FC 05/06/15/16)',
      'Combinaison Triple-Hybride BSI CatKDF (X25519 + ML-KEM-1024 + Pool Optique ETSI QKD 014)',
      'Porte de Maintenance Quorum HSM ML-DSA-87 & Validateur de Schéma OPC-UA / IEC-104',
    ],
    trustBoundary: 'Automates OT Zone 0/1 <-> Rupture Protocolaire Quantique Purdue N3.5 <-> SOC / SIEM IT',
    slaTarget: 'Zéro pont TCP · < 1,8 ms assainissement & scellement ML-DSA-87 · bascule QKD->PQC < 20 ms',
    compliance: ['ISA/IEC 62443-3-3 SL-4', 'NIST FIPS 203/204', 'ETSI GS QKD 014', 'ANSSI LPM OIV / NIS2'],
    y: 542,
    accent: '#14b8a6',
  },
];

const LLD_NETWORK_MATRIX = [
  {
    segment: 'Anycast BGP Underlay',
    vlanOrVni: 'VLAN 100–102 / AS65100',
    cidrOrPrefix: '10.250.0.0/24 · fc00:aeg0::/48',
    protocolPort: 'TCP/179 (TCP-AO) · UDP/3784 (BFD 150ms)',
    crypto: 'RPKI RTR TLS (TCP/8283) · GTSM TTL=255',
    failSafe: '3 missed BFD frames (450ms) withdraws ECMP VIP',
  },
  {
    segment: 'CARP + pfsync HA Link',
    vlanOrVni: 'VLAN 4090 (Dedicated Sync)',
    cidrOrPrefix: '172.31.254.0/29 (Point-to-Point)',
    protocolPort: 'IP Proto 112 (CARP) · IP Proto 240 (pfsync)',
    crypto: 'IPsec ESP AES-256-GCM transport between HA peers',
    failSafe: 'Hot-Standby promotes in < 1.2s with full state table',
  },
  {
    segment: 'MPLS / SR-MPLS L3VPN Backbone',
    vlanOrVni: 'SRGB 16000–23999 · mpe0 / rdomain 10',
    cidrOrPrefix: '10.250.10.0/24 · MPLS Label 10042',
    protocolPort: 'EtherType 0x8847 (MPLS) · TCP/UDP 646 (ldpd) · MP-BGP VPNv4',
    crypto: 'IEEE 802.1AE MACsec (AES-256-GCM-XPN) + RFC 5925 TCP-AO',
    failSafe: 'SR-MPLS TI-LFA reroutes < 50ms; untrusted edge drops external 0x8847 labels',
  },
  {
    segment: 'Multi-Tenant EVPN-VXLAN',
    vlanOrVni: 'L3 VNI 10440 · L2 VNIs 20001–20400',
    cidrOrPrefix: '10.40.0.0/16 · RT 65100:10440',
    protocolPort: 'UDP/4789 (VXLAN) · MP-BGP EVPN RT-2/RT-5',
    crypto: 'IEEE 802.1AE MACsec (AES-256-GCM-XPN) on leaf uplinks',
    failSafe: 'EVPN RT-5 prefix withdraw isolates compromised tenant VRF',
  },
  {
    segment: 'GENEVE Security Overlay',
    vlanOrVni: 'VNI 0x28c8 · TLV Class 0x0108',
    cidrOrPrefix: '10.44.0.0/16 (NSX-T / OVN TEP Pool)',
    protocolPort: 'UDP/6081 (GENEVE Option-TLV Type 0x81 C=1)',
    crypto: 'NSX Federation TLS 1.3 + TPM 2.0 host attestation',
    failSafe: 'Fail-closed drop on unrecognized Critical (C=1) TLV (RFC 8926 §3.5)',
  },
  {
    segment: 'SRv6 uSID Next-Gen Fabric',
    vlanOrVni: 'uSID Block fc00:aeg1::/32',
    cidrOrPrefix: 'fc00:aeg1:0100::/48 (End.DT4 / Drop-SID)',
    protocolPort: 'IPv6 Next-Header 43 (SRH RFC 8754 / 8986)',
    crypto: 'WireGuard OOB ML-KEM-1024 PSK (UDP/51820, 300s)',
    failSafe: 'Atomic route swap to Drop-SID vrftable 999 in < 50ms',
  },
  {
    segment: 'Control Quorum & HSM Bus',
    vlanOrVni: 'VLAN 200 (Management Enclave)',
    cidrOrPrefix: '10.200.10.0/24',
    protocolPort: 'TCP/443 (PQC TLS) · TCP/1792 (NTLS HSM) · TCP/4222 (NATS)',
    crypto: 'X25519MLKEM768 + ML-DSA-65 mTLS · PKCS#11 v3.0',
    failSafe: '180s local PEP policy cache survives Raft leader election',
  },
  {
    segment: 'Legacy OEM & OT Mediation',
    vlanOrVni: 'VLAN 350 (Purdue L3.5 DMZ)',
    cidrOrPrefix: '10.35.0.0/24 (Unidirectional Diode)',
    protocolPort: 'TCP/6514 (Syslog-TLS) · UDP/4739 (IPFIX) · UDP/161 (SNMPv3)',
    crypto: 'TLS 1.3 Mutual Auth + SNMPv3 AuthPriv (SHA-256/AES-128)',
    failSafe: 'Optical TAP & diode guarantee zero write-back to OEM/PLC assets',
  },
  {
    segment: 'SIEM & Persistence Tier',
    vlanOrVni: 'VLAN 210 (SOC Data Lake)',
    cidrOrPrefix: '10.210.0.0/24',
    protocolPort: 'TCP/9200 (Elastic) · TCP/8088 (Splunk HEC) · TCP/5432 (PG16)',
    crypto: 'TLS 1.3 + SHA-256 JSON Payload Seal + SLH-DSA Merkle Anchor',
    failSafe: '72h encrypted NVMe ring buffer replays logs on SIEM outage',
  },
  {
    segment: 'Optical QKD & ETSI 014 KMS Plane',
    vlanOrVni: '1550 nm C-Band / 1310 nm O-Band · VLAN 220 (KMS)',
    cidrOrPrefix: '10.220.14.0/24 · Point-to-Point Dark Fiber',
    protocolPort: 'TCP/443 mTLS (/api/v1/keys/{sae_id}/enc_keys) · ETSI GS QKD 014/015',
    crypto: 'DV-QKD / CV-QKD / TF-QKD + BSI CatKDF (X25519 || ML-KEM-1024 || QKD)',
    failSafe: 'QBER > 11% (Shor-Preskill) or fiber cut triggers < 20ms failover to ML-KEM-1024 + HQC-192',
  },
  {
    segment: 'EuroQCI / EAGLE-1 LEO Satellite QKD',
    vlanOrVni: 'Optical OGS Downlink · VRF-QKD-SAT (AS65199)',
    cidrOrPrefix: 'fc00:aeg9:qkd::/48 (Sovereign OGS Relay)',
    protocolPort: 'ETSI GS QKD 015 SDN-QKD · ETSI GS QKD 020 Multi-KMS · 1550 nm OGS',
    crypto: 'LEO Trusted-Relay QKD + ML-DSA-87 Ephemeris & OGS Attestation',
    failSafe: 'Cloud-cover optical occlusion drains HSM KMS buffer & auto-switches to ML-KEM-1024 IPsec',
  },
  {
    segment: 'OT Zone 0/1 SCADA/ModBus Ingress (Purdue L0–L2)',
    vlanOrVni: 'VLAN 620 (Isolated OT Cell · ix0)',
    cidrOrPrefix: '10.62.10.0/24 (Non-Routable from IT)',
    protocolPort: 'TCP/502 (ModBus) · TCP/2404 (IEC-104) · TCP/4840 (OPC-UA)',
    crypto: 'Local OpenBSD PF rdr-to loopback sanitizer; zero direct IT TCP route',
    failSafe: 'Hard drop on FC 05/06/15/16 writes; PLC cell continues autonomous safety loop',
  },
  {
    segment: 'OT↔IT Quantum Protocol Rupture DMZ (Purdue L3.5)',
    vlanOrVni: 'VLAN 625 (Quantum Gateway DMZ · ix1 / vlan220)',
    cidrOrPrefix: '10.62.25.0/24 -> 10.200.50.10/32 (IT SOC)',
    protocolPort: 'TCP/8443 (PQC JSON Telemetry) · TCP/443 (ETSI GS QKD 014 KMS)',
    crypto: 'BSI CatKDF (X25519 + ML-KEM-1024 + ETSI 014) + ML-DSA-87 Frame Seal',
    failSafe: 'QBER > 11% switches to ML-KEM-1024 + HQC-192 in < 20ms; IT->OT denied without M-of-N HSM token',
  },
];

const LLD_DAEMON_SPECS = [
  {
    component: 'qg-pep (Edge Enforcement, CARP & MPLS)',
    runtime: 'OpenBSD 7.6+ (pf/CARP/mpe0/ldpd) & Linux 6.8+ (eBPF/XDP + mpls_router)',
    interfaceApi: 'Netlink BPF Map API · pfctl / ldpctl · OpenSSL 3.3 OQS',
    memoryBudget: '1M LRU flow entries (~192 MB pinned BPF map) + 1M MPLS labels',
    latencyBudget: '84 ns XDP_DROP · < 50ms SR-MPLS TI-LFA · < 1.2s CARP takeover',
    concurrency: 'Per-CPU lockless XDP rings + RSS queue affinity + rdomain VRF isolation',
  },
  {
    component: 'qg-pdp (Policy & Risk Engine)',
    runtime: 'Go / Rust 3-Node Raft Cluster · OPA/Rego WASM',
    interfaceApi: 'gRPC mTLS /v1/evaluate · SPIFFE Workload API',
    memoryBudget: '512 MB resident policy bundle + 64 MB risk graph cache',
    latencyBudget: '1.8 ms p99 policy decision · 0.1 ms PEP local cache hit',
    concurrency: '85,000 decisions/sec cluster-wide (stateless read replicas)',
  },
  {
    component: 'qg-pki (4-Tier PQC CA)',
    runtime: 'Online Issuing CA + Air-Gapped ML-DSA-87 Root Ceremony',
    interfaceApi: 'ACMEv2 mTLS · PKCS#11 v3.0 (Open-Source HSM (Nitrokey NetHSM / CrypTech) HA)',
    memoryBudget: '256 MB (zero private key material in host RAM)',
    latencyBudget: '0.18 ms ML-DSA-65 signature · 15m OCSP staple refresh',
    concurrency: '36,000 PQC signatures/sec across 3-HSM HA pool',
  },
  {
    component: 'qg-psk (OOB Quantum Rotator)',
    runtime: 'Hardened Systemd/rc.d Daemon · explicit_bzero() heap scrub',
    interfaceApi: 'WireGuard Netlink (WG_CMD_SET_DEVICE) · iked(8) control sock',
    memoryBudget: '32 MB locked mlockall() pages (zero swap)',
    latencyBudget: '0.06 ms ML-KEM-1024 encaps · 300s zero-drop rekey',
    concurrency: 'Up to 10,000 peer tunnels rotated per 5-minute epoch',
  },
  {
    component: 'server.ts (Unified Control API)',
    runtime: 'Node.js / Express + Drizzle ORM (PG16) + Vite SPA',
    interfaceApi: 'REST /api/live-security/asn-bgp · POST /api/graphql · SSE',
    memoryBudget: '512 MB container ceiling · pooled pg.Pool (max 20 conns)',
    latencyBudget: '< 45 ms GraphQL resolver · < 180 ms live RIPEstat BGP proxy',
    concurrency: 'Non-blocking async I/O + deterministic fallback snapshot cache',
  },
  {
    component: 'qg-audit (WORM Evidence Signer)',
    runtime: 'Append-Only Log Aggregator + Dual-Region S3 Object Lock',
    interfaceApi: 'NATS JetStream mTLS · NTS RFC 8915 Time Sync',
    memoryBudget: '1 GB batch window + 72h encrypted NVMe spool',
    latencyBudget: '4.2 ms async Merkle commit · 60s SLH-DSA-128s root seal',
    concurrency: '250,000 signed telemetry events/sec sustained',
  },
  {
    component: 'qg-qkd-kme (ETSI 014/015 KMS & CatKDF)',
    runtime: 'Rust / OpenBSD pledge(2) · FIPS 140-3 L3 HSM Key Pool',
    interfaceApi: 'ETSI GS QKD 014 REST mTLS · ETSI 015 SDN-QKD · RFC 9370 IKEv2 PPK',
    memoryBudget: '128 MB mlockall() quantum key ring buffer (zero swap)',
    latencyBudget: '0.9 ms ETSI 014 key fetch · < 20 ms QBER-triggered PQC failover',
    concurrency: '4.8 Mbps metro Secret Key Rate (SKR) feeding 4,096 MACsec / IPsec SAs',
  },
  {
    component: 'qg-ot-rupture-qgw (Bidirectional OT↔IT Quantum Gateway)',
    runtime: 'OpenBSD 7.6+ pledge(2)/unveil(2) + pf(4)/relayd(8) Dual-NIC Air-Gap Splice',
    interfaceApi: 'ModBus/IEC-104/OPC-UA Local Listener · ETSI 014 KMS · ML-DSA-87 HSM Signer',
    memoryBudget: '64 MB mlockall() sanitized frame ring + zero cross-domain socket table',
    latencyBudget: '< 1.8 ms protocol strip, schema verify & CatKDF re-encapsulation',
    concurrency: '18,500 sanitized OT/SCADA telemetry frames/sec with 0 TCP routing leakage',
  },
];

const LLD_CRYPTO_SPECS = [
  {
    primitive: 'Edge TLS 1.3 Key Exchange',
    algorithm: 'Hybrid X25519 + NIST FIPS 203 ML-KEM-768',
    keyOrSigSize: '1,184 B pubkey · 1,088 B ciphertext',
    rotation: 'Ephemeral per-handshake · 0-RTT strictly disabled',
    custody: 'HSM / TPM 2.0 sealed STEK rotated every 4h',
  },
  {
    primitive: 'Service-to-Service & JWT Auth',
    algorithm: 'Hybrid ECDSA P-384 + NIST FIPS 204 ML-DSA-65',
    keyOrSigSize: '1,952 B pubkey · 3,309 B signature',
    rotation: '1h SPIFFE SVIDs · 3m normal / 30s elevated-risk JWT',
    custody: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (CKA_EXTRACTABLE=FALSE)',
  },
  {
    primitive: 'WAN / OT Tunnel Transport',
    algorithm: 'WireGuard Noise_IKpsk2 + OOB ML-KEM-1024 PSK & RFC 9370 IKEv2',
    keyOrSigSize: '1,568 B pubkey · 256-bit HKDF-SHA384 PSK',
    rotation: '300 seconds out-of-band Netlink injection + explicit_bzero()',
    custody: 'Ephemeral HSM-seeded entropy · zero disk persistence',
  },
  {
    primitive: 'Forensic Log & SIEM Integrity',
    algorithm: 'SHA-256 / SHA-384 Merkle Tree + NIST FIPS 205 SLH-DSA-SHA2-128s',
    keyOrSigSize: '7,856 B stateless hash-based signature',
    rotation: 'Signed every 60s + per-export SIEM JSON payload digest',
    custody: 'Dedicated HSM audit signing slot + WORM Object Lock',
  },
  {
    primitive: 'Triple-Hybrid Inter-DC Trunk (BSI CatKDF)',
    algorithm: 'X25519 + NIST FIPS 203 ML-KEM-1024 + ETSI GS QKD 014 (HKDF-SHA384)',
    keyOrSigSize: '1,568 B KEM + 256-bit QKD PSK -> 512-bit composite IKM',
    rotation: 'Every 60s or 64 GB transferred · zero-drop MACsec / IKEv2 rekey',
    custody: 'ETSI 014 KME optical pool + Open-Source HSM (Nitrokey NetHSM / CrypTech) hardware mixer',
  },
  {
    primitive: 'Non-Lattice Backup KEM (Crypto-Agility)',
    algorithm: 'NIST IR 8545 HQC-192 (Code-Based Quasi-Cyclic KEM)',
    keyOrSigSize: '4,522 B pubkey · 9,026 B ciphertext',
    rotation: 'Hot-standby dual-KEM policy switch in < 5 min via CycloneDX CBOM',
    custody: 'FIPS 140-3 L3 HSM + OpenSSL 3.3 / OQS-Provider agile profile',
  },
  {
    primitive: 'Compact Routing & RPKI PQC Signatures',
    algorithm: 'NIST FIPS 206 FN-DSA-1024 (FALCON) + ML-DSA-87 Root Anchor',
    keyOrSigSize: '1,793 B pubkey · 1,280 B compact signature (BGPsec / DNSSEC fit)',
    rotation: '15m RPKI ROA sync · 90d sub-CA rotation',
    custody: 'Air-gapped HSM root ceremony + online FIPS 140-3 signing partition',
  },
  {
    primitive: 'OT↔IT Protocol Rupture Telemetry Seal & Maintenance Auth',
    algorithm: 'BSI CatKDF (X25519 + ML-KEM-1024 + ETSI 014 QKD) + M-of-N ML-DSA-87 Quorum',
    keyOrSigSize: '1,568 B KEM + 4,627 B ML-DSA-87 seal · 256-bit QKD PSK',
    rotation: 'Per-epoch 60s CatKDF session rekey · 15m ephemeral IT->OT maintenance tokens',
    custody: 'Purdue L3.5 FIPS 140-3 L3 HSM partition + ETSI 014 optical KME pool',
  },
];

const TRACEABILITY_ROWS = [
  {
    hldId: 'HLD-T1',
    hldCapability: 'Anycast BGP & Automated ASN Origin Detection',
    lldId: 'LLD-NET-01',
    lldArtifact: 'FRR/OpenBGPD AS65100 + /api/live-security/asn-bgp + RPKI RTR',
    failureSafe: 'Falls back to authoritative BGP snapshot & withdraws VIP in 450ms',
    verification: 'Automated BGP Sweep Matrix + Interactive World Map Peer Arcs',
  },
  {
    hldId: 'HLD-T2',
    hldCapability: 'Multi-OS Firewall HA (CARP/pfsync) & MPLS / Overlay Isolation',
    lldId: 'LLD-DAT-02',
    lldArtifact: 'CARP/pfsync VLAN 4090 · MPLS/SR-MPLS (mpe0/ldpd/TI-LFA) · XDP 1M LRU · EVPN RT-5 · GENEVE TLV 0x0108 · SRv6 uSID',
    failureSafe: '< 50ms SR-MPLS TI-LFA + Fail-closed Critical TLV drop + < 1.2s CARP takeover',
    verification: 'RFC 7348/8926 Wire Inspector + Matrix of Flows Compliance Verifier',
  },
  {
    hldId: 'HLD-T3',
    hldCapability: 'Zero-Trust IAM/PAM & Post-Quantum Key Custody (FIPS 203–206 + HQC)',
    lldId: 'LLD-CTL-03',
    lldArtifact: 'qg-pdp Raft Quorum · Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 · HQC-192 · FN-DSA-1024',
    failureSafe: '180s local PEP allowlist cache + secondary HSM slot + < 5m HQC KEM pivot',
    verification: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Matrix + CycloneDX 1.6 CBOM Expiry Audit',
  },
  {
    hldId: 'HLD-T4',
    hldCapability: 'Warranty-Safe Legacy OEM & Next-Gen SIEM Ingestion',
    lldId: 'LLD-MED-04',
    lldArtifact: 'Syslog-TLS 6514 · Optical TAP · Data-Diode · ECS/HEC/ASIM/QRadar JSON',
    failureSafe: 'Zero OEM kernel edits + < 15s EDL/RTBH rollback without appliance reboot',
    verification: 'SHA-256 SIEM JSON Compliance Receipt (`ZERO_VOID_COMPLIANT`)',
  },
  {
    hldId: 'HLD-T5',
    hldCapability: 'Dual Persistence & Statutory WORM Evidence Vault',
    lldId: 'LLD-PER-05',
    lldArtifact: 'Firestore Eight-Pillar Rules + PostgreSQL 16 Drizzle + SLH-DSA Merkle',
    failureSafe: '72h NVMe encrypted spool reconciles Merkle chain after WAN partition',
    verification: 'GraphQL SDL Playground + DORA/NIS2 Evidence Locker Audit Hash',
  },
  {
    hldId: 'HLD-T6',
    hldCapability: 'Optical DV/CV/TF-QKD, EuroQCI LEO Satellite & BSI CatKDF Combiner',
    lldId: 'LLD-QKD-06',
    lldArtifact: 'qg-qkd-kme ETSI GS QKD 014/015/020 · 1550 nm Dark Fiber · OGS Relay · HKDF-SHA384',
    failureSafe: 'QBER > 11% (Shor-Preskill) or cloud occlusion auto-switches to ML-KEM-1024 in < 20ms',
    verification: 'ETSI 014 KMS Secret Key Rate Telemetry + CatKDF Triple-Hybrid Proof',
  },
  {
    hldId: 'HLD-T7',
    hldCapability: 'Bidirectional OT & IT Quantum Gateway (ISA 62443 SL-4 Protocol Rupture)',
    lldId: 'LLD-OTQ-07',
    lldArtifact: 'qg-ot-rupture-qgw + OpenBSD PF/relayd VLAN 620/625 + BSI CatKDF + M-of-N ML-DSA-87',
    failureSafe: 'Zero TCP bridging between OT/IT; drops rogue ModBus FC 05/06/15/16 & fails over QKD->PQC in < 20ms',
    verification: 'Vimana Sovereign Suite OT & IT Quantum Gateway Workbench + Live QBER Failover Drill',
  },
];

interface ArchitectureHldLldBlueprintPanelProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

export const ArchitectureHldLldBlueprintPanel: React.FC<
  ArchitectureHldLldBlueprintPanelProps
> = ({ firewalls, edrSensors }) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [viewMode, setViewMode] = useState<DesignViewMode>('hld');
  const [selectedTierId, setSelectedTierId] = useState<string>(HLD_TIERS[6].id);
  const [lldTab, setLldTab] = useState<LldSectionTab>('crypto_sequences');
  const [traceSearch, setTraceSearch] = useState<string>('');
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const hldSvgRef = useRef<SVGSVGElement | null>(null);

  const activeHldTiers = useMemo(() => (isFr ? HLD_TIERS_FR : HLD_TIERS), [isFr]);

  const selectedTier = useMemo(
    () => activeHldTiers.find((t) => t.id === selectedTierId) || activeHldTiers[0],
    [activeHldTiers, selectedTierId]
  );

  const filteredTraceRows = useMemo(() => {
    const q = traceSearch.trim().toLowerCase();
    if (!q) return TRACEABILITY_ROWS;
    return TRACEABILITY_ROWS.filter(
      (r) =>
        r.hldId.toLowerCase().includes(q) ||
        r.hldCapability.toLowerCase().includes(q) ||
        r.lldId.toLowerCase().includes(q) ||
        r.lldArtifact.toLowerCase().includes(q) ||
        r.verification.toLowerCase().includes(q)
    );
  }, [traceSearch]);

  const svgPal = useMemo(() => {
    if (isSocLight) {
      return {
        bg: '#f8fafc',
        grid: '#e2e8f0',
        cardBg: '#ffffff',
        cardSelected: '#eff6ff',
        border: '#cbd5e1',
        textPrimary: '#0f172a',
        textSecondary: '#334155',
        textMuted: '#64748b',
        arrow: '#0284c7',
      };
    }
    return {
      bg: '#020617',
      grid: '#0f172a',
      cardBg: '#0b1224',
      cardSelected: '#0f1f3d',
      border: '#1e293b',
      textPrimary: '#f1f5f9',
      textSecondary: '#cbd5e1',
      textMuted: '#94a3b8',
      arrow: '#38bdf8',
    };
  }, [isSocLight]);

  const showNotice = (msg: string) => {
    setExportNotice(msg);
    setTimeout(() => setExportNotice(null), 3200);
  };

  const handleDownloadHldSvg = () => {
    const svg = hldSvgRef.current;
    if (!svg) return;
    const raw = new XMLSerializer().serializeToString(svg);
    const withNs = raw.includes('xmlns=')
      ? raw
      : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    const blob = new Blob([withNs], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_hld_7tier_pqc_qkd_ot_it_quantum_gw_${new Date().toISOString().slice(0, 10)}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotice(
      isFr
        ? 'Plan vectoriel HLD 7 niveaux (PQC, QKD & Passerelle Quantique OT/IT) téléchargé (.svg).'
        : 'Downloaded HLD 7-Tier PQC, QKD & OT/IT Quantum Gateway vector blueprint (.svg).'
    );
  };

  const handleDownloadMarkdownPack = () => {
    const md = [
      isFr
        ? '# AegisCore XDR — Spécification Architecture HLD & LLD 7 Niveaux (PQC FIPS 203–206, HQC, QKD ETSI 014/015 & Passerelle Quantique OT/IT)'
        : '# AegisCore XDR — 7-Tier High-Level Design (HLD) & Low-Level Design (LLD) Specification (PQC FIPS 203–206, HQC, QKD ETSI 014/015 & OT/IT Quantum Gateway)',
      `Exported UTC: ${new Date().toISOString()}`,
      `Live Fleet Baseline: ${firewalls.length} Firewall Gateways · ${edrSensors.length} Kernel EDR Sensors`,
      '',
      '## Part 1: High-Level Design (HLD) — 7-Tier Quantum-Safe Reference Architecture (incl. PQC, Optical/LEO QKD & Bidirectional OT/IT Quantum Gateway)',
      ...HLD_TIERS.map(
        (t) =>
          `### ${t.code}: ${t.title}\n- **Zone:** ${t.zone}\n- **Summary:** ${t.summary}\n- **Core Components:** ${t.components.join('; ')}\n- **Trust Boundary:** ${t.trustBoundary}\n- **SLA Target:** ${t.slaTarget}\n- **Compliance:** ${t.compliance.join(', ')}\n`
      ),
      '## Part 2: Low-Level Design (LLD) — Network, Overlay, Optical QKD & EuroQCI Matrix',
      '| Segment | VLAN / VNI / Wavelength | CIDR / Prefix | Protocols & Ports | Crypto / QKD / Auth | Fail-Safe Behavior |',
      '| :--- | :--- | :--- | :--- | :--- | :--- |',
      ...LLD_NETWORK_MATRIX.map(
        (n) =>
          `| ${n.segment} | ${n.vlanOrVni} | ${n.cidrOrPrefix} | ${n.protocolPort} | ${n.crypto} | ${n.failSafe} |`
      ),
      '',
      '## Part 3: Low-Level Design (LLD) — Daemons, Kernel Internals & ETSI QKD KMS',
      ...LLD_DAEMON_SPECS.map(
        (d) =>
          `- **${d.component}** (${d.runtime}) — API: ${d.interfaceApi} | Memory: ${d.memoryBudget} | Latency: ${d.latencyBudget} | Concurrency: ${d.concurrency}`
      ),
      '',
      '## Part 4: Low-Level Design (LLD) — PQC (FIPS 203–206, HQC) & BSI CatKDF Triple-Hybrid QKD Primitives',
      ...LLD_CRYPTO_SPECS.map(
        (c) =>
          `- **${c.primitive}**: ${c.algorithm} | Footprint: ${c.keyOrSigSize} | Rotation: ${c.rotation} | Custody: ${c.custody}`
      ),
      '',
      '## Part 5: HLD -> LLD Traceability Matrix',
      ...TRACEABILITY_ROWS.map(
        (r) =>
          `- **${r.hldId} (${r.hldCapability}) -> ${r.lldId}**: ${r.lldArtifact} | Fail-Safe: ${r.failureSafe} | Verification: ${r.verification}`
      ),
    ].join('\n');

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_hld_lld_pqc_qkd_pack_${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotice(
      isFr
        ? 'Spécification complète HLD & LLD (PQC + QKD) téléchargée (.md).'
        : 'Downloaded complete HLD & LLD PQC + QKD engineering specification (.md).'
    );
  };

  const handleDownloadJsonSpec = () => {
    const payload = {
      schema_version: 'aegiscore.hld_lld_pqc_qkd_architecture.v2',
      exported_at_utc: new Date().toISOString(),
      quantum_readiness_profile: {
        pqc_standards: ['NIST FIPS 203 (ML-KEM)', 'NIST FIPS 204 (ML-DSA)', 'NIST FIPS 205 (SLH-DSA)', 'NIST FIPS 206 (FN-DSA)', 'NIST IR 8545 (HQC-192)'],
        qkd_standards: ['ETSI GS QKD 014 (REST KMS)', 'ETSI GS QKD 015 (SDN-QKD)', 'ETSI GS QKD 020 (Multi-KMS)', 'ISO/IEC 23837', 'ESA EAGLE-1 / EuroQCI'],
        key_combiner: 'BSI TR-02102 CatKDF (X25519 || ML-KEM-1024 || ETSI-014-QKD via HKDF-SHA384)',
        qber_failover_threshold: '11% Shor-Preskill (< 20ms automatic failover to pure ML-KEM-1024 + HQC-192)',
      },
      fleet_context: {
        firewalls_count: firewalls.length,
        edr_sensors_count: edrSensors.length,
      },
      hld_tiers: HLD_TIERS,
      lld_network_overlay_matrix: LLD_NETWORK_MATRIX,
      lld_daemons_kernel: LLD_DAEMON_SPECS,
      lld_cryptography_pqc_qkd: LLD_CRYPTO_SPECS,
      hld_to_lld_traceability: TRACEABILITY_ROWS,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_hld_lld_pqc_qkd_spec_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotice(
      isFr
        ? 'Spécification structurée HLD & LLD PQC + QKD exportée (.json).'
        : 'Exported structured HLD & LLD PQC + QKD architecture specification (.json).'
    );
  };

  return (
    <section
      aria-label="High-Level Design (HLD) and Low-Level Design (LLD) Architecture Workbench"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-5"
    >
      {/* Header & Mode Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="text-cyan-400 font-bold inline-flex items-center gap-1.5">
              <Layers className="w-4 h-4 shrink-0" />
              <span>
                {isFr
                  ? 'Architecture Entreprise · Dossier HLD & LLD (PQC FIPS 203–206 + QKD ETSI 014/015)'
                  : 'Enterprise Architecture · High-Level Design (HLD) & Low-Level Design (LLD) · PQC & QKD'}
              </span>
            </span>
            <span className="text-slate-600" aria-hidden="true">
              ·
            </span>
            <span className="text-[11px] text-emerald-400">
              {isFr
                ? '7 Niveaux HLD (dont Passerelle Quantique OT/IT) · 12 Segments LLD · Traçabilité complète'
                : '7 HLD Tiers (incl. OT & IT Quantum Gateway) · 12 LLD Network/QKD Segments · Full Traceability'}
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-4xl">
            {isFr
              ? 'Documentation complète d’architecture couvrant les 7 niveaux de confiance (HLD) jusqu’aux VLANs, VNI VXLAN/GENEVE, blocs SRv6 uSID, cartes eBPF/XDP, primitives post-quantiques NIST (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC-192), liens QKD ETSI 014/015 et Passerelle Quantique Bidirectionnelle OT & IT ISA 62443 SL-4 (LLD).'
              : 'Complete system design documentation spanning executive 7-tier trust boundaries (HLD) down to exact VLANs, VXLAN/GENEVE VNIs, SRv6 uSID blocks, eBPF/XDP maps, NIST PQC suites (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC-192), optical/EuroQCI QKD ETSI 014/015 trunks, and the Bidirectional OT & IT Quantum Gateway (ISA 62443 SL-4 Protocol Rupture).'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
            role="tablist"
            aria-label={isFr ? 'Basculer entre HLD, LLD et Traçabilité' : 'Switch between HLD, LLD, and Traceability Matrix'}
          >
            {(
              [
                { id: 'hld', label: isFr ? 'HLD · Architecture 7 Niveaux' : 'HLD · 7-Tier Design' },
                { id: 'lld', label: isFr ? 'LLD · PQC, QKD & OT/IT' : 'LLD · PQC, QKD & OT/IT' },
                { id: 'traceability', label: isFr ? 'Matrice HLD → LLD' : 'HLD → LLD Traceability' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={viewMode === tab.id}
                onClick={() => setViewMode(tab.id)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  viewMode === tab.id
                    ? 'bg-cyan-950 text-cyan-200 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleDownloadMarkdownPack}
            className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <FileText className="w-3.5 h-3.5 shrink-0" />
            <span>{isFr ? 'Exporter HLD/LLD (.md)' : 'Export HLD/LLD (.md)'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadJsonSpec}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
            <span>{isFr ? 'Exporter JSON' : 'Export JSON'}</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="p-2.5 rounded-lg bg-emerald-950/40 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* VIEW 1: HIGH-LEVEL DESIGN (HLD) */}
      {viewMode === 'hld' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
          {/* Interactive 7-Tier HLD Vector Diagram (incl. HLD-T6 QKD & HLD-T7 OT & IT Quantum Gateway) */}
          <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2 text-xs font-mono">
              <span className="text-slate-200 font-semibold">
                {isFr
                  ? 'Architecture HLD 7 Niveaux & Frontières de Confiance — incl. PQC, QKD & Passerelle Quantique OT/IT (Cliquer un niveau)'
                  : 'HLD 7-Tier Reference Architecture & Trust Boundaries — incl. PQC, QKD & OT/IT Quantum Gateway (Click Any Tier)'}
              </span>
              <button
                type="button"
                onClick={handleDownloadHldSvg}
                className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 shrink-0" />
                <span>{isFr ? 'Télécharger SVG' : 'Download SVG'}</span>
              </button>
            </div>

            <div className="p-3 flex-1 flex items-center justify-center">
              <svg
                ref={hldSvgRef}
                data-theme-aware="true"
                viewBox="0 0 920 640"
                className="w-full h-auto block select-none"
                role="img"
                aria-label="AegisCore XDR High-Level Design 7-Tier Quantum-Safe PQC, QKD and OT/IT Quantum Gateway Enterprise Architecture Diagram"
              >
                <defs>
                  <pattern id="hld-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                    <path
                      d="M 24 0 L 0 0 0 24"
                      fill="none"
                      stroke={svgPal.grid}
                      strokeWidth="0.7"
                    />
                  </pattern>
                  <marker
                    id="hldArrowDown"
                    viewBox="0 0 10 10"
                    refX="8"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto"
                  >
                    <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={svgPal.arrow} />
                  </marker>
                </defs>

                <rect width="920" height="640" fill={svgPal.bg} />
                <rect width="920" height="640" fill="url(#hld-grid)" />

                {/* Inter-Tier Trust Boundary Connectors */}
                {[0, 1, 2, 3, 4, 5].map((i) => {
                  const y1 = activeHldTiers[i].y + 68;
                  const y2 = activeHldTiers[i + 1].y - 2;
                  return (
                    <g key={`conn-${i}`}>
                      <line
                        x1="280"
                        y1={y1}
                        x2="280"
                        y2={y2}
                        stroke={svgPal.arrow}
                        strokeWidth="1.5"
                        strokeDasharray="4 3"
                        markerEnd="url(#hldArrowDown)"
                      />
                      <line
                        x1="640"
                        y1={y1}
                        x2="640"
                        y2={y2}
                        stroke={svgPal.arrow}
                        strokeWidth="1.5"
                        strokeDasharray="4 3"
                        markerEnd="url(#hldArrowDown)"
                      />
                    </g>
                  );
                })}

                {/* 6 Interactive HLD Tier Layers */}
                {activeHldTiers.map((tier) => {
                  const isSelected = tier.id === selectedTier.id;
                  return (
                    <g
                      key={tier.id}
                      onClick={() => setSelectedTierId(tier.id)}
                      style={{ cursor: 'pointer' }}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect ${tier.code} ${tier.title}`}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedTierId(tier.id);
                        }
                      }}
                    >
                      <rect
                        x={24}
                        y={tier.y}
                        width={872}
                        height={68}
                        rx={9}
                        fill={isSelected ? svgPal.cardSelected : svgPal.cardBg}
                        stroke={isSelected ? tier.accent : svgPal.border}
                        strokeWidth={isSelected ? 2 : 1.2}
                      />
                      <text
                        x={40}
                        y={tier.y + 23}
                        fontSize="11"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={800}
                        fill={tier.accent}
                      >
                        {tier.code}
                      </text>
                      <text
                        x={106}
                        y={tier.y + 23}
                        fontSize="12.5"
                        fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
                        fontWeight={700}
                        fill={svgPal.textPrimary}
                      >
                        {tier.title}
                      </text>
                      <text
                        x={880}
                        y={tier.y + 22}
                        textAnchor="end"
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, monospace"
                        fill={svgPal.textMuted}
                      >
                        {tier.slaTarget}
                      </text>
                      <text
                        x={40}
                        y={tier.y + 44}
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                        fill={svgPal.textSecondary}
                      >
                        {tier.components.join('  ·  ').slice(0, 122)}
                      </text>
                      <text
                        x={40}
                        y={tier.y + 59}
                        fontSize="9"
                        fontFamily="JetBrains Mono, monospace"
                        fill={svgPal.textMuted}
                      >
                        Trust Boundary: {tier.trustBoundary}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>

          {/* Right Inspector: Selected HLD Tier Detail & Non-Functional Requirements */}
          <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
                <div>
                  <div className="text-[11px] font-mono text-cyan-400 font-bold">
                    {selectedTier.code} · {selectedTier.zone}
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5">{selectedTier.title}</h3>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{selectedTier.summary}</p>

              <div className="space-y-1.5">
                <div className="text-[11px] font-mono text-slate-400 font-semibold">
                  {isFr ? 'Sous-systèmes clés du niveau' : 'Core Subsystems in Tier'}
                </div>
                <ul className="space-y-1.5 text-xs font-mono text-slate-200">
                  {selectedTier.components.map((comp) => (
                    <li key={comp} className="flex items-start gap-2">
                      <span className="text-cyan-400 shrink-0">-</span>
                      <span>{comp}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="pt-2.5 border-t border-slate-800 space-y-2 text-xs font-mono">
                <div>
                  <div className="text-[10.5px] text-slate-400">
                    {isFr ? 'Frontière de confiance' : 'Trust Boundary'}
                  </div>
                  <div className="text-slate-100 mt-0.5">{selectedTier.trustBoundary}</div>
                </div>
                <div>
                  <div className="text-[10.5px] text-slate-400">
                    {isFr ? 'Cible SLA non-fonctionnelle' : 'Non-Functional SLA Target'}
                  </div>
                  <div className="text-emerald-400 mt-0.5 tabular-nums">{selectedTier.slaTarget}</div>
                </div>
                <div>
                  <div className="text-[10.5px] text-slate-400">
                    {isFr ? 'Référentiels & conformité' : 'Statutory & Regulatory Mapping'}
                  </div>
                  <div className="text-slate-200 mt-0.5">{selectedTier.compliance.join(' · ')}</div>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setViewMode('lld')}
              className="w-full py-2 px-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-mono font-semibold cursor-pointer transition-colors"
            >
              {isFr
                ? 'Explorer les spécifications LLD PQC & QKD →'
                : 'Drill Down to LLD PQC & QKD Specs →'}
            </button>
          </div>
        </div>
      )}

      {/* VIEW 2: LOW-LEVEL DESIGN (LLD) */}
      {viewMode === 'lld' && (
        <div className="space-y-4">
          <div
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
            role="tablist"
            aria-label={isFr ? 'Sélectionner le domaine LLD' : 'Select Low-Level Design specification domain'}
          >
            {(
              [
                {
                  id: 'crypto_sequences',
                  label: isFr ? 'PQC (FIPS 203–206, HQC) & QKD (CatKDF)' : 'PQC (FIPS 203–206, HQC) & QKD (CatKDF)',
                  icon: KeyRound,
                },
                {
                  id: 'network_overlay',
                  label: isFr ? 'Réseau, VLANs, Overlays & Fibre QKD' : 'Network, VLANs, Overlays & QKD Optical',
                  icon: Network,
                },
                {
                  id: 'daemons_kernel',
                  label: isFr ? 'Démons, Cartes eBPF & KMS ETSI 014' : 'Daemons, eBPF Maps & ETSI 014 KMS',
                  icon: Cpu,
                },
                {
                  id: 'siem_warranty',
                  label: isFr ? 'SIEM sans perte garantie & Rollback' : 'Warranty-Safe SIEM & Rollback State',
                  icon: ShieldCheck,
                },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={lldTab === tab.id}
                  onClick={() => setLldTab(tab.id)}
                  className={`px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
                    lldTab === tab.id
                      ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {lldTab === 'network_overlay' && (
            <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Segment LLD' : 'LLD Segment'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'VLAN / VNI / Longueur d’onde' : 'VLAN / VNI / Wavelength'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Bloc CIDR / IPv6' : 'CIDR / IPv6 Block'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Protocoles & Ports' : 'Protocols & Ports'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Crypto Transport / QKD' : 'Transport Crypto / QKD'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Bascule déterministe' : 'Deterministic Fail-Safe'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/75">
                  {LLD_NETWORK_MATRIX.map((row) => (
                    <tr key={row.segment} className="hover:bg-slate-900/50 transition-colors">
                      <td className="py-2.5 px-3 text-slate-100 font-semibold whitespace-nowrap">
                        {row.segment}
                      </td>
                      <td className="py-2.5 px-3 text-cyan-300 tabular-nums">{row.vlanOrVni}</td>
                      <td className="py-2.5 px-3 text-slate-300 tabular-nums">{row.cidrOrPrefix}</td>
                      <td className="py-2.5 px-3 text-indigo-300">{row.protocolPort}</td>
                      <td className="py-2.5 px-3 text-slate-300">{row.crypto}</td>
                      <td className="py-2.5 px-3 text-emerald-300">{row.failSafe}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {lldTab === 'daemons_kernel' && (
            <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Démon / Processus' : 'Daemon / Process'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Runtime OS & Cloisonnement' : 'OS Runtime & Sandbox'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Interface Noyau / Réseau' : 'Kernel / Wire Interface'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Budget Mémoire' : 'Memory Budget'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'SLA Latence' : 'Latency SLA'}</th>
                    <th className="py-2.5 px-3 font-medium">{isFr ? 'Modèle de concurrence' : 'Concurrency Model'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/75">
                  {LLD_DAEMON_SPECS.map((row) => (
                    <tr key={row.component} className="hover:bg-slate-900/50 transition-colors">
                      <td className="py-2.5 px-3 text-slate-100 font-semibold whitespace-nowrap">
                        {row.component}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{row.runtime}</td>
                      <td className="py-2.5 px-3 text-cyan-300">{row.interfaceApi}</td>
                      <td className="py-2.5 px-3 text-slate-300 tabular-nums">{row.memoryBudget}</td>
                      <td className="py-2.5 px-3 text-emerald-300 tabular-nums">{row.latencyBudget}</td>
                      <td className="py-2.5 px-3 text-slate-300">{row.concurrency}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {lldTab === 'crypto_sequences' && (
            <div className="space-y-4">
              {/* Triple-Hybrid BSI CatKDF & QKD Failover Blueprint Strip */}
              <div className="grid grid-cols-1 lg:grid-cols-4 gap-3 font-mono text-xs">
                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[11px] text-sky-400 font-semibold inline-flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 shrink-0" />
                    <span>{isFr ? 'Couche 1 · Classique' : 'Layer 1 · Classical'}</span>
                  </div>
                  <div className="text-slate-100 font-bold">X25519 / ECDH P-384</div>
                  <div className="text-[11px] text-slate-400">
                    {isFr
                      ? 'Compatibilité FIPS 140-3 & sécurité classique éprouvée'
                      : 'Proven classical hardness & FIPS 140-3 compatibility'}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[11px] text-purple-400 font-semibold inline-flex items-center gap-1.5">
                    <Atom className="w-3.5 h-3.5 shrink-0" />
                    <span>{isFr ? 'Couche 2 · PQC Agile' : 'Layer 2 · PQC Agile'}</span>
                  </div>
                  <div className="text-slate-100 font-bold">ML-KEM-1024 + HQC-192</div>
                  <div className="text-[11px] text-slate-400">
                    {isFr
                      ? 'Réseaux (FIPS 203) + codes correcteurs (NIST IR 8545) + FN-DSA'
                      : 'Lattice (FIPS 203) + code-based (NIST IR 8545) + FN-DSA'}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                  <div className="text-[11px] text-pink-400 font-semibold inline-flex items-center gap-1.5">
                    <Radio className="w-3.5 h-3.5 shrink-0" />
                    <span>{isFr ? 'Couche 3 · QKD Optique / LEO' : 'Layer 3 · Optical / LEO QKD'}</span>
                  </div>
                  <div className="text-slate-100 font-bold">DV / CV / TF-QKD · ETSI 014</div>
                  <div className="text-[11px] text-slate-400">
                    {isFr
                      ? 'Fibre noire 1550 nm + EuroQCI EAGLE-1 · SKR 4,8 Mbps'
                      : '1550 nm dark fiber + EuroQCI EAGLE-1 · 4.8 Mbps SKR'}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-cyan-950/30 border border-cyan-800/80 space-y-1">
                  <div className="text-[11px] text-cyan-300 font-semibold">
                    {isFr ? 'Combinateur BSI CatKDF & Bascule' : 'BSI CatKDF & QBER Failover'}
                  </div>
                  <div className="text-slate-100 font-bold">HKDF-SHA384 · QBER &gt; 11%</div>
                  <div className="text-[11px] text-cyan-200/85">
                    {isFr
                      ? 'Bascule automatique < 20 ms vers ML-KEM-1024 + HQC-192'
                      : '< 20 ms auto-failover to pure ML-KEM-1024 + HQC-192'}
                  </div>
                </div>
              </div>

              <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                      <th className="py-2.5 px-3 font-medium">
                        {isFr ? 'Primitive de sécurité' : 'Security Primitive'}
                      </th>
                      <th className="py-2.5 px-3 font-medium">
                        {isFr ? 'Suite cryptographique / QKD' : 'Algorithm / QKD Suite'}
                      </th>
                      <th className="py-2.5 px-3 font-medium">
                        {isFr ? 'Empreinte clé / signature' : 'Key / Signature Footprint'}
                      </th>
                      <th className="py-2.5 px-3 font-medium">
                        {isFr ? 'Cadence de rotation' : 'Rotation Cadence'}
                      </th>
                      <th className="py-2.5 px-3 font-medium">
                        {isFr ? 'Garde matérielle HSM / KMS' : 'Hardware Custody (HSM / KMS)'}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/75">
                    {LLD_CRYPTO_SPECS.map((row) => (
                      <tr key={row.primitive} className="hover:bg-slate-900/50 transition-colors">
                        <td className="py-2.5 px-3 text-slate-100 font-semibold whitespace-nowrap">
                          {row.primitive}
                        </td>
                        <td className="py-2.5 px-3 text-cyan-300">{row.algorithm}</td>
                        <td className="py-2.5 px-3 text-slate-300 tabular-nums">{row.keyOrSigSize}</td>
                        <td className="py-2.5 px-3 text-emerald-300">{row.rotation}</td>
                        <td className="py-2.5 px-3 text-slate-300">{row.custody}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {lldTab === 'siem_warranty' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                <div className="text-xs font-mono font-bold text-emerald-400 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 shrink-0" />
                  <span>LLD SIEM Compliance Payload Contract (`ThreatIntelFeed`)</span>
                </div>
                <pre className="text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
{`{
  "warranty_safe_siem_ingestion": {
    "oem_warranty_status": "ZERO_VOID_COMPLIANT",
    "ingestion_mode": "PASSIVE_TAP_AND_CERTIFIED_API_ONLY",
    "appliance_kernel_modification": false
  },
  "overlay_fabric_containment": {
    "active_fabric_profile": "EVPN_VXLAN | GENEVE_TLV | SRV6_USID | EBPF_NATIVE",
    "vxlan_vni_scope": 10440,
    "geneve_quarantine_tlv": { "option_class": "0x0108", "critical_bit_c": 1 },
    "evpn_route_type_5": { "rfc": "RFC 9136", "action": "WITHDRAW_AND_RTBH_DROP" }
  },
  "automated_bgp_carrier_telemetry": { "enriched_count": 6, "records": [...] }
}`}
                </pre>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 text-xs">
                <div className="text-xs font-mono font-bold text-cyan-400 flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 shrink-0" />
                  <span>LLD Deterministic Rollback &amp; Dual-DB Consistency</span>
                </div>
                <ul className="space-y-2 text-slate-300 font-mono text-[11px] leading-relaxed">
                  <li>
                    <strong className="text-slate-100">1. Legacy OEM Appliances:</strong> Zero agent binaries. Quarantine pushes solely through native HTTPS EDL URL or eBGP RTBH community; revoking EDL restores baseline in &lt; 15s with zero reboot.
                  </li>
                  <li>
                    <strong className="text-slate-100">2. Software-Defined Overlays:</strong> Atomic eBPF map swap (&lt; 1s), OpenBSD `pfctl` anchor flush (&lt; 2s), or NSX-T NSGroup revision restore (&lt; 8s).
                  </li>
                  <li>
                    <strong className="text-slate-100">3. Persistence Split:</strong> Firebase Firestore handles real-time multi-device SOC presence &amp; procurement/BGP/SIEM receipts (enforced by Eight-Pillar `firestore.rules`), while PostgreSQL 16 + Drizzle ORM handles ACID forensic ledgers &amp; GraphQL resolvers.
                  </li>
                </ul>
              </div>
            </div>
          )}
        </div>
      )}

      {/* VIEW 3: HLD -> LLD TRACEABILITY MATRIX */}
      {viewMode === 'traceability' && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="text-xs font-mono text-slate-300 flex items-center gap-1.5">
              <GitBranch className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>
                {isFr
                  ? 'Traçabilité de bout en bout Capacités HLD (dont PQC & QKD) → Artefacts LLD & Mécanismes de bascule'
                  : 'End-to-End HLD Capability (incl. PQC & QKD) to LLD Artifact & Fail-Safe Traceability'}
              </span>
            </div>
            <div className="relative min-w-[230px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={traceSearch}
                onChange={(e) => setTraceSearch(e.target.value)}
                placeholder={isFr ? 'Filtrer HLD-T6, QKD, HQC, HSM...' : 'Filter HLD-T6, QKD, HQC, HSM...'}
                aria-label={isFr ? 'Filtrer la matrice de traçabilité HLD vers LLD' : 'Filter HLD to LLD traceability matrix'}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-8 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                  <th className="py-2.5 px-3 font-medium">{isFr ? 'Niveau HLD' : 'HLD Tier'}</th>
                  <th className="py-2.5 px-3 font-medium">{isFr ? 'Capacité HLD' : 'HLD Capability'}</th>
                  <th className="py-2.5 px-3 font-medium">{isFr ? 'Réf LLD' : 'LLD Ref'}</th>
                  <th className="py-2.5 px-3 font-medium">{isFr ? 'Artefact technique LLD' : 'LLD Technical Artifact'}</th>
                  <th className="py-2.5 px-3 font-medium">{isFr ? 'Reprise / Bascule sûre' : 'Fail-Safe Recovery'}</th>
                  <th className="py-2.5 px-3 font-medium">{isFr ? 'Preuve de vérification' : 'Verification Proof'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/75">
                {filteredTraceRows.map((row) => (
                  <tr key={row.lldId} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-2.5 px-3 text-cyan-300 font-bold whitespace-nowrap">
                      {row.hldId}
                    </td>
                    <td className="py-2.5 px-3 text-slate-100 font-sans font-semibold">
                      {row.hldCapability}
                    </td>
                    <td className="py-2.5 px-3 text-indigo-300 whitespace-nowrap">{row.lldId}</td>
                    <td className="py-2.5 px-3 text-slate-300">{row.lldArtifact}</td>
                    <td className="py-2.5 px-3 text-emerald-300">{row.failureSafe}</td>
                    <td className="py-2.5 px-3 text-slate-400">{row.verification}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
};
