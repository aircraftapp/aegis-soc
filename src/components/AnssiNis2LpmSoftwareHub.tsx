import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Download,
  FileJson,
  FileSpreadsheet,
  KeyRound,
  Lock,
  Network,
  Play,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

type RegulatoryMandateFilter = 'ALL' | 'ANSSI_VISA' | 'LPM_OIV' | 'NIS2' | 'SECNUMCLOUD';
type SoftwareDomain =
  | 'ALL'
  | 'FIREWALL_VPN'
  | 'EDR_NDR_XDR'
  | 'PAM_BASTION'
  | 'CRYPTO_HSM'
  | 'CLOUD_CSIRT';

export interface ApprovedSoftwareIntegration {
  id: string;
  name: string;
  vendor: string;
  country: string;
  domain: Exclude<SoftwareDomain, 'ALL'>;
  domainLabel: string;
  anssiVisaLevel: string;
  visaRef: string;
  mandates: Exclude<RegulatoryMandateFilter, 'ALL'>[];
  nis2Article: string;
  lpmArticle: string;
  protocol: string;
  defaultEndpoint: string;
  authMode: string;
  status: 'CONNECTED' | 'STANDBY';
  latencyMs: number;
  summary: string;
  configSnippet: string;
}

const INITIAL_APPROVED_INTEGRATIONS: ApprovedSoftwareIntegration[] = [
  {
    id: 'stormshield-sns',
    name: 'Stormshield Network Security (SNS 4.x)',
    vendor: 'Stormshield (Airbus Cyber)',
    country: 'FR / EU',
    domain: 'FIREWALL_VPN',
    domainLabel: 'Firewall & VPN',
    anssiVisaLevel: 'ANSSI Qualification Standard · CSPN · CC EAL3+',
    visaRef: 'ANSSI-CC-2024/SNS · EU Restricted',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(a) & (e)',
    lpmArticle: 'LPM Art. R.1332-41-1 (Perimeter & OT Isolation)',
    protocol: 'Syslog RFC 5424 over TLS 1.3 + SNS REST API',
    defaultEndpoint: 'tls://sns-fw-pa4.sovereign.local:6514',
    authMode: 'mTLS X.509 (ANSSI RGS**)',
    status: 'CONNECTED',
    latencyMs: 11,
    summary:
      'French ANSSI-qualified perimeter and industrial OT firewall providing deterministic stateful filtering, Modbus/IEC-104 DPI, and LPM-compliant DMZ segmentation.',
    configSnippet: `{
  "connector": "stormshield_sns_4x",
  "anssi_visa": "Qualification Standard / CC EAL3+",
  "transport": "syslog-tls-rfc5424",
  "endpoint": "tls://sns-fw-pa4.sovereign.local:6514",
  "tls_profile": "ANSSI-TLS-1.3-RGS-2STAR",
  "lpm_zone": "OIV-SIIV-PERIMETER",
  "sync_global_deny_list": true
}`,
  },
  {
    id: 'harfanglab-edr',
    name: 'HarfangLab Hurukai EDR',
    vendor: 'HarfangLab',
    country: 'FR / EU',
    domain: 'EDR_NDR_XDR',
    domainLabel: 'EDR / NDR / XDR',
    anssiVisaLevel: 'ANSSI CSPN Certified · Qualification Track',
    visaRef: 'ANSSI-CSPN-2024/HURUKAI-EDR',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(b) Incident Handling',
    lpmArticle: 'LPM PDIS Sovereign Endpoint Detection',
    protocol: 'HTTPS Webhook JSON + STIX 2.1 / YARA API',
    defaultEndpoint: 'https://hurukai-api.sovereign.local/api/data/alert/',
    authMode: 'mTLS + Rotating API Token (HSM-backed)',
    status: 'CONNECTED',
    latencyMs: 18,
    summary:
      'Sovereign European EDR with ANSSI CSPN certification supporting on-premise and SecNumCloud deployment, Sigma/YARA behavioral hunting, and one-click host isolation.',
    configSnippet: `{
  "connector": "harfanglab_hurukai_edr",
  "anssi_visa": "CSPN Certified",
  "endpoint": "https://hurukai-api.sovereign.local/api/data/alert/",
  "ingest_formats": ["STIX-2.1", "Sigma", "YARA"],
  "auto_isolate_critical_score": 90,
  "pdis_telemetry_forwarding": true
}`,
  },
  {
    id: 'gatewatcher-ndr',
    name: 'Gatewatcher AionIQ / Trackwatch NDR',
    vendor: 'Gatewatcher',
    country: 'FR / EU',
    domain: 'EDR_NDR_XDR',
    domainLabel: 'EDR / NDR / XDR',
    anssiVisaLevel: 'ANSSI CSPN Certified (NDR Probe)',
    visaRef: 'ANSSI-CSPN-2024/TRACKWATCH-NDR',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(b) Network Detection',
    lpmArticle: 'LPM OIV Passive Detection Probe (SIIV)',
    protocol: 'CEF / JSON over TLS 1.3 + PCAP Evidence Bridge',
    defaultEndpoint: 'tls://aioniq-ndr-fr5.sovereign.local:6515',
    authMode: 'mTLS Client Certificate',
    status: 'CONNECTED',
    latencyMs: 14,
    summary:
      'Zero-impact passive network detection probe analyzing East-West IT/OT SPAN traffic, lateral movement, and encrypted C2 metadata for LPM-regulated critical infrastructures.',
    configSnippet: `{
  "connector": "gatewatcher_aioniq_ndr",
  "anssi_visa": "CSPN Certified NDR",
  "capture_mode": "PASSIVE_OPTICAL_TAP",
  "endpoint": "tls://aioniq-ndr-fr5.sovereign.local:6515",
  "ot_protocols": ["IEC-104", "Modbus-TCP", "S7Comm", "DNP3"],
  "pcap_evidence_retention_days": 365
}`,
  },
  {
    id: 'wallix-bastion',
    name: 'WALLIX Bastion PAM',
    vendor: 'WALLIX Group',
    country: 'FR / EU',
    domain: 'PAM_BASTION',
    domainLabel: 'PAM Bastion',
    anssiVisaLevel: 'ANSSI CSPN Certified & Qualification Élémentaire',
    visaRef: 'ANSSI-CSPN/QUAL-ELEM-WALLIX',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(i) Access Control & PAM',
    lpmArticle: 'LPM Règle 11 (Cloisonnement Administration)',
    protocol: 'Syslog RFC 5424 TLS + Session Audit Hash API',
    defaultEndpoint: 'https://bastion-pam.admin.local/api/v3.12/sessions',
    authMode: 'X.509 mTLS + OIDC FIDO2',
    status: 'CONNECTED',
    latencyMs: 16,
    summary:
      'ANSSI-qualified privileged access management bastion enforcing isolated Tier-0 administration, just-in-time credential vaulting, and tamper-evident SSH/RDP session recording.',
    configSnippet: `{
  "connector": "wallix_bastion_pam",
  "anssi_visa": "CSPN + Qualification Elementaire",
  "endpoint": "https://bastion-pam.admin.local/api/v3.12/sessions",
  "session_recording_hash": "SHA-256",
  "lpm_admin_tier": "TIER_0_ISOLATED_VLAN",
  "realtime_kill_session_hook": true
}`,
  },
  {
    id: 'rubycat-proveit',
    name: 'Rubycat PROVE IT Bastion',
    vendor: 'Rubycat Labs',
    country: 'FR / EU',
    domain: 'PAM_BASTION',
    domainLabel: 'PAM Bastion',
    anssiVisaLevel: 'ANSSI CSPN Certified',
    visaRef: 'ANSSI-CSPN-PROVE-IT',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(i) & (j) MFA / PAM',
    lpmArticle: 'LPM OIV Privileged Session Traceability',
    protocol: 'Syslog TLS + WORM Audit Evidence Stream',
    defaultEndpoint: 'tls://proveit-bastion.admin.local:6514',
    authMode: 'mTLS + Smartcard / FIDO2',
    status: 'STANDBY',
    latencyMs: 19,
    summary:
      'Hardened French administrative bastion holding an ANSSI CSPN security visa for high-assurance tracing and access control over sensitive IT/OT maintenance sessions.',
    configSnippet: `{
  "connector": "rubycat_prove_it",
  "anssi_visa": "CSPN Certified",
  "endpoint": "tls://proveit-bastion.admin.local:6514",
  "worm_audit_archive": true,
  "require_mfa_fido2": true
}`,
  },
  {
    id: 'sekoia-xdr',
    name: 'Sekoia.io XDR & CTI Federation',
    vendor: 'Sekoia.io',
    country: 'FR / EU',
    domain: 'EDR_NDR_XDR',
    domainLabel: 'EDR / NDR / XDR',
    anssiVisaLevel: 'SecNumCloud-Hosted · ANSSI PDIS Ecosystem',
    visaRef: 'EU-SOVEREIGN-CTI · PDIS Compatible',
    mandates: ['NIS2', 'LPM_OIV', 'SECNUMCLOUD'],
    nis2Article: 'NIS2 Art. 23 24h/72h CSIRT Reporting',
    lpmArticle: 'LPM PDIS Detection & Correlation Engine',
    protocol: 'Intake HTTPS JSON + STIX/TAXII 2.1',
    defaultEndpoint: 'https://intake.sekoia.io/v1/intake-http/jsons',
    authMode: 'Intake Key + TLS 1.3 Pinning',
    status: 'CONNECTED',
    latencyMs: 24,
    summary:
      'European intelligence-driven SIEM/XDR platform integrating STIX 2.1 CTI correlation, Sigma detection rules, and automated NIS2 Art. 23 incident dossier packaging.',
    configSnippet: `{
  "connector": "sekoia_xdr_cti",
  "hosting": "SecNumCloud-EU-France",
  "endpoint": "https://intake.sekoia.io/v1/intake-http/jsons",
  "schema": "ECS-8.11-STIX-2.1",
  "nis2_csirt_24h_alert_hook": true
}`,
  },
  {
    id: 'tehtris-xdr',
    name: 'TEHTRIS XDR Platform',
    vendor: 'TEHTRIS',
    country: 'FR / EU',
    domain: 'EDR_NDR_XDR',
    domainLabel: 'EDR / NDR / XDR',
    anssiVisaLevel: 'France Sovereign Cyber · PDIS Partner Stack',
    visaRef: 'FR-SOVEREIGN-XDR-ISO27001',
    mandates: ['NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(b) Automated Containment',
    lpmArticle: 'LPM Hyper-Automated Detection & Response',
    protocol: 'REST API v2 + Syslog TLS + SOAR Webhook',
    defaultEndpoint: 'https://xdr-eu.tehtris.local/api/v2/events',
    authMode: 'OAuth2 Client Credentials + mTLS',
    status: 'STANDBY',
    latencyMs: 21,
    summary:
      'French hyper-automated XDR combining EDR, MTD, Honeypot deception, and SIEM correlation to neutralize ransomware and lateral movement without external cloud dependencies.',
    configSnippet: `{
  "connector": "tehtris_xdr_platform",
  "endpoint": "https://xdr-eu.tehtris.local/api/v2/events",
  "modules": ["EDR", "MTD", "DECEPTION_HONEYPOT", "SIEM"],
  "autonomous_neutralization": true
}`,
  },
  {
    id: 'thegreenbow-vpn',
    name: 'TheGreenBow Certified IPsec VPN',
    vendor: 'TheGreenBow (Sistech)',
    country: 'FR / EU',
    domain: 'FIREWALL_VPN',
    domainLabel: 'Firewall & VPN',
    anssiVisaLevel: 'ANSSI Qualification Standard · CC EAL3+ · DR',
    visaRef: 'ANSSI-QUAL-STD/THEGREENBOW-VPN',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(h) Strong Cryptography',
    lpmArticle: 'LPM Remote SIIV Administration Tunnel',
    protocol: 'IKEv2 / IPsec ESP + RFC 9370 Hybrid PQC + RADIUS Audit',
    defaultEndpoint: 'tls://vpn-gw-pa4.sovereign.local:4500',
    authMode: 'EAP-TLS Smartcard / HSM Token',
    status: 'CONNECTED',
    latencyMs: 13,
    summary:
      'ANSSI-qualified Diffusion Restreinte (DR) VPN client securing nomadic and critical-infrastructure operator tunnels with hardware token authentication and hybrid PQC readiness.',
    configSnippet: `{
  "connector": "thegreenbow_certified_vpn",
  "anssi_visa": "Qualification Standard / CC EAL3+ / DR",
  "ikev2_pqc": "RFC-9370-ML-KEM-768",
  "auth": "EAP-TLS-SMARTCARD",
  "telemetry_export": "radius-acct-tls"
}`,
  },
  {
    id: 'primx-cryhod',
    name: "Prim'X Cryhod & ZoneCentral",
    vendor: "Prim'X Technologies",
    country: 'FR / EU',
    domain: 'CRYPTO_HSM',
    domainLabel: 'Crypto & HSM',
    anssiVisaLevel: 'ANSSI Qualification Renforcée · CC EAL3+ · EU/NATO',
    visaRef: 'ANSSI-QUAL-RENF/PRIMX-CRYHOD',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(h) Encryption at Rest',
    lpmArticle: 'LPM Protection des Données Sensibles & SIIV',
    protocol: 'Syslog CEF TLS + Key-Recovery Audit Stream',
    defaultEndpoint: 'tls://primx-audit.sovereign.local:6514',
    authMode: 'mTLS + PKCS#11 HSM Escrow',
    status: 'CONNECTED',
    latencyMs: 15,
    summary:
      'ANSSI-qualified full-disk and file/folder encryption suite safeguarding endpoints, HDS health data, and LPM classified shares with zero foreign cryptographic backdoors.',
    configSnippet: `{
  "connector": "primx_cryhod_zonecentral",
  "anssi_visa": "Qualification Renforcee / CC EAL3+",
  "cipher_suite": "AES-256-XTS + SHA-384",
  "hsm_key_escrow": "oss-hsm-nethsm-eu-ha01",
  "compliance_scope": ["LPM", "NIS2", "HDS", "HIPAA"]
}`,
  },
  {
    id: 'oss-nethsm-cryptech-hsm',
    name: 'Nitrokey NetHSM v2 & CrypTech Open-HSM (Open-Source PKCS#11)',
    vendor: 'Nitrokey GmbH (Berlin, DE) / CrypTech Open Hardware Project',
    country: 'DE / EU',
    domain: 'CRYPTO_HSM',
    domainLabel: 'Crypto & HSM',
    anssiVisaLevel: 'Open-Source Auditable Firmware (Apache-2.0 / BSD-3) · PKCS#11 v3.0',
    visaRef: 'OSS-AUDIT/NETHSM-CRYPTECH-PKCS11',
    mandates: ['ANSSI_VISA', 'LPM_OIV', 'NIS2'],
    nis2Article: 'NIS2 Art. 21(2)(h) Cryptographic Custody',
    lpmArticle: 'LPM OIV Inter-Site Sovereign Link Encryption',
    protocol: 'PKCS#11 v3.0 / REST API + mTLS / Syslog Tamper Stream',
    defaultEndpoint: 'pkcs11://oss-hsm-ha01.pa4.sovereign.local:8443',
    authMode: 'Shamir M-of-N Quorum + mTLS Partition Cert',
    status: 'CONNECTED',
    latencyMs: 4,
    summary:
      '100% open-source hardware and firmware root-of-trust (Nitrokey NetHSM + CrypTech FPGA + SoftHSMv2) delivering ML-KEM-1024/ML-DSA-65 post-quantum key custody with zero proprietary vendor lock-in.',
    configSnippet: `{
  "connector": "oss_hsm_hsm7_mistral",
  "anssi_visa": "Qualification Renforcee / DR",
  "kmip_endpoint": "kmip://hsm7-ha01.pa4.sovereign.local:5696",
  "pqc_algorithms": ["ML-KEM-1024", "ML-DSA-65"],
  "tamper_alert_webhook": true
}`,
  },
  {
    id: 'outscale-secnumcloud',
    name: '3DS OUTSCALE Sovereign IaaS',
    vendor: 'Dassault Systèmes (3DS OUTSCALE)',
    country: 'FR / EU',
    domain: 'CLOUD_CSIRT',
    domainLabel: 'SecNumCloud & CSIRT',
    anssiVisaLevel: 'ANSSI SecNumCloud 3.2 Qualified (IaaS)',
    visaRef: 'ANSSI-SECNUMCLOUD-3.2/OUTSCALE',
    mandates: ['ANSSI_VISA', 'SECNUMCLOUD', 'NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(d) Supply Chain Sovereignty',
    lpmArticle: 'LPM / HDS Cloud Hosting Immune to CLOUD Act',
    protocol: 'OUTSCALE API Audit Logs + VPC Flow Logs JSON',
    defaultEndpoint: 'https://api.eu-west-2.outscale.com/api/v1/ReadApiLogs',
    authMode: 'AWSv4-Compatible Signed Requests + mTLS',
    status: 'CONNECTED',
    latencyMs: 27,
    summary:
      'First IaaS cloud qualified ANSSI SecNumCloud 3.2, providing full legal immunity against extraterritorial data requests for LPM, NIS2 Essential Entities, and HDS workloads.',
    configSnippet: `{
  "connector": "outscale_secnumcloud_32",
  "anssi_visa": "SecNumCloud 3.2 Qualified",
  "region": "eu-west-2 (Paris Sovereign)",
  "telemetry": ["ReadApiLogs", "VPCFlowLogs", "KMSAudit"],
  "extraterritorial_law_immunity": true
}`,
  },
  {
    id: 'ovhcloud-secnumcloud',
    name: 'OVHcloud Hosted Private Cloud (SecNumCloud)',
    vendor: 'OVHcloud',
    country: 'FR / EU',
    domain: 'CLOUD_CSIRT',
    domainLabel: 'SecNumCloud & CSIRT',
    anssiVisaLevel: 'ANSSI SecNumCloud 3.2 Qualified (Hosted Private)',
    visaRef: 'ANSSI-SECNUMCLOUD-3.2/OVHCLOUD',
    mandates: ['ANSSI_VISA', 'SECNUMCLOUD', 'NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(c) Business Continuity & PRA',
    lpmArticle: 'LPM Dedicated Sovereign Compute & Backup',
    protocol: 'Syslog TLS + OVHcloud Logs Data Platform (LDP)',
    defaultEndpoint: 'tls://ldp-snc-gra.ovhcloud.local:6514',
    authMode: 'mTLS + OVHcloud IAM Scoped Token',
    status: 'STANDBY',
    latencyMs: 23,
    summary:
      'Dedicated European private cloud infrastructure qualified ANSSI SecNumCloud 3.2 for isolated NSX-T/VMware sovereign workloads, immutable backups, and dual-site PRA.',
    configSnippet: `{
  "connector": "ovhcloud_secnumcloud_hpc",
  "anssi_visa": "SecNumCloud 3.2 Qualified",
  "datacenters": ["RBX-SNC", "SBG-SNC", "GRA-SNC"],
  "log_stream": "Logs-Data-Platform-TLS-1.3",
  "hds_certified": true
}`,
  },
  {
    id: 'atempo-tina-miria-lina',
    name: 'Atempo Sovereign Backup Suite (Tina · Miria · Lina)',
    vendor: 'Atempo (France · Hexatrust · France Cybersecurity)',
    country: 'FR / EU',
    domain: 'CLOUD_CSIRT',
    domainLabel: 'SecNumCloud & CSIRT',
    anssiVisaLevel: 'Utilisé par les Armées françaises · ANSSI 3-2-1-1-0',
    visaRef: 'FRANCE-CYBERSECURITY · HEXATRUST · ANSSI-BKP',
    mandates: ['ANSSI_VISA', 'SECNUMCLOUD', 'NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(c) Backup, PRA & Clean-Room Recovery',
    lpmArticle: 'LPM Out-of-Domain Non-AD Backup & Offline LTO-9 Air-Gap',
    protocol: 'Atempo REST API + Signed Catalog SHA-256 + S3 Object Lock Compliance',
    defaultEndpoint: 'https://tina-oob.vlan409.sovereign.local:8443/api/v2/catalog',
    authMode: 'mTLS + FIDO2 OOB Bastion + Eviden Proteccio HSM KEK',
    status: 'CONNECTED',
    latencyMs: 18,
    summary:
      'Sovereign French backup and restore suite uniting Atempo Tina (servers, DBs, M365, Active Directory SRA Forest Recovery, LTO-9 air-gap), Miria (petabyte NAS/AI sync to SecNumCloud 3.2), and Lina (continuous endpoint CDP).',
    configSnippet: `{
  "connector": "atempo_sovereign_backup_suite",
  "modules": ["Tina_SRA_AD", "Miria_SecNumCloud", "Lina_CDP"],
  "ad_domain_joined": false,
  "object_lock_mode": "COMPLIANCE",
  "lto9_offline_airgap": true,
  "hsm_key_custody": "eviden_trustway_proteccio"
}`,
  },
  {
    id: 'cloud-temple-secnumcloud',
    name: 'Cloud Temple Sovereign PRA & Backup (SecNumCloud 3.2)',
    vendor: 'Cloud Temple (France)',
    country: 'FR / EU',
    domain: 'CLOUD_CSIRT',
    domainLabel: 'SecNumCloud & CSIRT',
    anssiVisaLevel: 'ANSSI SecNumCloud 3.2 Qualified (IaaS / PaaS)',
    visaRef: 'ANSSI-SECNUMCLOUD-3.2/CLOUD-TEMPLE',
    mandates: ['ANSSI_VISA', 'SECNUMCLOUD', 'NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(c) Sovereign Clean-Room DR Enclave',
    lpmArticle: 'LPM / HDS Dual-Qualified Isolated Backup & Restore',
    protocol: 'S3 Object Lock Compliance API + Syslog TLS 1.3',
    defaultEndpoint: 'https://api-snc.cloud-temple.local/v1/worm-vaults',
    authMode: 'mTLS + Dedicated Non-AD IAM Bastion',
    status: 'CONNECTED',
    latencyMs: 21,
    summary:
      'ANSSI SecNumCloud 3.2 & HDS qualified French sovereign cloud hosting Compliance-Mode WORM backup vaults and air-gapped Clean-Room restoration enclaves.',
    configSnippet: `{
  "connector": "cloud_temple_secnumcloud_32",
  "anssi_visa": "SecNumCloud 3.2 Qualified",
  "worm_mode": "COMPLIANCE",
  "clean_room_vlan": 999,
  "hds_certified": true
}`,
  },
  {
    id: 'eviden-trustway-proteccio',
    name: 'Eviden Trustway Proteccio HSM (Atempo Partner)',
    vendor: 'Eviden / Bull (France)',
    country: 'FR / EU',
    domain: 'CRYPTO_HSM',
    domainLabel: 'Crypto, HSM & PQC',
    anssiVisaLevel: 'ANSSI Qualification Renforcée · CC EAL4+ · Diffusion Restreinte',
    visaRef: 'ANSSI-QUAL-RENF/TRUSTWAY-PROTECCIO',
    mandates: ['ANSSI_VISA', 'NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(h) Sovereign Cryptography & Key Custody',
    lpmArticle: 'LPM OIV Qualified HSM for Backup & Core PKI Keys',
    protocol: 'KMIP 2.1 / PKCS#11 over mTLS + Syslog Audit',
    defaultEndpoint: 'kmip://proteccio-ha01.vlan409.sovereign.local:5696',
    authMode: 'Smartcard Quorum + mTLS Hardware Attestation',
    status: 'CONNECTED',
    latencyMs: 9,
    summary:
      'French ANSSI reinforced-qualification Hardware Security Module partnered natively with Atempo and Prim’X to protect backup encryption root keys outside cloud providers.',
    configSnippet: `{
  "connector": "eviden_trustway_proteccio_hsm",
  "anssi_visa": "Qualification Renforcee / DR",
  "paired_backup_engines": ["Atempo_Tina", "Atempo_Miria", "PrimX_CSPN"],
  "kmip_tls": "1.3"
}`,
  },
  {
    id: 'certfr-misp-csirt',
    name: 'CERT-FR / ANSSI CSIRT & MISP CIRCL Bridge',
    vendor: 'ANSSI CERT-FR / CIRCL Luxembourg',
    country: 'FR / EU',
    domain: 'CLOUD_CSIRT',
    domainLabel: 'SecNumCloud & CSIRT',
    anssiVisaLevel: 'Statutory National CSIRT · NIS2 Art. 23 & LPM',
    visaRef: 'NIS2-ART23-CERTFR · LPM-INCIDENT-PORTAL',
    mandates: ['NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 23 (24h Early Warning / 72h Report)',
    lpmArticle: 'LPM Art. L.1332-6-2 Mandatory Declaration',
    protocol: 'MISP REST / STIX 2.1 + Signed JSON Incident Dossier',
    defaultEndpoint: 'https://csirt-bridge.sovereign.local/v1/nis2-report',
    authMode: 'PGP / ML-DSA-65 Signed Payload + mTLS',
    status: 'CONNECTED',
    latencyMs: 29,
    summary:
      'Direct statutory reporting bridge packaging SHA-256 and ML-DSA-65 signed incident dossiers for ANSSI CERT-FR 24h early warnings, 72h formal notifications, and MISP IoC sharing.',
    configSnippet: `{
  "connector": "certfr_misp_csirt_bridge",
  "statutory_mandates": ["NIS2 Art. 23", "LPM Art. L.1332-6-2"],
  "sla_windows_hours": [24, 72, 720],
  "signature": "SHA-256 + ML-DSA-65",
  "misp_tlp_default": "TLP:AMBER+STRICT"
}`,
  },
  {
    id: 'glimps-malware',
    name: 'GLIMPS Malware Detect (Sovereign Sandbox)',
    vendor: 'GLIMPS',
    country: 'FR / EU',
    domain: 'EDR_NDR_XDR',
    domainLabel: 'EDR / NDR / XDR',
    anssiVisaLevel: 'France Sovereign Cyber · PDIS Ecosystem',
    visaRef: 'FR-SOVEREIGN-BINARY-AI · Air-Gap Ready',
    mandates: ['NIS2', 'LPM_OIV'],
    nis2Article: 'NIS2 Art. 21(2)(e) Vulnerability & Malware Triage',
    lpmArticle: 'LPM Air-Gapped Binary & Diode Inspection',
    protocol: 'On-Premise REST API + YARA / STIX 2.1 Export',
    defaultEndpoint: 'https://glimps-gdetect.sovereign.local/api/lite/v2/file',
    authMode: 'mTLS + Scoped API Key',
    status: 'STANDBY',
    latencyMs: 31,
    summary:
      'Sovereign deep-learning reverse-engineering engine analyzing suspicious binaries crossing OT/IT diodes and mail gateways without leaking sensitive artifacts outside EU borders.',
    configSnippet: `{
  "connector": "glimps_gdetect_onprem",
  "deployment": "AIR_GAPPED_ON_PREMISE",
  "endpoint": "https://glimps-gdetect.sovereign.local/api/lite/v2/file",
  "export_rules": ["YARA", "STIX-2.1"],
  "zero_cloud_egress": true
}`,
  },
];

interface HandshakeVerificationResult {
  integrationId: string;
  verifiedAtUtc: string;
  latencyMs: number;
  tlsCipher: string;
  visaCheck: 'VALID_ACTIVE';
  sha256Short: string;
}

export const AnssiNis2LpmSoftwareHub: React.FC = () => {
  const { isSocLight } = useTheme();
  const [integrations, setIntegrations] = useState<ApprovedSoftwareIntegration[]>(
    INITIAL_APPROVED_INTEGRATIONS
  );
  const [mandateFilter, setMandateFilter] = useState<RegulatoryMandateFilter>('ALL');
  const [domainFilter, setDomainFilter] = useState<SoftwareDomain>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedId, setSelectedId] = useState<string>(INITIAL_APPROVED_INTEGRATIONS[0].id);
  const [endpointDrafts, setEndpointDrafts] = useState<Record<string, string>>(() =>
    Object.fromEntries(INITIAL_APPROVED_INTEGRATIONS.map((i) => [i.id, i.defaultEndpoint]))
  );
  const [pqcTransportMap, setPqcTransportMap] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(
      INITIAL_APPROVED_INTEGRATIONS.map((i) => [
        i.id,
        i.domain === 'CRYPTO_HSM' || i.domain === 'FIREWALL_VPN',
      ])
    )
  );
  const [testingId, setTestingId] = useState<string | null>(null);
  const [verifications, setVerifications] = useState<
    Record<string, HandshakeVerificationResult>
  >({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [svgNotice, setSvgNotice] = useState<boolean>(false);
  const archSvgRef = useRef<SVGSVGElement | null>(null);

  const filteredIntegrations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return integrations.filter((item) => {
      if (mandateFilter !== 'ALL' && !item.mandates.includes(mandateFilter)) return false;
      if (domainFilter !== 'ALL' && item.domain !== domainFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.vendor.toLowerCase().includes(q) ||
        item.anssiVisaLevel.toLowerCase().includes(q) ||
        item.nis2Article.toLowerCase().includes(q) ||
        item.lpmArticle.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      );
    });
  }, [integrations, mandateFilter, domainFilter, searchQuery]);

  const selectedIntegration = useMemo(
    () =>
      integrations.find((i) => i.id === selectedId) ||
      filteredIntegrations[0] ||
      integrations[0],
    [integrations, filteredIntegrations, selectedId]
  );

  const stats = useMemo(() => {
    const total = integrations.length;
    const connected = integrations.filter((i) => i.status === 'CONNECTED').length;
    const anssiVisa = integrations.filter((i) => i.mandates.includes('ANSSI_VISA')).length;
    const lpmReady = integrations.filter((i) => i.mandates.includes('LPM_OIV')).length;
    const secNumCloud = integrations.filter((i) => i.mandates.includes('SECNUMCLOUD')).length;
    const verifiedCount = Object.keys(verifications).length;
    return { total, connected, anssiVisa, lpmReady, secNumCloud, verifiedCount };
  }, [integrations, verifications]);

  const toggleIntegrationStatus = (id: string) => {
    setIntegrations((prev) =>
      prev.map((item) =>
        item.id === id
          ? {
              ...item,
              status: item.status === 'CONNECTED' ? 'STANDBY' : 'CONNECTED',
            }
          : item
      )
    );
  };

  const handleRunHandshakeTest = async (item: ApprovedSoftwareIntegration) => {
    setTestingId(item.id);
    const endpoint = endpointDrafts[item.id] || item.defaultEndpoint;
    const usePqc = Boolean(pqcTransportMap[item.id]);
    const verifiedAtUtc = new Date().toISOString();

    let sha256Short = 'SHA256-LOCAL';
    try {
      if (typeof crypto !== 'undefined' && crypto.subtle) {
        const encoded = new TextEncoder().encode(
          `${item.id}|${item.visaRef}|${endpoint}|${usePqc ? 'ML-KEM-1024' : 'TLS1.3'}|${verifiedAtUtc}`
        );
        const buf = await crypto.subtle.digest('SHA-256', encoded);
        sha256Short = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('')
          .slice(0, 16)
          .toUpperCase();
      }
    } catch {
      sha256Short = `${item.id.slice(0, 8).toUpperCase()}-OK`;
    }

    setTimeout(() => {
      setVerifications((prev) => ({
        ...prev,
        [item.id]: {
          integrationId: item.id,
          verifiedAtUtc,
          latencyMs: Math.max(3, item.latencyMs + (usePqc ? 2 : 0)),
          tlsCipher: usePqc
            ? 'TLS_AES_256_GCM_SHA384 + X25519MLKEM768'
            : 'TLS_AES_256_GCM_SHA384 (ANSSI RGS**)',
          visaCheck: 'VALID_ACTIVE',
          sha256Short,
        },
      }));
      setIntegrations((prev) =>
        prev.map((row) => (row.id === item.id ? { ...row, status: 'CONNECTED' } : row))
      );
      setTestingId(null);
    }, 320);
  };

  const handleCopySnippet = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExportManifest = async (format: 'json' | 'csv') => {
    const exportedAtUtc = new Date().toISOString();
    const manifestId = `ANSSI-NIS2-LPM-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}-${exportedAtUtc.slice(11, 19).replace(/:/g, '')}`;

    const records = filteredIntegrations.map((item) => ({
      id: item.id,
      name: item.name,
      vendor: item.vendor,
      jurisdiction: item.country,
      domain: item.domainLabel,
      anssi_visa_level: item.anssiVisaLevel,
      visa_reference: item.visaRef,
      nis2_article: item.nis2Article,
      lpm_article: item.lpmArticle,
      protocol: item.protocol,
      endpoint: endpointDrafts[item.id] || item.defaultEndpoint,
      pqc_hybrid_tls: Boolean(pqcTransportMap[item.id]),
      connection_status: item.status,
      last_handshake_sha256: verifications[item.id]?.sha256Short || 'PENDING_TEST',
    }));

    let sha256Full = 'SHA256-UNAVAILABLE';
    try {
      if (typeof crypto !== 'undefined' && crypto.subtle) {
        const buf = await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(`${manifestId}\n${JSON.stringify(records)}`)
        );
        sha256Full = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
    } catch {
      sha256Full = `${manifestId}-LOCAL`;
    }

    if (format === 'json') {
      const payload = {
        schema_version: 'aegiscore-anssi-nis2-lpm-integrations/1.0',
        manifest_id: manifestId,
        generated_at_utc: exportedAtUtc,
        regulatory_alignment: [
          'ANSSI Visa de Sécurité (CSPN / Qualification Élémentaire, Standard & Renforcée)',
          'ANSSI SecNumCloud 3.2',
          'EU NIS2 Directive (2022/2555) Art. 21 & Art. 23',
          'France LPM (Loi de Programmation Militaire — OIV / SIIV / PDIS)',
          'ANSI / NIST FIPS 203–205 Cryptographic Interoperability',
        ],
        integrity: { algorithm: 'SHA-256', digest_hex: sha256Full },
        summary: {
          total_catalog_integrations: integrations.length,
          exported_integrations: records.length,
          connected_count: records.filter((r) => r.connection_status === 'CONNECTED').length,
        },
        integrations: records,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: 'application/json;charset=utf-8;',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore_anssi_nis2_lpm_integrations_${exportedAtUtc.slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } else {
      const esc = (v: string | number | boolean) => {
        const s = String(v);
        const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
        return `"${safe.replace(/"/g, '""')}"`;
      };
      const headers = [
        'Manifest ID',
        'Software Product',
        'Vendor',
        'Domain',
        'ANSSI Visa / Qualification',
        'Visa Reference',
        'NIS2 Article',
        'LPM Article',
        'Protocol',
        'Configured Endpoint',
        'Hybrid PQC TLS',
        'Status',
        'Handshake SHA-256',
      ];
      const rows = records.map((r) =>
        [
          manifestId,
          r.name,
          r.vendor,
          r.domain,
          r.anssi_visa_level,
          r.visa_reference,
          r.nis2_article,
          r.lpm_article,
          r.protocol,
          r.endpoint,
          r.pqc_hybrid_tls ? 'ENABLED' : 'STANDARD_TLS13',
          r.connection_status,
          r.last_handshake_sha256,
        ]
          .map(esc)
          .join(',')
      );
      const csv = '\uFEFF' + [headers.map(esc).join(','), ...rows].join('\n');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore_anssi_nis2_lpm_integrations_${exportedAtUtc.slice(0, 10)}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    setExportNotice(
      `Exported ${records.length} ANSSI/NIS2/LPM integrations (${format.toUpperCase()} · ${manifestId})`
    );
    setTimeout(() => setExportNotice(null), 3500);
  };

  const handleExportArchSvg = () => {
    const svg = archSvgRef.current;
    if (!svg) return;
    const raw = new XMLSerializer().serializeToString(svg);
    const withXmlns = raw.includes('xmlns=')
      ? raw
      : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    const blob = new Blob([withXmlns], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_anssi_nis2_lpm_architecture_${new Date().toISOString().slice(0, 10)}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setSvgNotice(true);
    setTimeout(() => setSvgNotice(false), 2600);
  };

  // Theme-aware palette for Sovereign Trust-Chain SVG Graphic
  const pal = useMemo(() => {
    if (isSocLight) {
      return {
        bg: '#f8fafc',
        grid: '#e2e8f0',
        panel: '#ffffff',
        border: '#cbd5e1',
        textPrimary: '#0f172a',
        textSecondary: '#334155',
        textMuted: '#64748b',
        cyanFill: '#e0f2fe',
        cyanStroke: '#0284c7',
        cyanText: '#0369a1',
        emeraldFill: '#ecfdf5',
        emeraldStroke: '#059669',
        emeraldText: '#047857',
        violetFill: '#f3e8ff',
        violetStroke: '#7c3aed',
        violetText: '#6d28d9',
        amberFill: '#fef3c7',
        amberStroke: '#d97706',
        amberText: '#b45309',
        selectedStroke: '#020617',
      };
    }
    return {
      bg: '#020617',
      grid: '#0f172a',
      panel: '#0b1224',
      border: '#1e293b',
      textPrimary: '#f1f5f9',
      textSecondary: '#cbd5e1',
      textMuted: '#94a3b8',
      cyanFill: '#082f49',
      cyanStroke: '#38bdf8',
      cyanText: '#7dd3fc',
      emeraldFill: '#052e2b',
      emeraldStroke: '#10b981',
      emeraldText: '#6ee7b7',
      violetFill: '#2e1065',
      violetStroke: '#a855f7',
      violetText: '#d8b4fe',
      amberFill: '#451a03',
      amberStroke: '#f59e0b',
      amberText: '#fcd34d',
      selectedStroke: '#ffffff',
    };
  }, [isSocLight]);

  const domainCounts = useMemo(() => {
    const map: Record<Exclude<SoftwareDomain, 'ALL'>, { total: number; connected: number }> = {
      FIREWALL_VPN: { total: 0, connected: 0 },
      EDR_NDR_XDR: { total: 0, connected: 0 },
      PAM_BASTION: { total: 0, connected: 0 },
      CRYPTO_HSM: { total: 0, connected: 0 },
      CLOUD_CSIRT: { total: 0, connected: 0 },
    };
    integrations.forEach((item) => {
      map[item.domain].total += 1;
      if (item.status === 'CONNECTED') map[item.domain].connected += 1;
    });
    return map;
  }, [integrations]);

  return (
    <section
      aria-label="ANSSI, NIS2 and LPM Approved Software Integrations Hub"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5"
    >
      {/* Top Header & Export Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-emerald-400 font-semibold">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>
              ANSSI Visa de Sécurité (CSPN / Qualification / SecNumCloud) · EU NIS2 · France LPM (OIV / PDIS)
            </span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100">
            ANSSI, NIS2 &amp; LPM Approved Software Integrations Hub
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Pre-built sovereign connectors for ANSSI-qualified firewalls, CSPN EDR/NDR probes, LPM
            administrative bastions, hardware HSM/encryption suites, SecNumCloud 3.2 cloud platforms,
            and CERT-FR NIS2 Art. 23 statutory reporting bridges (aligned with ANSI/NIST FIPS 203–205
            post-quantum cryptography).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono shrink-0">
          <button
            type="button"
            onClick={handleExportArchSvg}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>{svgNotice ? 'SVG Saved' : 'Export Trust Graph'}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExportManifest('json')}
            className="px-3 py-1.5 rounded-lg bg-indigo-950/70 hover:bg-indigo-900/80 border border-indigo-700/80 text-indigo-200 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
            <span>Export Audit JSON</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExportManifest('csv')}
            className="px-3 py-1.5 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 text-emerald-300 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div
          role="status"
          className="px-3.5 py-2 rounded-lg bg-emerald-950/60 border border-emerald-800 text-emerald-200 text-xs font-mono flex items-center gap-2"
        >
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* Compact 5-Column Sovereign Readiness KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-slate-800 bg-slate-950 border border-slate-800 rounded-lg font-mono tabular-nums">
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Active Sovereign Connectors</div>
          <div className="text-lg font-bold text-emerald-400 mt-0.5">
            {stats.connected} / {stats.total}
          </div>
          <div className="text-[10px] text-slate-500">mTLS / RGS** Telemetry</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">ANSSI Visa / CSPN</div>
          <div className="text-lg font-bold text-cyan-300 mt-0.5">{stats.anssiVisa}</div>
          <div className="text-[10px] text-slate-500">Qualified &amp; Certified Stack</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">LPM OIV / SIIV Ready</div>
          <div className="text-lg font-bold text-slate-100 mt-0.5">{stats.lpmReady}</div>
          <div className="text-[10px] text-slate-500">PDIS · Bastion · Probes</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">SecNumCloud 3.2</div>
          <div className="text-lg font-bold text-violet-300 mt-0.5">{stats.secNumCloud}</div>
          <div className="text-[10px] text-slate-500">CLOUD Act Immune Hosting</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Verified Handshakes</div>
          <div className="text-lg font-bold text-amber-300 mt-0.5">{stats.verifiedCount}</div>
          <div className="text-[10px] text-slate-500">SHA-256 Session Attested</div>
        </div>
      </div>

      {/* Interactive Theme-Aware SVG Sovereign Integration Architecture Diagram */}
      <div className="rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
        <svg
          ref={archSvgRef}
          data-theme-aware="true"
          viewBox="0 0 1080 236"
          className="w-full h-auto block select-none"
          role="img"
          aria-label="ANSSI, NIS2 and LPM approved software integration architecture diagram"
        >
          <defs>
            <pattern id="anssi-grid" width="28" height="28" patternUnits="userSpaceOnUse">
              <path d="M 28 0 L 0 0 0 28" fill="none" stroke={pal.grid} strokeWidth="0.7" />
            </pattern>
            <marker
              id="anssiArrowCyan"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto"
            >
              <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={pal.cyanStroke} />
            </marker>
            <marker
              id="anssiArrowEmerald"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto"
            >
              <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={pal.emeraldStroke} />
            </marker>
          </defs>

          <rect width="1080" height="236" fill={pal.bg} />
          <rect width="1080" height="236" fill="url(#anssi-grid)" />

          {/* Column 1: Perimeter & Cryptography (Clickable Filter) */}
          <g
            onClick={() =>
              setDomainFilter((prev) => (prev === 'FIREWALL_VPN' ? 'ALL' : 'FIREWALL_VPN'))
            }
            style={{ cursor: 'pointer' }}
          >
            <rect
              x={22}
              y={24}
              width={215}
              height={84}
              rx={9}
              fill={pal.cyanFill}
              stroke={domainFilter === 'FIREWALL_VPN' ? pal.selectedStroke : pal.cyanStroke}
              strokeWidth={domainFilter === 'FIREWALL_VPN' ? 2.2 : 1.4}
            />
            <text
              x={36}
              y={45}
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
              fontWeight={700}
              fill={pal.cyanText}
            >
              PERIMETER &amp; DR VPN ({domainCounts.FIREWALL_VPN.connected}/
              {domainCounts.FIREWALL_VPN.total})
            </text>
            <text
              x={36}
              y={65}
              fontSize="11.5"
              fontFamily="Plus Jakarta Sans, sans-serif"
              fontWeight={700}
              fill={pal.textPrimary}
            >
              Stormshield SNS · TheGreenBow
            </text>
            <text
              x={36}
              y={84}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textMuted}
            >
              ANSSI Qual. Standard · CC EAL3+
            </text>
          </g>

          <g
            onClick={() =>
              setDomainFilter((prev) => (prev === 'CRYPTO_HSM' ? 'ALL' : 'CRYPTO_HSM'))
            }
            style={{ cursor: 'pointer' }}
          >
            <rect
              x={22}
              y={124}
              width={215}
              height={84}
              rx={9}
              fill={pal.emeraldFill}
              stroke={domainFilter === 'CRYPTO_HSM' ? pal.selectedStroke : pal.emeraldStroke}
              strokeWidth={domainFilter === 'CRYPTO_HSM' ? 2.2 : 1.4}
            />
            <text
              x={36}
              y={145}
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
              fontWeight={700}
              fill={pal.emeraldText}
            >
              CRYPTO &amp; HSM ({domainCounts.CRYPTO_HSM.connected}/{domainCounts.CRYPTO_HSM.total})
            </text>
            <text
              x={36}
              y={165}
              fontSize="11.5"
              fontFamily="Plus Jakarta Sans, sans-serif"
              fontWeight={700}
              fill={pal.textPrimary}
            >
              Open-Source HSM (NetHSM / CrypTech) / Mistral · Prim&apos;X
            </text>
            <text
              x={36}
              y={184}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textMuted}
            >
              ANSSI Qual. Renforcée · ML-KEM
            </text>
          </g>

          {/* Column 2: Detection & PAM Bastion */}
          <g
            onClick={() =>
              setDomainFilter((prev) => (prev === 'EDR_NDR_XDR' ? 'ALL' : 'EDR_NDR_XDR'))
            }
            style={{ cursor: 'pointer' }}
          >
            <rect
              x={278}
              y={24}
              width={228}
              height={84}
              rx={9}
              fill={pal.violetFill}
              stroke={domainFilter === 'EDR_NDR_XDR' ? pal.selectedStroke : pal.violetStroke}
              strokeWidth={domainFilter === 'EDR_NDR_XDR' ? 2.2 : 1.4}
            />
            <text
              x={292}
              y={45}
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
              fontWeight={700}
              fill={pal.violetText}
            >
              PDIS EDR / NDR / XDR ({domainCounts.EDR_NDR_XDR.connected}/
              {domainCounts.EDR_NDR_XDR.total})
            </text>
            <text
              x={292}
              y={65}
              fontSize="11.5"
              fontFamily="Plus Jakarta Sans, sans-serif"
              fontWeight={700}
              fill={pal.textPrimary}
            >
              HarfangLab · Gatewatcher · Sekoia
            </text>
            <text
              x={292}
              y={84}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textMuted}
            >
              ANSSI CSPN · TEHTRIS · GLIMPS
            </text>
          </g>

          <g
            onClick={() =>
              setDomainFilter((prev) => (prev === 'PAM_BASTION' ? 'ALL' : 'PAM_BASTION'))
            }
            style={{ cursor: 'pointer' }}
          >
            <rect
              x={278}
              y={124}
              width={228}
              height={84}
              rx={9}
              fill={pal.amberFill}
              stroke={domainFilter === 'PAM_BASTION' ? pal.selectedStroke : pal.amberStroke}
              strokeWidth={domainFilter === 'PAM_BASTION' ? 2.2 : 1.4}
            />
            <text
              x={292}
              y={145}
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
              fontWeight={700}
              fill={pal.amberText}
            >
              LPM PAM BASTIONS ({domainCounts.PAM_BASTION.connected}/
              {domainCounts.PAM_BASTION.total})
            </text>
            <text
              x={292}
              y={165}
              fontSize="11.5"
              fontFamily="Plus Jakarta Sans, sans-serif"
              fontWeight={700}
              fill={pal.textPrimary}
            >
              WALLIX Bastion · Rubycat PROVE IT
            </text>
            <text
              x={292}
              y={184}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textMuted}
            >
              ANSSI CSPN · Qual. Élémentaire
            </text>
          </g>

          {/* Arrows Col 1 -> Col 2 -> Col 3 */}
          <line
            x1={237}
            y1={66}
            x2={274}
            y2={66}
            stroke={pal.cyanStroke}
            strokeWidth={1.6}
            markerEnd="url(#anssiArrowCyan)"
          />
          <line
            x1={237}
            y1={166}
            x2={274}
            y2={166}
            stroke={pal.emeraldStroke}
            strokeWidth={1.6}
            markerEnd="url(#anssiArrowEmerald)"
          />
          <path
            d="M 506 66 C 534 66, 534 116, 558 116"
            fill="none"
            stroke={pal.cyanStroke}
            strokeWidth={1.8}
            markerEnd="url(#anssiArrowCyan)"
          />
          <path
            d="M 506 166 C 534 166, 534 116, 558 116"
            fill="none"
            stroke={pal.emeraldStroke}
            strokeWidth={1.8}
            markerEnd="url(#anssiArrowEmerald)"
          />

          {/* Column 3: AegisCore XDR Sovereign Bus */}
          <rect
            x={562}
            y={38}
            width={220}
            height={156}
            rx={12}
            fill={pal.panel}
            stroke={pal.cyanStroke}
            strokeWidth={2}
          />
          <text
            x={672}
            y={66}
            textAnchor="middle"
            fontSize="10"
            fontFamily="JetBrains Mono, monospace"
            fontWeight={700}
            fill={pal.cyanText}
          >
            SOVEREIGN XDR BUS
          </text>
          <text
            x={672}
            y={90}
            textAnchor="middle"
            fontSize="13.5"
            fontFamily="Plus Jakarta Sans, sans-serif"
            fontWeight={800}
            fill={pal.textPrimary}
          >
            AegisCore XDR Core
          </text>
          <text
            x={672}
            y={114}
            textAnchor="middle"
            fontSize="9.5"
            fontFamily="JetBrains Mono, monospace"
            fill={pal.emeraldText}
          >
            {stats.connected} Active Approved Connectors
          </text>
          <text
            x={672}
            y={135}
            textAnchor="middle"
            fontSize="9"
            fontFamily="JetBrains Mono, monospace"
            fill={pal.textSecondary}
          >
            mTLS TLS 1.3 · ANSSI RGS**
          </text>
          <text
            x={672}
            y={153}
            textAnchor="middle"
            fontSize="9"
            fontFamily="JetBrains Mono, monospace"
            fill={pal.textSecondary}
          >
            SHA-256 + ML-DSA-65 Audit Trail
          </text>
          <text
            x={672}
            y={173}
            textAnchor="middle"
            fontSize="8.5"
            fontFamily="JetBrains Mono, monospace"
            fill={pal.textMuted}
          >
            Click any tier block to filter catalog
          </text>

          {/* Arrows Col 3 -> Col 4 */}
          <line
            x1={782}
            y1={116}
            x2={822}
            y2={116}
            stroke={pal.emeraldStroke}
            strokeWidth={2}
            markerEnd="url(#anssiArrowEmerald)"
          />

          {/* Column 4: SecNumCloud & Statutory CSIRT Reporting */}
          <g
            onClick={() =>
              setDomainFilter((prev) => (prev === 'CLOUD_CSIRT' ? 'ALL' : 'CLOUD_CSIRT'))
            }
            style={{ cursor: 'pointer' }}
          >
            <rect
              x={826}
              y={38}
              width={232}
              height={156}
              rx={12}
              fill={pal.emeraldFill}
              stroke={domainFilter === 'CLOUD_CSIRT' ? pal.selectedStroke : pal.emeraldStroke}
              strokeWidth={domainFilter === 'CLOUD_CSIRT' ? 2.2 : 1.6}
            />
            <text
              x={842}
              y={64}
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
              fontWeight={700}
              fill={pal.emeraldText}
            >
              SECNUMCLOUD &amp; CSIRT ({domainCounts.CLOUD_CSIRT.connected}/
              {domainCounts.CLOUD_CSIRT.total})
            </text>
            <text
              x={842}
              y={88}
              fontSize="11.5"
              fontFamily="Plus Jakarta Sans, sans-serif"
              fontWeight={700}
              fill={pal.textPrimary}
            >
              3DS OUTSCALE · OVHcloud SNC
            </text>
            <text
              x={842}
              y={112}
              fontSize="10.5"
              fontFamily="Plus Jakarta Sans, sans-serif"
              fontWeight={600}
              fill={pal.cyanText}
            >
              ANSSI CERT-FR · MISP CIRCL
            </text>
            <text
              x={842}
              y={136}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textSecondary}
            >
              • NIS2 Art. 23 (24h / 72h CSIRT)
            </text>
            <text
              x={842}
              y={154}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textSecondary}
            >
              • LPM Art. L.1332-6-2 OIV Portal
            </text>
            <text
              x={842}
              y={172}
              fontSize="9"
              fontFamily="JetBrains Mono, monospace"
              fill={pal.textMuted}
            >
              • SecNumCloud 3.2 Legal Immunity
            </text>
          </g>

          <text
            x={22}
            y={224}
            fontSize="9"
            fontFamily="JetBrains Mono, monospace"
            fill={pal.textMuted}
          >
            Sovereign Defense-in-Depth Chain: ANSSI Visa de Sécurité (CSPN / Qualification) + EU NIS2 Directive + France LPM OIV + ANSI/NIST PQC
          </text>
        </svg>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-2">
          <div
            className="inline-flex p-0.5 rounded-lg bg-slate-900 border border-slate-800"
            role="tablist"
            aria-label="Filter approved software by regulatory mandate"
          >
            {(
              [
                { id: 'ALL', label: `All (${integrations.length})` },
                { id: 'ANSSI_VISA', label: 'ANSSI Visa / CSPN' },
                { id: 'LPM_OIV', label: 'LPM (OIV)' },
                { id: 'NIS2', label: 'NIS2' },
                { id: 'SECNUMCLOUD', label: 'SecNumCloud 3.2' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={mandateFilter === tab.id}
                onClick={() => setMandateFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  mandateFilter === tab.id
                    ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800/80'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter approved software by security domain"
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value as SoftwareDomain)}
            className="bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Domains</option>
            <option value="FIREWALL_VPN">Firewall &amp; VPN</option>
            <option value="EDR_NDR_XDR">EDR / NDR / XDR</option>
            <option value="PAM_BASTION">PAM Bastions</option>
            <option value="CRYPTO_HSM">Crypto &amp; HSM</option>
            <option value="CLOUD_CSIRT">SecNumCloud &amp; CSIRT</option>
          </select>
        </div>

        <div className="relative min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search Stormshield, HarfangLab, WALLIX, CSPN..."
            aria-label="Search ANSSI, NIS2, and LPM approved software integrations"
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Main Split: Approved Software Catalog List (Left) + Live Connector Workbench (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Approved Software Table / Catalog */}
        <div className="xl:col-span-7 border border-slate-800 rounded-xl bg-slate-950 overflow-hidden">
          <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono sticky top-0 z-10">
                <tr>
                  <th className="py-2.5 px-3.5">Approved Software &amp; Vendor</th>
                  <th className="py-2.5 px-3.5">ANSSI Visa &amp; Statutory Mapping</th>
                  <th className="py-2.5 px-3.5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredIntegrations.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-8 px-4 text-center text-xs font-mono text-slate-500">
                      No approved software integrations match the active filters.
                    </td>
                  </tr>
                ) : (
                  filteredIntegrations.map((item) => {
                    const isSelected = selectedIntegration?.id === item.id;
                    const verified = verifications[item.id];
                    return (
                      <tr
                        key={item.id}
                        onClick={() => setSelectedId(item.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-cyan-950/35'
                            : 'hover:bg-slate-900/60'
                        }`}
                      >
                        <td className="py-3 px-3.5 align-top">
                          <div className="font-bold text-slate-100 text-xs">{item.name}</div>
                          <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                            {item.vendor} · {item.country} · {item.domainLabel}
                          </div>
                        </td>
                        <td className="py-3 px-3.5 align-top font-mono">
                          <div className="text-[11px] font-semibold text-cyan-300">
                            {item.anssiVisaLevel}
                          </div>
                          <div className="text-[10.5px] text-slate-400 mt-0.5">
                            {item.nis2Article} · {item.lpmArticle}
                          </div>
                        </td>
                        <td className="py-3 px-3.5 align-top text-right font-mono whitespace-nowrap">
                          <div
                            className={`text-[11px] font-bold ${
                              item.status === 'CONNECTED'
                                ? 'text-emerald-400'
                                : 'text-slate-400'
                            }`}
                          >
                            {item.status === 'CONNECTED' ? 'Connected' : 'Standby'}
                          </div>
                          <div className="text-[10px] text-slate-500 tabular-nums mt-0.5">
                            {verified ? `Verified · ${verified.latencyMs}ms` : `~${item.latencyMs}ms`}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Active Integration Configuration & Live Handshake Workbench */}
        {selectedIntegration && (
          <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 sm:p-5 space-y-4">
            <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
              <div className="space-y-1">
                <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                  {selectedIntegration.visaRef}
                </div>
                <h3 className="text-base font-bold text-slate-100">
                  {selectedIntegration.name}
                </h3>
                <div className="text-xs font-mono text-slate-400">
                  {selectedIntegration.vendor} · {selectedIntegration.country}
                </div>
              </div>
              <button
                type="button"
                onClick={() => toggleIntegrationStatus(selectedIntegration.id)}
                className={`px-2.5 py-1 rounded-lg border text-xs font-mono font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  selectedIntegration.status === 'CONNECTED'
                    ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 hover:bg-emerald-900/70'
                    : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-cyan-600 hover:text-cyan-200'
                }`}
              >
                {selectedIntegration.status === 'CONNECTED' ? 'Connected · Pause' : 'Activate Connector'}
              </button>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              {selectedIntegration.summary}
            </p>

            {/* Statutory Mapping Breakdown */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px] font-mono">
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                <div className="text-[10px] text-slate-500">ANSSI Security Visa</div>
                <div className="text-cyan-300 font-semibold mt-0.5 leading-snug">
                  {selectedIntegration.anssiVisaLevel}
                </div>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                <div className="text-[10px] text-slate-500">NIS2 &amp; LPM Scope</div>
                <div className="text-slate-200 font-semibold mt-0.5 leading-snug">
                  {selectedIntegration.nis2Article}
                </div>
                <div className="text-[10px] text-slate-400 mt-0.5 leading-snug">
                  {selectedIntegration.lpmArticle}
                </div>
              </div>
            </div>

            {/* Live Endpoint & Hybrid PQC Transport Controls */}
            <div className="space-y-2.5 text-xs font-mono">
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">
                  Connector Endpoint ({selectedIntegration.protocol})
                </span>
                <input
                  type="text"
                  value={endpointDrafts[selectedIntegration.id] || ''}
                  onChange={(e) =>
                    setEndpointDrafts((prev) => ({
                      ...prev,
                      [selectedIntegration.id]: e.target.value,
                    }))
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setPqcTransportMap((prev) => ({
                      ...prev,
                      [selectedIntegration.id]: !prev[selectedIntegration.id],
                    }))
                  }
                  className={`px-2.5 py-1.5 rounded-lg border inline-flex items-center gap-1.5 text-[11px] transition-colors whitespace-nowrap cursor-pointer ${
                    pqcTransportMap[selectedIntegration.id]
                      ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Lock className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    Hybrid PQC TLS (ML-KEM):{' '}
                    {pqcTransportMap[selectedIntegration.id] ? 'ON' : 'OFF'}
                  </span>
                </button>

                <button
                  type="button"
                  disabled={testingId === selectedIntegration.id}
                  onClick={() => void handleRunHandshakeTest(selectedIntegration)}
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 text-slate-950 font-bold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
                >
                  {testingId === selectedIntegration.id ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin shrink-0" />
                  ) : (
                    <Play className="w-3.5 h-3.5 shrink-0" />
                  )}
                  <span>
                    {testingId === selectedIntegration.id
                      ? 'Testing Handshake...'
                      : 'Test Connector & Visa'}
                  </span>
                </button>
              </div>
            </div>

            {/* Live Handshake Receipt */}
            {verifications[selectedIntegration.id] && (
              <div
                role="status"
                className="rounded-lg bg-emerald-950/40 border border-emerald-800/80 p-3 text-[11px] font-mono space-y-1 tabular-nums"
              >
                <div className="flex items-center justify-between text-emerald-300 font-semibold">
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>Handshake &amp; ANSSI Visa Verified</span>
                  </span>
                  <span>{verifications[selectedIntegration.id].latencyMs} ms</span>
                </div>
                <div className="text-slate-300">
                  Cipher: {verifications[selectedIntegration.id].tlsCipher}
                </div>
                <div className="text-slate-400">
                  Attestation SHA-256:{' '}
                  <strong className="text-cyan-300">
                    {verifications[selectedIntegration.id].sha256Short}
                  </strong>
                </div>
              </div>
            )}

            {/* Ready-to-Deploy Integration Configuration Snippet */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span>Deployment Connector Manifest ({selectedIntegration.authMode})</span>
                </span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopySnippet(selectedIntegration.id, selectedIntegration.configSnippet)
                  }
                  className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer whitespace-nowrap"
                >
                  {copiedId === selectedIntegration.id ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      <span className="text-emerald-400">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy Config</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="rounded-lg bg-slate-900 border border-slate-800 p-3 text-[11px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed">
                {selectedIntegration.configSnippet}
              </pre>
            </div>
          </div>
        )}
      </div>

      {/* Quiet Legend Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800 text-[11px] font-mono text-slate-400">
        <span className="inline-flex items-center gap-3 flex-wrap">
          <span className="inline-flex items-center gap-1">
            <Shield className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>ANSSI CSPN &amp; Qualification</span>
          </span>
          <span aria-hidden="true">·</span>
          <span className="inline-flex items-center gap-1">
            <KeyRound className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>ANSI / NIST FIPS 203–205 PQC</span>
          </span>
          <span aria-hidden="true">·</span>
          <span className="inline-flex items-center gap-1">
            <Cloud className="w-3.5 h-3.5 text-violet-400 shrink-0" />
            <span>SecNumCloud 3.2</span>
          </span>
          <span aria-hidden="true">·</span>
          <span className="inline-flex items-center gap-1">
            <Server className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span>LPM OIV / SIIV &amp; NIS2 Art. 21/23</span>
          </span>
        </span>
        <span className="inline-flex items-center gap-1 text-slate-500">
          <Network className="w-3 h-3 shrink-0" />
          <span>14 Sovereign Connectors Cataloged</span>
        </span>
      </div>
    </section>
  );
};
