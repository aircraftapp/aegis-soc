import React, { useMemo, useState, useEffect } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  ComposedChart,
  Area,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  Network,
  Search,
  Download,
  CheckCircle2,
  ShieldCheck,
  ArrowRight,
  Lock,
  Layers,
  KeyRound,
  Cpu,
  Server,
  AlertTriangle,
  Activity,
  RefreshCw,
  Pause,
  Play,
  Radio,
  BellRing,
  Wrench,
  Zap,
  ShieldAlert,
  KeySquare,
  Check,
  FlaskConical,
} from 'lucide-react';
import {
  MatrixOfFlowsComplianceVerifier,
  type FleetScaleAttestationSummary,
} from './MatrixOfFlowsComplianceVerifier';
import {
  DryRunEvaluableRule,
  FirewallDryRunSimulator,
} from './FirewallDryRunSimulator';
import type { FirewallNode, FirewallType } from '../types/security';
import { INITIAL_FIREWALL_NODES } from '../data/mockSecurityData';
import {
  buildHyperscaleFirewallFleet,
  FLEET_REGIONS,
  INITIAL_TENANTS,
} from '../utils/hyperscaleFirewallFleet';

export type FlowDirection = 'NORTH_SOUTH' | 'EAST_WEST' | 'CONTROL_PLANE' | 'QUANTUM_OPTICAL';
export type SolutionLicenseModel = 'COMMERCIAL' | 'OPEN_SOURCE' | 'HYBRID';

export interface FlowFleetScaleProfile {
  scopeLabel: string;
  tenantCodes: string[] | 'ALL';
  platformFilter?: FirewallType[];
  shardFanoutSla: string;
  controlPlaneMsgPerSec: number;
  vrfIsolationMode: string;
}

export interface SecuritySolutionFlowRow {
  id: string;
  solutionCategory: string;
  commercialVendors: string;
  openSourceOptions: string;
  sourceZone: string;
  destinationZone: string;
  flowDirection: FlowDirection;
  portsAndProtocols: string;
  transportCrypto: string;
  telemetryExport: string;
  licenseModel: SolutionLicenseModel;
  featureSet: {
    l7Dpi: boolean;
    mtlsZeroTrust: boolean;
    ebpfKernel: boolean;
    microsegmentation: boolean;
    pqcOrQkd: boolean;
    autoQuarantine: boolean;
    otIcsSupport: boolean;
  };
  architectureNotes: string;
  fleetScale: FlowFleetScaleProfile;
}

export const SECURITY_SOLUTION_FLOWS: SecuritySolutionFlowRow[] = [
  {
    id: 'flow-ngfw-perimeter',
    solutionCategory: 'Perimeter NGFW & Sovereign Edge',
    commercialVendors: 'Palo Alto PA-Series, Fortinet FortiGate, Stormshield SNS, Check Point',
    openSourceOptions: 'OpenBSD PF, OPNsense, pfSense, Linux nftables / XDP',
    sourceZone: 'Untrusted WAN / IXP Peering',
    destinationZone: 'DMZ / Ingress Load Balancers',
    flowDirection: 'NORTH_SOUTH',
    portsAndProtocols: 'TCP 443, UDP 443 (QUIC), UDP 500/4500 (IKEv2), BGP TCP 179',
    transportCrypto: 'TLS 1.3 + Hybrid ML-KEM-768 / IPsec AES-256-GCM',
    telemetryExport: 'CEF / Syslog TLS (TCP 6514), IPFIX / NetFlow v9 (UDP 2055)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: false,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Enforces first-hop DDoS rate limiting, RPKI BGP edge validation, geo-fencing, and hardware TLS decryption before handing traffic to internal ZTNA proxies.',
    fleetScale: {
      scopeLabel: 'All 6 Regions · Edge & Perimeter Tier',
      tenantCodes: 'ALL',
      platformFilter: ['openbsd_pf', 'linux_nftables', 'freebsd_ipfw', 'stormshield_sns', 'opnsense', 'palo_alto', 'fortinet'],
      shardFanoutSla: '<3.1s across 32 edge shards',
      controlPlaneMsgPerSec: 12400,
      vrfIsolationMode: 'Per-Tenant Edge rdomain / VRF Ingress ACL',
    },
  },
  {
    id: 'flow-ztna-sdp',
    solutionCategory: 'ZTNA & Identity-Aware Proxy (SDP)',
    commercialVendors: 'Zscaler ZPA, Cloudflare Access, Palo Alto Prisma Access, Netskope',
    openSourceOptions: 'OpenZiti, Pomerium, Envoy Proxy, WireGuard + Headscale, Teleport',
    sourceZone: 'Remote Workforce / Edge Devices',
    destinationZone: 'Private App Enclaves & K8s APIs',
    flowDirection: 'NORTH_SOUTH',
    portsAndProtocols: 'TCP 443 (mTLS), UDP 51820 (WireGuard), TCP 8443 (OIDC/SAML)',
    transportCrypto: 'mTLS 1.3 + SPIFFE SVID + WireGuard PQC Rosenpass',
    telemetryExport: 'JSON Audit Stream (HTTPS), OpenTelemetry gRPC (TCP 4317)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: false,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: false,
    },
    architectureNotes:
      'Eliminates inbound VPN attack surfaces using outbound-only encrypted broker connectors; verifies hardware FIDO2 + TPM 2.0 posture per session.',
    fleetScale: {
      scopeLabel: 'Enterprise & Sovereign Access Brokers',
      tenantCodes: ['OIV-GRID', 'FIN-DORA', 'TEL-5G', 'BIO-HDS'],
      shardFanoutSla: '<1.8s SPIFFE SVID revocation',
      controlPlaneMsgPerSec: 6800,
      vrfIsolationMode: 'SPIFFE Trust Domain + Dedicated Tenant Broker VRF',
    },
  },
  {
    id: 'flow-ebpf-microseg',
    solutionCategory: 'East-West Micro-Segmentation & Service Mesh',
    commercialVendors: 'VMware NSX-T / vDefend DFW, Illumio Core, Guardicore, Isovalent Enterprise',
    openSourceOptions: 'Cilium eBPF, OpenStack Neutron OVN, Calico, Istio Ambient Mesh',
    sourceZone: 'App Tier / Microservice Pods',
    destinationZone: 'Database Tier / Internal APIs',
    flowDirection: 'EAST_WEST',
    portsAndProtocols: 'UDP 4789 (VXLAN), UDP 6081 (GENEVE), TCP 5432/6379/9092 (mTLS)',
    transportCrypto: 'WireGuard / IPsec Transparent Mesh + SPIFFE mTLS 1.3',
    telemetryExport: 'Hubble Flow Logs (gRPC 4244), OVN IPFIX, eBPF RingBuffer',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: false,
      autoQuarantine: true,
      otIcsSupport: false,
    },
    architectureNotes:
      'Enforces kernel-level default-deny East-West ACLs keyed by workload identity/labels rather than static IPs, stopping lateral movement inside datacenters.',
    fleetScale: {
      scopeLabel: 'Linux eBPF / Cilium / NSX-T Workload Nodes',
      tenantCodes: 'ALL',
      platformFilter: ['linux_nftables', 'cilium_tetragon', 'vmware_nsxt', 'vmware_nsx_advanced'],
      shardFanoutSla: '<1.2s eBPF map & NSX DFW push',
      controlPlaneMsgPerSec: 15600,
      vrfIsolationMode: 'Dedicated K8s Namespace + VXLAN/GENEVE VNI Binding',
    },
  },
  {
    id: 'flow-edr-xdr',
    solutionCategory: 'Endpoint Detection & Response (EDR / XDR)',
    commercialVendors: 'CrowdStrike Falcon, SentinelOne Singularity, HarfangLab (ANSSI), Sekoia.io',
    openSourceOptions: 'Wazuh, Falco (CNCF Runtime), Osquery, Velociraptor, Auditd/eBPF',
    sourceZone: 'Servers, Workstations & K8s Nodes',
    destinationZone: 'XDR Telemetry Collector & SOAR Bus',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 443 (Agent Cloud/On-Prem), TCP 1514/1515 (Wazuh), gRPC 4317',
    transportCrypto: 'Pinned mTLS 1.3 + Signed Binary Policy Manifests',
    telemetryExport: 'OCSF JSON / STIX 2.1 / ECS over Kafka TLS (TCP 9093)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: false,
      autoQuarantine: true,
      otIcsSupport: false,
    },
    architectureNotes:
      'Streams syscall, process-tree, memory-injection, and FIM telemetry; triggers sub-second host network containment when anomaly score exceeds threshold.',
    fleetScale: {
      scopeLabel: 'All 15,000+ Fleet Host Sensors & Collectors',
      tenantCodes: 'ALL',
      shardFanoutSla: '<950ms host containment trigger',
      controlPlaneMsgPerSec: 21500,
      vrfIsolationMode: 'Tenant-Partitioned Kafka TLS Topics + mTLS Client Cert',
    },
  },
  {
    id: 'flow-ndr-ids',
    solutionCategory: 'NDR & Deep Packet Inspection (IDS/IPS)',
    commercialVendors: 'Nozomi Networks (OT), Claroty, Vectra AI, Gatewatcher, Darktrace',
    openSourceOptions: 'Suricata 7, Zeek (Bro), Arkime (Moloch), Malcolm, Snort 3',
    sourceZone: 'Optical TAPs / Switch SPAN Mirrors',
    destinationZone: 'Out-of-Band Sensor & SIEM Lake',
    flowDirection: 'EAST_WEST',
    portsAndProtocols: 'Passive L1/L2 Mirror (0 TX), Outbound EVE JSON (TCP 9200 / 9093)',
    transportCrypto: 'One-Way Optical TAP + Encrypted OOB Management VLAN',
    telemetryExport: 'Suricata EVE JSON, Zeek TSV/JSON, PCAP Forensic Ring',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: false,
      ebpfKernel: true,
      microsegmentation: false,
      pqcOrQkd: false,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Passively dissects Modbus/TCP, S7comm, DNP3, IEC 60870-5-104, JA4 TLS fingerprints, and DNS tunneling without adding latency to production paths.',
    fleetScale: {
      scopeLabel: 'All 6 Regions · Passive Optical TAP & SPAN Tier',
      tenantCodes: 'ALL',
      shardFanoutSla: '0ms inline latency (OOB TAP)',
      controlPlaneMsgPerSec: 19200,
      vrfIsolationMode: 'Out-of-Band Sensor VLAN Tagged by Tenant VNI',
    },
  },
  {
    id: 'flow-siem-soar',
    solutionCategory: 'SIEM, Data Lake & Autonomous SOAR',
    commercialVendors: 'Splunk Enterprise, Microsoft Sentinel, Google SecOps, IBM QRadar',
    openSourceOptions: 'OpenSearch Security, Graylog, Shuffle SOAR, TheHive + Cortex, MISP',
    sourceZone: 'All Firewalls, EDR, Cloud APIs & IAM',
    destinationZone: 'SOC Correlation Engine & Case Vault',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 6514 (Syslog TLS), TCP 9093 (Kafka), HTTPS 443 (SOAR Webhooks)',
    transportCrypto: 'mTLS 1.3 + WORM SHA-256 / Merkle Chain Signing',
    telemetryExport: 'STIX/TAXII 2.1, PDF/CSV DORA/NIS2 Regulatory Reports',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: false,
      microsegmentation: false,
      pqcOrQkd: false,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Correlates cross-domain alerts into MITRE ATT&CK kill chains and dispatches authenticated containment calls back to PF, nftables, NSX, and EDR agents.',
    fleetScale: {
      scopeLabel: 'All 15,000+ Firewalls · Regional Log Aggregators',
      tenantCodes: 'ALL',
      shardFanoutSla: '<1.5s cross-region correlation',
      controlPlaneMsgPerSec: 48000,
      vrfIsolationMode: 'Per-Tenant WORM Index Partition + Merkle Seal',
    },
  },
  {
    id: 'flow-iam-pam-kms',
    solutionCategory: 'IAM, Privileged Access (PAM) & HSM KMS',
    commercialVendors: 'CyberArk, Wallix (ANSSI), Open-Source HSM (Nitrokey NetHSM / CrypTech), BeyondTrust, Okta',
    openSourceOptions: 'Keycloak, HashiCorp Vault / OpenBao, OpenStack Keystone + Barbican',
    sourceZone: 'Admins, CI/CD Runners & Workloads',
    destinationZone: 'Bastion Vaults, KMIP / PKCS#11 HSMs',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 443 (OIDC/Vault API), TCP 5696 (KMIP), TCP 1792 (HSM NTLS), TCP 22',
    transportCrypto: 'FIDO2/WebAuthn + mTLS 1.3 + FIPS 140-3 Level 3 HSM',
    telemetryExport: 'Immutable Session Video + Key Rotation Audit Logs (Syslog TLS)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: false,
      microsegmentation: false,
      pqcOrQkd: true,
      autoQuarantine: false,
      otIcsSupport: true,
    },
    architectureNotes:
      'Issues ephemeral JIT credentials (15-min TTL) and manages Customer-Held HYOK encryption keys for sovereign cloud and on-premises OpenStack/VMware clusters.',
    fleetScale: {
      scopeLabel: 'All 15,000+ Nodes · Privileged Bastion & HYOK Plane',
      tenantCodes: 'ALL',
      shardFanoutSla: '<2.0s JIT token revocation',
      controlPlaneMsgPerSec: 4200,
      vrfIsolationMode: 'Dedicated HSM Partition & KMS Vault per Tenant VRF',
    },
  },
  {
    id: 'flow-qkd-dci',
    solutionCategory: 'QKD Optical Encryption & PQC DCI Fabric',
    commercialVendors: 'ID Quantique Cerberis, Toshiba QKD, LuxQuanta, ThinkQuantum, ADVA FSP 3000',
    openSourceOptions: 'ETSI GS QKD 014 KME Simulator, QKDNetSim (ns-3), QuISP, NetSquid, liboqs',
    sourceZone: 'DC-1 Optical Encryptor & KME (Paris)',
    destinationZone: 'DC-2 Optical Encryptor & KME (Frankfurt)',
    flowDirection: 'QUANTUM_OPTICAL',
    portsAndProtocols: '1310nm/1550nm Quantum Channel (Dark Fiber), HTTPS 443 (ETSI QKD-014 REST)',
    transportCrypto: 'Information-Theoretic BB84/CV-QKD + AES-256-GCM + ML-KEM-1024 Hybrid',
    telemetryExport: 'QBER %, Secure Key Rate (kbps), Optical LOS Alarms (SNMPv3/gNMI)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: false,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Feeds fresh quantum-derived symmetric keys via ETSI GS QKD 014 REST API into Layer-1 DWDM/MACsec encryptors and IPsec gateways; aborts immediately if QBER > 11%.',
    fleetScale: {
      scopeLabel: 'Sovereign Inter-DC Backbone (OIV / FIN / DEF)',
      tenantCodes: ['OIV-GRID', 'FIN-DORA', 'DEF-SEC'],
      shardFanoutSla: '<25ms ETSI QKD-014 key rollover',
      controlPlaneMsgPerSec: 1600,
      vrfIsolationMode: 'Dedicated Dark Fiber Wavelength + Tenant KME Context',
    },
  },
  {
    id: 'flow-ot-diode',
    solutionCategory: 'OT/ICS Purdue L3.5 DMZ & Hardware Optical Diode',
    commercialVendors: 'Fox-IT DataDiode, Owl Cyber Defense, Waterfall Security, Hirschmann Tofino',
    openSourceOptions: 'OpenBSD PF Air-Gap Relay, Linux UDP Unidirectional Proxy, Zeek ICS',
    sourceZone: 'Purdue L1-L3 SCADA / PLC Cells',
    destinationZone: 'Enterprise IT Historian & SOC Lake',
    flowDirection: 'NORTH_SOUTH',
    portsAndProtocols: 'Physical Unidirectional Fiber (TX Only), UDP 514/4840 (OPC-UA Mirror)',
    transportCrypto: 'Physical Galvanic/Optical Isolation + SHA-256 Signed Batch Frames',
    telemetryExport: 'Unidirectional Telemetry Mirror (Zero Return Path Permitted)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: false,
      ebpfKernel: false,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: false,
      otIcsSupport: true,
    },
    architectureNotes:
      'Physically prevents IT-to-OT attack propagation while streaming read-only telemetry to enterprise SOC monitoring.',
    fleetScale: {
      scopeLabel: 'OT/SCADA Enclaves (OIV-GRID · DEF-SEC · PORT-OT)',
      tenantCodes: ['OIV-GRID', 'DEF-SEC', 'PORT-OT'],
      shardFanoutSla: 'Hardware 1-way TX (0 return path)',
      controlPlaneMsgPerSec: 3400,
      vrfIsolationMode: 'Purdue L3.5 Galvanic Air-Gap + Dedicated PF Anchors',
    },
  },
  {
    id: 'flow-oss-hsm-pkcs11',
    solutionCategory: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 & ML-DSA-65 Enclave',
    commercialVendors: 'Nitrokey NetHSM v2 (Open-Source PKCS#11), Entrust nShield 5, Utimaco u.trust',
    openSourceOptions: 'SoftHSMv2, PKCS11-Proxy, OpenSSL 3.5 OQS Provider, liboqs FIPS 204',
    sourceZone: 'PKCS#11 Console & PQC Signing Daemons',
    destinationZone: 'Open-Source HSM (NetHSM / CrypTech) HA Cluster (PA4 / FR5 / ZH4 / LUX)',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 1792 (NTLS mTLS HA), TCP 5696 (KMIP), PKCS#11 v3.0 (ML-DSA-65 / ML-KEM-1024)',
    transportCrypto: 'NTLS Mutual-TLS 1.3 + FIPS 140-3 Level 3 Tamper Mesh + NIST FIPS 204 ML-DSA-65',
    telemetryExport: 'SHA-256 Verified JSON Provenance Artifacts, Zeroization Logs & Health Fluctuation Ticker',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: false,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Anchors 4-tier NIST FIPS 204 ML-DSA-65 certificate chains inside FIPS 140-3 L3 tamper-responsive partitions with live health fluctuation telemetry and cryptographic JSON provenance export.',
    fleetScale: {
      scopeLabel: 'All 15,000+ Nodes · Policy Bundle Root-of-Trust',
      tenantCodes: 'ALL',
      shardFanoutSla: '<45ms ML-DSA-65 policy signing',
      controlPlaneMsgPerSec: 2800,
      vrfIsolationMode: 'Hardware Partition Isolation per Tenant VRF Keyring',
    },
  },
  {
    id: 'flow-preflight-dryrun-sandbox',
    solutionCategory: 'Pre-Flight Dry-Run Firewall Policy Sandbox & IT/OT Guard',
    commercialVendors: 'Tufin SecureTrack, AlgoSec Firewall Analyzer, VMware NSX Traceflow',
    openSourceOptions: 'AegisCore Dry-Run Evaluator (pf / nftables / ipfw / Cilium eBPF Shadow)',
    sourceZone: 'Firewall Fleet Control Plane & Policy Authors',
    destinationZone: 'Zero-Impact Pre-Commit Kernel Shadow Evaluator (IT Campus / DMZ / OT)',
    flowDirection: 'EAST_WEST',
    portsAndProtocols: 'Shadow Probe Loopback (TCP 445, 4840, 502, 443 · UDP 51820 · SPIFFE mTLS)',
    transportCrypto: 'mTLS 1.3 Signed Pre-Commit Policy Diffs + SPIFFE SVID + ML-KEM-768 Tunnel Verification',
    telemetryExport: 'Pre-Flight Evaluation JSON Trace, Microsecond Latency Profile & 5-Vector Batch Suite',
    licenseModel: 'OPEN_SOURCE',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Validates candidate firewall & Purdue L1–L4 microsegmentation policies against sample lateral SMB, Modbus FC06 write, and OPC-UA mTLS packet payloads before production commit.',
    fleetScale: {
      scopeLabel: 'All 15,000+ Nodes · Pre-Commit Canary Validator',
      tenantCodes: 'ALL',
      shardFanoutSla: '<120ms pre-flight diff verification',
      controlPlaneMsgPerSec: 5400,
      vrfIsolationMode: 'Shadow Evaluation Scoped per Tenant VRF & OS Syntax',
    },
  },
  {
    id: 'flow-rbac-abac-pam',
    solutionCategory: 'RBAC / ABAC Policy Decision Point & PAM Break-Glass',
    commercialVendors: 'CyberArk Privilege Cloud, Wallix Bastion (ANSSI), Saviynt, PingAuthorize',
    openSourceOptions: 'Open Policy Agent (OPA), Keycloak, Teleport, OpenBao JIT Vault',
    sourceZone: 'SOC Personas (Tier-1, Tier-3 Lead, CISO, Auditor) & PAM Vault',
    destinationZone: 'ABAC Policy Decision Point (PDP) & Immutable Governance Audit Ledger',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 443 (OIDC / FIDO2 WebAuthn), gRPC 8181 (ABAC PDP), TCP 6514 (Syslog TLS)',
    transportCrypto: 'Hardware FIDO2 + TPM 2.0 Device Trust Attestation + mTLS 1.3 Signed Audit Trail',
    telemetryExport: 'Real-Time Privilege Escalation Feed, Syslog TLS & Signed WORM CSV/JSON Governance Export',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: false,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Enforces least-privilege tiering and dynamic ABAC context (clearance, TPM trust score, geofence) across all firewall mutations, HSM ceremonies, and Break-Glass PAM escalations.',
    fleetScale: {
      scopeLabel: 'All 15,000+ Nodes · Four-Eyes Mutation Gate',
      tenantCodes: 'ALL',
      shardFanoutSla: '<18ms OPA ABAC decision latency',
      controlPlaneMsgPerSec: 7100,
      vrfIsolationMode: 'Tenant-Scoped ABAC Claims + Dual-Approval Lock',
    },
  },
  {
    id: 'flow-eu-sovereign-dc',
    solutionCategory: 'EU Sovereign On-Premises DC Interconnect (Dassault OUTSCALE / Gaia-X)',
    commercialVendors: 'Dassault Systèmes OUTSCALE (SecNumCloud 3.2), OVHcloud Sovereign, Exoscale',
    openSourceOptions: 'OpenStack Sovereign Core, Bird2 RPKI BGP, WireGuard Rosenpass PQC DCI',
    sourceZone: 'EU Sovereign On-Premises Core DC (Paris PA4 / Frankfurt FR5)',
    destinationZone: 'Sovereign DR Vault (Zurich ZH4 / Luxembourg DR04) & GRC Locker',
    flowDirection: 'QUANTUM_OPTICAL',
    portsAndProtocols: 'UDP 51820 (PQC WireGuard DCI), TCP 179 (RPKI BGP), 1550nm Dark Fiber + HTTPS 443',
    transportCrypto: 'SecNumCloud 3.2 Sovereign Isolation + Hybrid ML-KEM-1024 / QKD + WORM Merkle Seal',
    telemetryExport: 'DORA Art. 9 / NIS2 / ISO 27001 Sovereign Evidence Stream (Syslog TLS & Signed JSON)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Guarantees EU jurisdictional immunity (zero CLOUD Act exposure) for on-premises Dassault Systèmes OUTSCALE and Tier-IV sovereign datacenters with encrypted PQC/QKD replication.',
    fleetScale: {
      scopeLabel: 'EU Sovereign Core Regions (OIV / FIN / DEF / BIO)',
      tenantCodes: ['OIV-GRID', 'FIN-DORA', 'DEF-SEC', 'BIO-HDS'],
      shardFanoutSla: '<1.4s inter-DC sovereign sync',
      controlPlaneMsgPerSec: 6200,
      vrfIsolationMode: 'SecNumCloud 3.2 Sovereign VRF + Zero Cross-Jurisdiction Route',
    },
  },
  {
    id: 'flow-oss-vpn-pqc-tunnels',
    solutionCategory: 'Open-Source VPN & Hybrid PQC Tunneling (strongSwan / WireGuard+Rosenpass / OpenVPN DCO / iked)',
    commercialVendors: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 Identity Root (Optional Hardware Key Binding)',
    openSourceOptions: 'strongSwan 6.0 (RFC 9370), WireGuard + Rosenpass (Rust), OpenVPN 2.6 DCO + OpenSSL 3.5 / liboqs, OpenBSD iked(8), Libreswan 5.2',
    sourceZone: 'EU Sovereign Edge Gateways (Linux XFRM / OpenBSD ipsec(4) / WireGuard wg0)',
    destinationZone: 'Remote Sovereign Site Gateways, OT Purdue Conduits & HDS Remote Access',
    flowDirection: 'QUANTUM_OPTICAL',
    portsAndProtocols: 'UDP 500/4500 (IKEv2 RFC 9370 + ESP), UDP 51820/9999 (WireGuard + Rosenpass), UDP/TCP 1194 (OpenVPN DCO)',
    transportCrypto: 'IPsec RFC 9370 / WireGuard + X25519 + ML-KEM-1024 / Classic McEliece + ML-DSA-65 + AES-256-GCM',
    telemetryExport: 'swanctl / wg show / ikectl SA Telemetry & PQC Rekey Audit Ledger (JSON / Syslog TLS)',
    licenseModel: 'OPEN_SOURCE',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      '100% open-source dual-plane VPN tunneling combining RFC 9370 multi-exchange IPsec, Rosenpass 120s PQ PSK rotation for kernel WireGuard, and OpenSSL 3.5 TLS 1.3 PQC for OpenVPN DCO.',
    fleetScale: {
      scopeLabel: 'Open-Source BSD / Linux / OPNsense Tunnel Nodes',
      tenantCodes: 'ALL',
      platformFilter: ['openbsd_pf', 'linux_nftables', 'freebsd_ipfw', 'opnsense', 'cilium_tetragon'],
      shardFanoutSla: '120s Rosenpass PQ PSK rollover',
      controlPlaneMsgPerSec: 8900,
      vrfIsolationMode: 'Dedicated WireGuard / XFRM Interface per Tenant VRF',
    },
  },
  {
    id: 'flow-hyperscale-fleet-sync',
    solutionCategory: '15,000+ Hyperscale Fleet Policy Sync, Canary Rollout & HA State (CARP/pfsync)',
    commercialVendors: 'Panorama Scale-Out, FortiManager HA, VMware NSX Federation, Stormshield SMC',
    openSourceOptions: 'NATS JetStream mTLS Shards, gRPC Control Plane, OpenBSD CARP + pfsync, Linux conntrackd, GitOps Bundle Signer',
    sourceZone: 'AegisCore Regional Control Shards (32 Active Shards · 6 Regions)',
    destinationZone: '15,000+ Managed Multi-OS Firewalls (PF / nftables / IPFW / Cilium / NSX-T)',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 4222 (NATS JetStream mTLS), TCP 7443 (gRPC Policy Push), IP Proto 112 (CARP) / 240 (pfsync)',
    transportCrypto: 'mTLS 1.3 + ML-KEM-1024 + ML-DSA-65 Signed Policy Bundles (Canary 1%→10%→50%→100%)',
    telemetryExport: 'Shard Convergence Ledger, Drift SHA-256 Digest & OpenTelemetry gRPC (TCP 4317)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Orchestrates atomic signed ruleset distribution, drift reconciliation, and active-passive HA state sync across 15,000+ heterogeneous firewalls via 32 regional NATS/gRPC shards (~470 nodes/shard) with automatic canary rollback on latency or drop-rate anomalies.',
    fleetScale: {
      scopeLabel: 'Full 15,000+ Fleet · All 32 Regional Shards',
      tenantCodes: 'ALL',
      shardFanoutSla: '<4.2s global convergence (32 shards)',
      controlPlaneMsgPerSec: 18400,
      vrfIsolationMode: 'Signed Per-Tenant Policy Artifact + Shard ACL Isolation',
    },
  },
  {
    id: 'flow-multitenant-vrf-evpn',
    solutionCategory: 'Multi-Tenant VRF / VXLAN EVPN / SRv6 & BGP FlowSpec Anti-Leak Fabric',
    commercialVendors: 'Arista EOS EVPN, Cisco NX-OS / IOS-XR SRv6, Juniper Junos FlowSpec, VMware NSX-T VRF Lite',
    openSourceOptions: 'FRRouting (FRR) BGP EVPN + FlowSpec, Bird2 + Routinator RPKI, OpenBSD rdomain/vxlan(4), Linux VRF + SRv6',
    sourceZone: '6 Isolated Tenant VRFs (VRF-1010..6060 · VNI 10100..60600)',
    destinationZone: 'Multi-Region Underlay Spines, IXP Peers & Cross-Tenant Anti-Leak Guards',
    flowDirection: 'EAST_WEST',
    portsAndProtocols: 'UDP 4789 (VXLAN EVPN), UDP 6081 (GENEVE), TCP 179 (BGP EVPN/FlowSpec RFC 8955), TCP 323 (RPKI-RTR)',
    transportCrypto: 'mTLS 1.3 + WireGuard/IPsec AES-256-GCM Underlay + SPIFFE SVID Trust Domains',
    telemetryExport: 'Zero Cross-Tenant Leak Attestation, BGP RPKI Validation & IPFIX Flow Export (Syslog TLS)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Enforces cryptographic and data-plane isolation across all 6 multi-tenant VRFs (OIV-GRID, FIN-DORA, TEL-5G, DEF-SEC, BIO-HDS, PORT-OT) spanning 15,000+ nodes, blocking route leaks with RPKI ROA validation and hardware VNI/rdomain separation.',
    fleetScale: {
      scopeLabel: 'Full 15,000+ Fleet · 6 Tenant VRFs (VNI 10100–60600)',
      tenantCodes: 'ALL',
      shardFanoutSla: '<12ms EVPN route & FlowSpec update',
      controlPlaneMsgPerSec: 14200,
      vrfIsolationMode: 'Strict VRF-1010..6060 Hardware VNI + 0 Cross-Tenant Leak Guard',
    },
  },
  {
    id: 'flow-global-denylist-fanout',
    solutionCategory: 'Global Deny-List Fan-Out & Sub-Second Edge IP Quarantine Bus',
    commercialVendors: 'Palo Alto EDL, Fortinet External Threat Feed, Stormshield Global Blacklist, NSX-T DAG API',
    openSourceOptions: 'AegisCore Quarantine Bus (gRPC / NATS), OpenBSD pfctl <bruteforce>, Linux eBPF/XDP Maps, FreeBSD IPFW Tables, ExaBGP RTBH',
    sourceZone: 'SOC Quarantine Console, SOAR & D3 Volumetric Anomaly Detectors',
    destinationZone: '15,000+ Edge & Core Dynamic Block Tables (PF / XDP / IPFW / NSX-T)',
    flowDirection: 'CONTROL_PLANE',
    portsAndProtocols: 'TCP 7443 (gRPC IOC Delta Stream), TCP 4222 (NATS Fan-Out), TCP 179 (BGP RTBH / FlowSpec)',
    transportCrypto: 'mTLS 1.3 + ML-DSA-65 / Ed25519 Signed Quarantine Delta Frames + WORM Receipt',
    telemetryExport: 'Signed Global Quarantine Receipt JSON, Table Saturation Metrics & Syslog TLS (TCP 6514)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: false,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Broadcasts operator and autonomous SOAR source-IP quarantine actions into kernel-level PF tables, Linux eBPF/XDP drop maps, FreeBSD IPFW tables, and NSX-T dynamic address groups across 15,000+ firewalls in under 850ms p99.',
    fleetScale: {
      scopeLabel: 'Full 15,000+ Fleet · Global Deny-List Enforcement',
      tenantCodes: 'ALL',
      shardFanoutSla: '<850ms p99 global IP ban propagation',
      controlPlaneMsgPerSec: 24000,
      vrfIsolationMode: 'Global Emergency RTBH + Tenant-Scoped Override Tables',
    },
  },
  {
    id: 'flow-central-bank-clearing',
    solutionCategory: 'Central Bank & Tier-1 Interbank Payment Rails Guard (SWIFT CSP / TARGET2 / RTGS / Fedwire)',
    commercialVendors: 'SWIFT Alliance Gateway HSM, Thales payShield 10K, Stormshield SNS (FIN), Palo Alto PA-7500',
    openSourceOptions: 'OpenBSD PF Financial Enclave, Linux nftables VRF-2020 Guard, Nitrokey NetHSM PKCS#11, Suricata ISO 20022 DPI',
    sourceZone: 'FIN-DORA Clearing Enclave (VRF-2020 · VNI 20200 · Core Banking HSMs)',
    destinationZone: 'Central Bank Settlement Rails (ECB TARGET2/T2S, SWIFTNet, Fedwire, RBI RTGS, CLS)',
    flowDirection: 'NORTH_SOUTH',
    portsAndProtocols: 'TCP 443 / 48002 (SWIFTNet Link mTLS), TCP 8443 (ISO 20022 Clearing gRPC), TCP 1792 (HSM NTLS)',
    transportCrypto: 'mTLS 1.3 + FIPS 140-3 Level 3 HSM + ML-KEM-1024 + WORM Merkle Audit Chain',
    telemetryExport: 'DORA / SWIFT CSP v2025 / Basel III Immutable WORM JSON Audit & Syslog TLS (TCP 6514)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: false,
    },
    architectureNotes:
      'Isolates sovereign central-bank and Tier-1 commercial bank settlement traffic (ISO 20022 pacs.008/009, SWIFT FINplus, TARGET2/T2S, Fedwire, RTGS) inside dedicated FIN-DORA VRF-2020 hardware-attested conduits with dual-custody HSM signing and instant rail circuit-breakers.',
    fleetScale: {
      scopeLabel: 'FIN-DORA Clearing Enclave (VRF-2020 · VNI 20200)',
      tenantCodes: ['FIN-DORA'],
      shardFanoutSla: '<180ms HSM-attested payment rail gate',
      controlPlaneMsgPerSec: 3200,
      vrfIsolationMode: 'Strict FIN-DORA VRF-2020 + Dedicated Clearing HSM Partition',
    },
  },
  {
    id: 'flow-insurance-solvency-claims',
    solutionCategory: 'Insurance & Reinsurance Actuarial, Claims & Solvency II / EIOPA Enclave Guard',
    commercialVendors: 'Guidewire / Duck Creek Sovereign Gateways, Palo Alto PAN-OS DLP, VMware NSX-T DFW, Thales Luna HSM 7',
    openSourceOptions: 'OpenBSD PF Insurance Enclave, Cilium eBPF Policyholder PHI Guard, Nitrokey NetHSM PKCS#11, Suricata TLS/DLP',
    sourceZone: 'Policyholder Claims Intake, Broker Portals & Actuarial Catastrophe Grids',
    destinationZone: 'Solvency II / IFRS 17 Reserve Vaults & Reinsurance Treaty Enclaves (FIN-DORA / BIO-HDS)',
    flowDirection: 'EAST_WEST',
    portsAndProtocols: 'TCP 443 (mTLS Claims API), TCP 8443 (Actuarial gRPC), TCP 5432 (Encrypted Policyholder DB)',
    transportCrypto: 'mTLS 1.3 + Customer-Held HYOK FIPS 140-3 HSM + ML-KEM-1024 + WORM Claims Integrity Seal',
    telemetryExport: 'EIOPA / Solvency II / NAIC / GDPR Art. 32 Immutable WORM JSON Audit & Syslog TLS (TCP 6514)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: false,
    },
    architectureNotes:
      'Protects high-sensitivity policyholder PHI/PII claims workflows, IFRS 17 actuarial reserving engines, and Lloyd’s/reinsurance treaty vaults with zero-trust micro-segmentation, DLP egress fencing, and clean-room ransomware isolation.',
    fleetScale: {
      scopeLabel: 'Insurance & Reinsurance Enclaves (FIN-DORA · BIO-HDS)',
      tenantCodes: ['FIN-DORA', 'BIO-HDS'],
      shardFanoutSla: '<420ms policyholder enclave quarantine',
      controlPlaneMsgPerSec: 4600,
      vrfIsolationMode: 'Dedicated Solvency II / HDS VRF + Tokenized PHI Egress Gate',
    },
  },
  {
    id: 'flow-mnc-treasury-erp-guard',
    solutionCategory: 'MNC Global Treasury, SAP S/4HANA ERP & Cross-Border Subsidiary Data-Residency Conduit',
    commercialVendors: 'SAP Sovereign Cloud Connector, SWIFT Corporate Score, Fortinet SD-WAN, Palo Alto Prisma Access',
    openSourceOptions: 'WireGuard + Rosenpass PQC Mesh, OpenBSD PF Geo-Egress Guard, FRR BGP EVPN, Linux nftables VRF Isolation',
    sourceZone: 'Regional MNC Subsidiaries (EU / US / UK / India / APAC / LATAM)',
    destinationZone: 'Global Corporate Treasury Hub, SAP S/4HANA Core & Jurisdictional Data Vaults',
    flowDirection: 'NORTH_SOUTH',
    portsAndProtocols: 'UDP 51820 (WireGuard PQC SD-WAN), TCP 443/3300 (SAP RFC/mTLS), TCP 8443 (Treasury SWIFT Score)',
    transportCrypto: 'mTLS 1.3 + WireGuard Rosenpass ML-KEM-1024 + Jurisdictional HYOK HSM (GDPR/RBI/PIPL)',
    telemetryExport: 'NIS2 / SEC Form 8-K / GDPR Ch. V / RBI DPDP Signed Transfer Ledger & Syslog TLS (TCP 6514)',
    licenseModel: 'HYBRID',
    featureSet: {
      l7Dpi: true,
      mtlsZeroTrust: true,
      ebpfKernel: true,
      microsegmentation: true,
      pqcOrQkd: true,
      autoQuarantine: true,
      otIcsSupport: true,
    },
    architectureNotes:
      'Enforces subsidiary-to-HQ VRF isolation across multinational corporations (preventing regional M&A ransomware from reaching global SAP Treasury) while automatically blocking illegal cross-border PII/payment egress under GDPR, RBI, FINMA, and PIPL.',
    fleetScale: {
      scopeLabel: 'Global 6-Region MNC Subsidiary & Treasury Fabric',
      tenantCodes: 'ALL',
      shardFanoutSla: '<1.1s subsidiary VRF circuit-breaker',
      controlPlaneMsgPerSec: 9400,
      vrfIsolationMode: 'Per-Jurisdiction MNC Subsidiary VRF + Geo-Egress Sanctions Guard',
    },
  },
];

const FEATURE_KEYS = [
  { key: 'l7Dpi', label: 'L7 DPI' },
  { key: 'mtlsZeroTrust', label: 'mTLS/ZT' },
  { key: 'ebpfKernel', label: 'eBPF' },
  { key: 'microsegmentation', label: 'Microseg' },
  { key: 'pqcOrQkd', label: 'PQC/QKD' },
  { key: 'autoQuarantine', label: 'Auto-Block' },
  { key: 'otIcsSupport', label: 'OT/ICS' },
] as const;

type FeatureKey = (typeof FEATURE_KEYS)[number]['key'];

interface QkdHardwareAndSimSpec {
  id: string;
  vendorOrProject: string;
  productLine: string;
  kind: 'HARDWARE_VENDOR' | 'OPEN_SOURCE_FRAMEWORK';
  origin: string;
  qkdProtocol: string;
  apiStandard: string;
  keyRateOrRole: string;
}

interface FirewallQkdCompatibilityRow {
  id: string;
  firewallPlatform: string;
  osAndEngine: string;
  qkdIntegrationPath: string;
  supportedVendors: string;
  keyRotationMechanism: string;
  hybridPqcFallback: string;
  compatibilityLevel: 'NATIVE_READY' | 'SIDECAR_VERIFIED' | 'EXPERIMENTAL';
}

const QKD_HARDWARE_AND_SIMULATORS: QkdHardwareAndSimSpec[] = [
  {
    id: 'qkd-hw-idq',
    vendorOrProject: 'ID Quantique (IDQ)',
    productLine: 'Cerberis XGR · Clavis XG · Quantis QRNG',
    kind: 'HARDWARE_VENDOR',
    origin: 'Switzerland',
    qkdProtocol: 'DV-QKD (COW / Decoy-State BB84)',
    apiStandard: 'ETSI GS QKD 014 / 004 · ITU-T Y.3800',
    keyRateOrRole: 'Up to 500 kbps over 100–120 km Dark Fiber + FIPS 140-3 QRNG',
  },
  {
    id: 'qkd-hw-toshiba',
    vendorOrProject: 'Toshiba',
    productLine: 'Toshiba Multiplexed & Long-Distance QKD',
    kind: 'HARDWARE_VENDOR',
    origin: 'Japan / UK',
    qkdProtocol: 'High-Speed T12 DV-QKD · Twin-Field QKD',
    apiStandard: 'ETSI GS QKD 014 · Co-Existence on Lit DWDM C-Band',
    keyRateOrRole: 'Multi-Mbps metro secure key rate over shared telecom fiber',
  },
  {
    id: 'qkd-hw-nec',
    vendorOrProject: 'NEC Corporation',
    productLine: 'NEC Optical QKD System & SDN Quantum KMS',
    kind: 'HARDWARE_VENDOR',
    origin: 'Japan',
    qkdProtocol: 'Telecom-Grade DV-QKD + Multi-Hop Trusted-Node Relay',
    apiStandard: 'ETSI GS QKD 014 · ITU-T Y.3802 / OpenFlow QKD-SDN',
    keyRateOrRole: 'Carrier-grade 24/7 continuous operation (Tokyo QKD Network backbone)',
  },
  {
    id: 'qkd-hw-luxquanta',
    vendorOrProject: 'LuxQuanta',
    productLine: 'NOVA LQ (Integrated Silicon Photonics)',
    kind: 'HARDWARE_VENDOR',
    origin: 'Spain (EU)',
    qkdProtocol: 'CV-QKD (Continuous-Variable Coherent Detection)',
    apiStandard: 'ETSI GS QKD 014 · EuroQCI Qualified',
    keyRateOrRole: '50–80 km metro dark-fiber deployment with telecom form factor',
  },
  {
    id: 'qkd-hw-qlabs',
    vendorOrProject: 'QuintessenceLabs',
    productLine: 'qOptica CV-QKD · qStream QRNG · TSF KMS',
    kind: 'HARDWARE_VENDOR',
    origin: 'Australia',
    qkdProtocol: 'CV-QKD + 1 Gbps Quantum Random Number Generator',
    apiStandard: 'ETSI GS QKD 014 · OASIS KMIP · PKCS#11',
    keyRateOrRole: 'Unified enterprise KMS bridging QKD hardware to firewalls & hypervisors',
  },
  {
    id: 'qkd-oss-qkdnetsim',
    vendorOrProject: 'QKDNetSim (ns-3)',
    productLine: 'Open-Source QKD Network Simulator Module',
    kind: 'OPEN_SOURCE_FRAMEWORK',
    origin: 'Open Source (C++ / ns-3)',
    qkdProtocol: 'Trusted-Node Relay · Key-Pool Depletion & Routing',
    apiStandard: 'ETSI GS QKD 004 & 014 API Models',
    keyRateOrRole: 'Simulates multi-DC QKD topologies, OSPF/BGP key relay, and link failover',
  },
  {
    id: 'qkd-oss-quisp',
    vendorOrProject: 'QuISP (Keio AQUA Lab)',
    productLine: 'Quantum Internet Simulation Package',
    kind: 'OPEN_SOURCE_FRAMEWORK',
    origin: 'Open Source (BSD-3 / OMNeT++)',
    qkdProtocol: 'Entanglement Swapping, Purification & Repeaters',
    apiStandard: 'Discrete-Event Quantum Link-Layer Protocol Stack',
    keyRateOrRole: 'Models long-haul quantum repeater networks beyond 150 km fiber limits',
  },
  {
    id: 'qkd-oss-netsquid',
    vendorOrProject: 'NetSquid (QuTech)',
    productLine: 'Network Simulator for Quantum Information',
    kind: 'OPEN_SOURCE_FRAMEWORK',
    origin: 'Netherlands (Python / Cython)',
    qkdProtocol: 'Physical-Layer Photon Loss, Depolarization & BB84/E91',
    apiStandard: 'European Quantum Internet Alliance SDK',
    keyRateOrRole: 'High-fidelity optical attenuation (dB/km) and eavesdropper QBER modeling',
  },
  {
    id: 'qkd-oss-etsi014',
    vendorOrProject: 'ETSI GS QKD 014 Open KME & QKDLite',
    productLine: 'Dockerized REST KME Simulators & StrongSwan Plugin',
    kind: 'OPEN_SOURCE_FRAMEWORK',
    origin: 'Open Source (Python / C / Docker)',
    qkdProtocol: 'HTTPS mTLS REST Key Delivery (enc_keys / dec_keys)',
    apiStandard: 'ETSI GS QKD 014 v1.1.1 + RFC 8784 IKEv2 PPK',
    keyRateOrRole: 'Enables CI/CD testing of Linux StrongSwan & WireGuard QKD pipelines',
  },
];

const FIREWALL_QKD_COMPATIBILITY_TABLE: FirewallQkdCompatibilityRow[] = [
  {
    id: 'compat-lin-strongswan',
    firewallPlatform: 'Linux nftables / XDP + StrongSwan IPsec',
    osAndEngine: 'Linux 6.8+ · nftables · StrongSwan 6.x (charon)',
    qkdIntegrationPath: 'Native QKDLite / QURSA plugin polling ETSI GS QKD 014 KME via mTLS',
    supportedVendors: 'ID Quantique, Toshiba, NEC, LuxQuanta, ETSI-014 Simulators',
    keyRotationMechanism: 'RFC 8784 Dynamic IKEv2 Post-Quantum Pre-Shared Key (PPK) every 60–300s',
    hybridPqcFallback: 'OpenSSL 3.5 / liboqs ML-KEM-1024 + AES-256-GCM',
    compatibilityLevel: 'NATIVE_READY',
  },
  {
    id: 'compat-lin-wireguard',
    firewallPlatform: 'Linux nftables + WireGuard Kernel Mesh',
    osAndEngine: 'Linux 6.8+ · nftables · WireGuard + Rosenpass',
    qkdIntegrationPath: 'Userspace ETSI GS QKD 014 sidecar daemon pushing keys via wg set preshared-key',
    supportedVendors: 'ID Quantique, Toshiba, NEC, QuintessenceLabs, Open KME',
    keyRotationMechanism: 'Synchronized 32-byte PSK rotation every 120s over dedicated management VLAN',
    hybridPqcFallback: 'Rosenpass Classic McEliece + Kyber/ML-KEM PSK combiner',
    compatibilityLevel: 'SIDECAR_VERIFIED',
  },
  {
    id: 'compat-obsd-iked',
    firewallPlatform: 'OpenBSD PF + Native iked (IKEv2 IPsec)',
    osAndEngine: 'OpenBSD 7.6+ · PF Packet Filter · iked(8)',
    qkdIntegrationPath: 'Privilege-separated userspace ETSI-014 fetcher injecting PPK/PSK via ikectl reload',
    supportedVendors: 'ID Quantique, Toshiba, NEC, ETSI-014 REST KMEs',
    keyRotationMechanism: 'Dedicated KME VLAN isolated by PF anchor rules + mTLS client-cert pinning',
    hybridPqcFallback: 'Hybrid X25519 + sntrup761 / ML-KEM-1024 IKEv2 key exchange',
    compatibilityLevel: 'SIDECAR_VERIFIED',
  },
  {
    id: 'compat-obsd-wg',
    firewallPlatform: 'OpenBSD PF + Kernel WireGuard (wg0)',
    osAndEngine: 'OpenBSD 7.6+ · PF + in-kernel wg(4)',
    qkdIntegrationPath: 'Pledge/unveil sandboxed QKD-014 rotator updating ifconfig wg0 wgpsk',
    supportedVendors: 'ID Quantique, Toshiba, NEC, LuxQuanta',
    keyRotationMechanism: 'Epoch-indexed 256-bit quantum PSK rotation every 180s with replay guard',
    hybridPqcFallback: 'Fallback to pre-provisioned FIPS 203 ML-KEM-1024 OOB PSK',
    compatibilityLevel: 'SIDECAR_VERIFIED',
  },
  {
    id: 'compat-l1-optical',
    firewallPlatform: 'Optical L1 Encryptor (Adjacent to PF / nftables)',
    osAndEngine: 'ADVA FSP 3000 / Ciena Waveserver beneath Firewall Edge',
    qkdIntegrationPath: 'Direct hardware ETSI GS QKD 014 link on optical transponder (zero firewall CPU load)',
    supportedVendors: 'ID Quantique, Toshiba, NEC, LuxQuanta (Validated Interop)',
    keyRotationMechanism: 'Hardware line-rate 100G/400G AES-256-GCM key rollover (<1 µs latency)',
    hybridPqcFallback: 'Dual-layer defense: L1 QKD optical crypto + L3 OpenBSD/Linux PQC IPsec',
    compatibilityLevel: 'NATIVE_READY',
  },
];

export interface QkdBackboneLinkStatus {
  id: string;
  applianceName: string;
  vendor: 'ID Quantique' | 'Toshiba';
  model: string;
  backboneSegment: string;
  fiberSpanKm: number;
  wavelengthChannel: string;
  firewallConsumers: string;
  heartbeatStatus: 'NOMINAL' | 'ELEVATED_LATENCY';
  heartbeatIntervalSec: number;
  lastHeartbeatAgeSec: number;
  missedHeartbeats: number;
  keyRotationLatencyMs: number;
  fiberPacketLossPct: number;
  rotationSlaMs: number;
  qberPct: number;
  secureKeyRateKbps: number;
  keyPoolFillPct: number;
  activeKeyId: string;
  rotationsToday: number;
  lastRotatedUtc: string;
}

interface QkdLatencyHistoryPoint {
  tick: string;
  idqPa4Pa8: number;
  toshibaPa4Fr5: number;
  idqMrs2Lyon: number;
  toshibaFr5Zh4: number;
  avgRotationLatencyMs: number;
  avgPacketLossPct: number;
  idqPa4Pa8Loss: number;
  toshibaPa4Fr5Loss: number;
  idqMrs2LyonLoss: number;
  toshibaFr5Zh4Loss: number;
}

interface QkdCorrelationPoint {
  windowLabel: string;
  rotationLatencyMs: number;
  packetLossPct: number;
  opticalEvent?: string;
}

type QkdCorrelationScope =
  | 'ALL'
  | 'qkd-link-idq-01'
  | 'qkd-link-toshiba-02'
  | 'qkd-link-idq-03'
  | 'qkd-link-toshiba-04';

const HISTORICAL_24H_CORRELATION_BY_LINK: Record<QkdCorrelationScope, QkdCorrelationPoint[]> = {
  ALL: [
    { windowLabel: '00:00', rotationLatencyMs: 18.4, packetLossPct: 0.06 },
    { windowLabel: '02:00', rotationLatencyMs: 19.1, packetLossPct: 0.08 },
    { windowLabel: '04:00', rotationLatencyMs: 21.6, packetLossPct: 0.14 },
    { windowLabel: '06:00', rotationLatencyMs: 25.8, packetLossPct: 0.27, opticalEvent: 'DWDM C-Band thermal drift' },
    { windowLabel: '08:00', rotationLatencyMs: 31.4, packetLossPct: 0.44, opticalEvent: 'FR5↔ZH4 utility vibration' },
    { windowLabel: '10:00', rotationLatencyMs: 24.2, packetLossPct: 0.21 },
    { windowLabel: '12:00', rotationLatencyMs: 22.0, packetLossPct: 0.15 },
    { windowLabel: '14:00', rotationLatencyMs: 27.9, packetLossPct: 0.34, opticalEvent: 'MRS2 splice attenuation spike' },
    { windowLabel: '16:00', rotationLatencyMs: 36.2, packetLossPct: 0.58, opticalEvent: 'Peak packet-loss burst (+0.58%)' },
    { windowLabel: '18:00', rotationLatencyMs: 29.5, packetLossPct: 0.36 },
    { windowLabel: '20:00', rotationLatencyMs: 24.1, packetLossPct: 0.19 },
    { windowLabel: '22:00', rotationLatencyMs: 23.6, packetLossPct: 0.17 },
  ],
  'qkd-link-idq-01': [
    { windowLabel: '00:00', rotationLatencyMs: 12.6, packetLossPct: 0.02 },
    { windowLabel: '02:00', rotationLatencyMs: 13.0, packetLossPct: 0.03 },
    { windowLabel: '04:00', rotationLatencyMs: 13.8, packetLossPct: 0.05 },
    { windowLabel: '06:00', rotationLatencyMs: 15.2, packetLossPct: 0.09 },
    { windowLabel: '08:00', rotationLatencyMs: 17.9, packetLossPct: 0.16, opticalEvent: 'PA4 metro ring switch' },
    { windowLabel: '10:00', rotationLatencyMs: 14.4, packetLossPct: 0.06 },
    { windowLabel: '12:00', rotationLatencyMs: 13.5, packetLossPct: 0.04 },
    { windowLabel: '14:00', rotationLatencyMs: 15.8, packetLossPct: 0.11 },
    { windowLabel: '16:00', rotationLatencyMs: 19.6, packetLossPct: 0.21, opticalEvent: 'Peak metro cross-connect load' },
    { windowLabel: '18:00', rotationLatencyMs: 15.9, packetLossPct: 0.10 },
    { windowLabel: '20:00', rotationLatencyMs: 14.1, packetLossPct: 0.05 },
    { windowLabel: '22:00', rotationLatencyMs: 14.2, packetLossPct: 0.05 },
  ],
  'qkd-link-toshiba-02': [
    { windowLabel: '00:00', rotationLatencyMs: 17.2, packetLossPct: 0.05 },
    { windowLabel: '02:00', rotationLatencyMs: 17.8, packetLossPct: 0.07 },
    { windowLabel: '04:00', rotationLatencyMs: 19.4, packetLossPct: 0.12 },
    { windowLabel: '06:00', rotationLatencyMs: 22.9, packetLossPct: 0.22 },
    { windowLabel: '08:00', rotationLatencyMs: 27.6, packetLossPct: 0.35, opticalEvent: 'Lit DWDM co-existence burst' },
    { windowLabel: '10:00', rotationLatencyMs: 21.1, packetLossPct: 0.16 },
    { windowLabel: '12:00', rotationLatencyMs: 19.2, packetLossPct: 0.11 },
    { windowLabel: '14:00', rotationLatencyMs: 24.4, packetLossPct: 0.26 },
    { windowLabel: '16:00', rotationLatencyMs: 31.8, packetLossPct: 0.46, opticalEvent: 'Trusted-node relay congestion' },
    { windowLabel: '18:00', rotationLatencyMs: 25.2, packetLossPct: 0.28 },
    { windowLabel: '20:00', rotationLatencyMs: 20.4, packetLossPct: 0.14 },
    { windowLabel: '22:00', rotationLatencyMs: 19.8, packetLossPct: 0.13 },
  ],
  'qkd-link-idq-03': [
    { windowLabel: '00:00', rotationLatencyMs: 20.1, packetLossPct: 0.08 },
    { windowLabel: '02:00', rotationLatencyMs: 20.8, packetLossPct: 0.10 },
    { windowLabel: '04:00', rotationLatencyMs: 22.4, packetLossPct: 0.15 },
    { windowLabel: '06:00', rotationLatencyMs: 26.0, packetLossPct: 0.26 },
    { windowLabel: '08:00', rotationLatencyMs: 30.8, packetLossPct: 0.41 },
    { windowLabel: '10:00', rotationLatencyMs: 24.5, packetLossPct: 0.21 },
    { windowLabel: '12:00', rotationLatencyMs: 22.8, packetLossPct: 0.16 },
    { windowLabel: '14:00', rotationLatencyMs: 31.2, packetLossPct: 0.45, opticalEvent: 'MRS2 splice attenuation spike' },
    { windowLabel: '16:00', rotationLatencyMs: 35.4, packetLossPct: 0.56, opticalEvent: 'Rhône conduit vibration' },
    { windowLabel: '18:00', rotationLatencyMs: 28.1, packetLossPct: 0.33 },
    { windowLabel: '20:00', rotationLatencyMs: 23.9, packetLossPct: 0.19 },
    { windowLabel: '22:00', rotationLatencyMs: 23.4, packetLossPct: 0.18 },
  ],
  'qkd-link-toshiba-04': [
    { windowLabel: '00:00', rotationLatencyMs: 29.4, packetLossPct: 0.24 },
    { windowLabel: '02:00', rotationLatencyMs: 30.8, packetLossPct: 0.28 },
    { windowLabel: '04:00', rotationLatencyMs: 33.1, packetLossPct: 0.35 },
    { windowLabel: '06:00', rotationLatencyMs: 37.9, packetLossPct: 0.51, opticalEvent: 'Alpine duct thermal swing' },
    { windowLabel: '08:00', rotationLatencyMs: 44.2, packetLossPct: 0.74, opticalEvent: 'FR5↔ZH4 utility vibration' },
    { windowLabel: '10:00', rotationLatencyMs: 36.6, packetLossPct: 0.46 },
    { windowLabel: '12:00', rotationLatencyMs: 34.0, packetLossPct: 0.38 },
    { windowLabel: '14:00', rotationLatencyMs: 39.8, packetLossPct: 0.59 },
    { windowLabel: '16:00', rotationLatencyMs: 47.6, packetLossPct: 0.89, opticalEvent: 'Near-SLA burst (+0.89% loss)' },
    { windowLabel: '18:00', rotationLatencyMs: 41.2, packetLossPct: 0.63 },
    { windowLabel: '20:00', rotationLatencyMs: 37.4, packetLossPct: 0.49 },
    { windowLabel: '22:00', rotationLatencyMs: 36.8, packetLossPct: 0.46 },
  ],
};

function computePearsonCorrelation(xs: number[], ys: number[]): number {
  const n = Math.min(xs.length, ys.length);
  if (n < 2) return 0;
  const meanX = xs.reduce((a, b) => a + b, 0) / n;
  const meanY = ys.reduce((a, b) => a + b, 0) / n;
  let num = 0;
  let denX = 0;
  let denY = 0;
  for (let i = 0; i < n; i++) {
    const dx = xs[i] - meanX;
    const dy = ys[i] - meanY;
    num += dx * dy;
    denX += dx * dx;
    denY += dy * dy;
  }
  const denom = Math.sqrt(denX * denY);
  if (denom === 0) return 0;
  return Number((num / denom).toFixed(2));
}

type QkdAlertCategory = 'LATENCY_SPIKE' | 'KEY_SYNC_ERROR' | 'PHYSICAL_SECURITY_BREACH';
type QkdAlertSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

interface QkdBackboneAlert {
  id: string;
  category: QkdAlertCategory;
  severity: QkdAlertSeverity;
  title: string;
  linkedQkdLinkId: QkdCorrelationScope;
  applianceName: string;
  backboneSegment: string;
  telemetryMetric: string;
  remediationSummary: string;
  detectedAtUtc: string;
  acknowledged: boolean;
  isPredictive?: boolean;
}

const INITIAL_QKD_BACKBONE_ALERTS: QkdBackboneAlert[] = [
  {
    id: 'qkd-alrt-01',
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'CRITICAL',
    title: 'OTDR Fiber-Tap Bend Anomaly & QBER Surge (+2.1%)',
    linkedQkdLinkId: 'qkd-link-toshiba-04',
    applianceName: 'TOSHIBA-LD-FR5-ZH4',
    backboneSegment: 'Frankfurt FR5 ↔ Zurich ZH4 (KM 61.4 Utility Vault)',
    telemetryMetric: 'Attenuation +1.9 dB · QBER 4.85% · Loss 0.89%',
    remediationSummary:
      'Auto-throttled quantum key harvest on strand B; physical conduit security patrol & OTDR sweep dispatched.',
    detectedAtUtc: '21:49:18 UTC',
    acknowledged: false,
  },
  {
    id: 'qkd-alrt-02',
    category: 'LATENCY_SPIKE',
    severity: 'HIGH',
    title: 'Key Rotation Latency Surge Approaching 50ms SLA',
    linkedQkdLinkId: 'qkd-link-toshiba-04',
    applianceName: 'TOSHIBA-LD-FR5-ZH4',
    backboneSegment: 'Frankfurt FR5 ↔ Zurich ZH4 (98 km SMF-28)',
    telemetryMetric: 'RTT 47.6 ms · Packet Loss 0.89% · r = +0.99',
    remediationSummary:
      'Correlated packet-loss burst delayed ETSI 014 rollover; pre-staged hybrid ML-KEM-1024 fallback buffer.',
    detectedAtUtc: '21:47:05 UTC',
    acknowledged: false,
  },
  {
    id: 'qkd-alrt-03',
    category: 'KEY_SYNC_ERROR',
    severity: 'HIGH',
    title: 'ETSI GS QKD 014 Key-ID Epoch Desynchronization',
    linkedQkdLinkId: 'qkd-link-idq-03',
    applianceName: 'IDQ-CLAVIS-MRS2-03',
    backboneSegment: 'Marseille MRS2 ↔ Lyon Sovereign Vault',
    telemetryMetric: 'KME Drift 142 ms · 2 Retried Key Fetches',
    remediationSummary:
      'OpenBSD PF wg0 peer key-index lag detected after splice vibration; forced KME resync restored pool.',
    detectedAtUtc: '21:44:51 UTC',
    acknowledged: false,
  },
  {
    id: 'qkd-alrt-04',
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'HIGH',
    title: 'Tamper Reed Switch Open on Splice Enclosure #4',
    linkedQkdLinkId: 'qkd-link-idq-03',
    applianceName: 'IDQ-CLAVIS-MRS2-03',
    backboneSegment: 'Marseille MRS2 Conduit Chamber #4',
    telemetryMetric: 'Cabinet Door Unsealed · No Active Work Ticket',
    remediationSummary:
      'Triggered sovereign SOC CCTV verification and locked physical patch-panel ports pending operator badge audit.',
    detectedAtUtc: '21:39:12 UTC',
    acknowledged: false,
  },
  {
    id: 'qkd-alrt-05',
    category: 'KEY_SYNC_ERROR',
    severity: 'MEDIUM',
    title: 'StrongSwan RFC 8784 PPK Consumer Handshake Retry',
    linkedQkdLinkId: 'qkd-link-toshiba-02',
    applianceName: 'TOSHIBA-MUX-PA4-FR5',
    backboneSegment: 'Paris PA4 ↔ Frankfurt FR5 (Trusted-Node Hop)',
    telemetryMetric: 'Sync Jitter 28.4 ms · Pool Fill 89%',
    remediationSummary:
      'Transient C-band DWDM co-existence burst caused 1 missed REST key-fetch ACK; recovered on automatic retry.',
    detectedAtUtc: '21:33:40 UTC',
    acknowledged: true,
  },
  {
    id: 'qkd-alrt-06',
    category: 'LATENCY_SPIKE',
    severity: 'MEDIUM',
    title: 'Metro Dark-Fiber Ring Switchover Latency Spike',
    linkedQkdLinkId: 'qkd-link-idq-01',
    applianceName: 'IDQ-CERBERIS-PA4-01',
    backboneSegment: 'Paris PA4 ↔ Equinix PA8 (Metro Ring)',
    telemetryMetric: 'RTT 19.6 ms (+5.4 ms) · Loss 0.21%',
    remediationSummary:
      'Optical protection switch completed in 18 ms with zero dropped OpenBSD iked IPsec SAs.',
    detectedAtUtc: '21:24:09 UTC',
    acknowledged: true,
  },
];

const SIMULATED_QKD_ALERT_POOL: Omit<QkdBackboneAlert, 'id' | 'detectedAtUtc' | 'acknowledged'>[] = [
  {
    category: 'KEY_SYNC_ERROR',
    severity: 'CRITICAL',
    title: 'KME Key-Pool Watermark Drop (<60%) During Burst Rollover',
    linkedQkdLinkId: 'qkd-link-toshiba-04',
    applianceName: 'TOSHIBA-LD-FR5-ZH4',
    backboneSegment: 'Frankfurt FR5 ↔ Zurich ZH4 (98 km SMF-28)',
    telemetryMetric: 'Pool 58% · Sync Skew 185 ms · Loss 0.64%',
    remediationSummary:
      'Reduced IPsec rekey cadence from 60s to 120s while Twin-Field QKD key pool replenishes.',
  },
  {
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'CRITICAL',
    title: 'Unscheduled Optical Back-Reflection Detected (KM 29.1)',
    linkedQkdLinkId: 'qkd-link-toshiba-02',
    applianceName: 'TOSHIBA-MUX-PA4-FR5',
    backboneSegment: 'Paris PA4 ↔ Frankfurt FR5 (Reims Repeater Hut)',
    telemetryMetric: 'ORL -31 dB · QBER +1.45% · 1550nm Co-Ex',
    remediationSummary:
      'Suspended classical-quantum multiplexing on channel 34; alerted carrier fiber security team for hut inspection.',
  },
  {
    category: 'LATENCY_SPIKE',
    severity: 'HIGH',
    title: 'Packet-Loss Correlated Key Rollover Spike (>36ms)',
    linkedQkdLinkId: 'qkd-link-idq-03',
    applianceName: 'IDQ-CLAVIS-MRS2-03',
    backboneSegment: 'Marseille MRS2 ↔ Lyon Sovereign Vault',
    telemetryMetric: 'RTT 37.8 ms · Fiber Loss 0.57% · QBER 3.64%',
    remediationSummary:
      'Rhône utility duct vibration increased optical FEC retries; backup dark strand on standby.',
  },
  {
    category: 'KEY_SYNC_ERROR',
    severity: 'MEDIUM',
    title: 'ETSI 014 mTLS Certificate Clock Skew Warning',
    linkedQkdLinkId: 'qkd-link-idq-01',
    applianceName: 'IDQ-CERBERIS-PA4-01',
    backboneSegment: 'Paris PA4 ↔ Equinix PA8 (Metro Dark Fiber)',
    telemetryMetric: 'PTP Drift 11.2 ms · 0 Dropped Keys',
    remediationSummary:
      'Resynchronized IEEE 1588v2 PTP grandmaster clock feeding Cerberis KME and OpenBSD PF gateway.',
  },
  {
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'HIGH',
    title: 'Perimeter Seismic Sensor Trigger Near Manhole #12',
    linkedQkdLinkId: 'qkd-link-toshiba-04',
    applianceName: 'TOSHIBA-LD-FR5-ZH4',
    backboneSegment: 'Basel Cross-Border Duct (Manhole #12)',
    telemetryMetric: 'DAS Vibration 4.2g · Optical Loss +0.38 dB',
    remediationSummary:
      'Cross-checked municipal excavation permits; zero active trenching authorized — escalated to physical SOC.',
  },
];

const INITIAL_QKD_BACKBONE_LINKS: QkdBackboneLinkStatus[] = [
  {
    id: 'qkd-link-idq-01',
    applianceName: 'IDQ-CERBERIS-PA4-01',
    vendor: 'ID Quantique',
    model: 'Cerberis XGR (COW DV-QKD)',
    backboneSegment: 'Paris PA4 ↔ Equinix PA8 (Metro Dark Fiber)',
    fiberSpanKm: 18,
    wavelengthChannel: '1310nm Quantum + 1550nm Sync',
    firewallConsumers: 'OpenBSD PF iked + ADVA FSP 3000 L1',
    heartbeatStatus: 'NOMINAL',
    heartbeatIntervalSec: 1.0,
    lastHeartbeatAgeSec: 0.4,
    missedHeartbeats: 0,
    keyRotationLatencyMs: 14.2,
    fiberPacketLossPct: 0.05,
    rotationSlaMs: 50,
    qberPct: 1.84,
    secureKeyRateKbps: 412,
    keyPoolFillPct: 94,
    activeKeyId: 'qk_idq_9f41a8c2',
    rotationsToday: 1428,
    lastRotatedUtc: '21:50:42 UTC',
  },
  {
    id: 'qkd-link-toshiba-02',
    applianceName: 'TOSHIBA-MUX-PA4-FR5',
    vendor: 'Toshiba',
    model: 'Toshiba Multiplexed T12 DV-QKD',
    backboneSegment: 'Paris PA4 ↔ Frankfurt FR5 (Trusted-Node Hop)',
    fiberSpanKm: 84,
    wavelengthChannel: 'Lit DWDM C-Band Co-Existence',
    firewallConsumers: 'Linux nftables StrongSwan RFC 8784 PPK',
    heartbeatStatus: 'NOMINAL',
    heartbeatIntervalSec: 1.0,
    lastHeartbeatAgeSec: 0.6,
    missedHeartbeats: 0,
    keyRotationLatencyMs: 19.8,
    fiberPacketLossPct: 0.13,
    rotationSlaMs: 50,
    qberPct: 2.38,
    secureKeyRateKbps: 1840,
    keyPoolFillPct: 89,
    activeKeyId: 'qk_tsh_7c20e5b4',
    rotationsToday: 2856,
    lastRotatedUtc: '21:50:45 UTC',
  },
  {
    id: 'qkd-link-idq-03',
    applianceName: 'IDQ-CLAVIS-MRS2-03',
    vendor: 'ID Quantique',
    model: 'Clavis XG (Decoy-State BB84)',
    backboneSegment: 'Marseille MRS2 ↔ Lyon Sovereign Vault',
    fiberSpanKm: 62,
    wavelengthChannel: '1550.12nm Dedicated Dark Strand',
    firewallConsumers: 'OpenBSD PF wg0 + Stormshield SN6100',
    heartbeatStatus: 'NOMINAL',
    heartbeatIntervalSec: 1.0,
    lastHeartbeatAgeSec: 0.5,
    missedHeartbeats: 0,
    keyRotationLatencyMs: 23.4,
    fiberPacketLossPct: 0.18,
    rotationSlaMs: 50,
    qberPct: 3.12,
    secureKeyRateKbps: 268,
    keyPoolFillPct: 78,
    activeKeyId: 'qk_idq_3b88d1f9',
    rotationsToday: 952,
    lastRotatedUtc: '21:50:19 UTC',
  },
  {
    id: 'qkd-link-toshiba-04',
    applianceName: 'TOSHIBA-LD-FR5-ZH4',
    vendor: 'Toshiba',
    model: 'Toshiba Long-Distance Twin-Field QKD',
    backboneSegment: 'Frankfurt FR5 ↔ Zurich ZH4 (Utility Conduit)',
    fiberSpanKm: 98,
    wavelengthChannel: '1550.92nm Ultra-Low-Loss SMF-28',
    firewallConsumers: 'Linux nftables WireGuard + L1 DWDM',
    heartbeatStatus: 'ELEVATED_LATENCY',
    heartbeatIntervalSec: 1.0,
    lastHeartbeatAgeSec: 0.9,
    missedHeartbeats: 0,
    keyRotationLatencyMs: 36.8,
    fiberPacketLossPct: 0.46,
    rotationSlaMs: 50,
    qberPct: 4.85,
    secureKeyRateKbps: 152,
    keyPoolFillPct: 64,
    activeKeyId: 'qk_tsh_5e12a907',
    rotationsToday: 714,
    lastRotatedUtc: '21:50:08 UTC',
  },
];

const INITIAL_QKD_LATENCY_HISTORY: QkdLatencyHistoryPoint[] = [
  { tick: '-15s', idqPa4Pa8: 13.8, toshibaPa4Fr5: 19.2, idqMrs2Lyon: 22.9, toshibaFr5Zh4: 35.1, avgRotationLatencyMs: 22.8, avgPacketLossPct: 0.17, idqPa4Pa8Loss: 0.04, toshibaPa4Fr5Loss: 0.11, idqMrs2LyonLoss: 0.16, toshibaFr5Zh4Loss: 0.39 },
  { tick: '-12s', idqPa4Pa8: 14.5, toshibaPa4Fr5: 20.1, idqMrs2Lyon: 24.0, toshibaFr5Zh4: 37.4, avgRotationLatencyMs: 24.0, avgPacketLossPct: 0.22, idqPa4Pa8Loss: 0.06, toshibaPa4Fr5Loss: 0.14, idqMrs2LyonLoss: 0.21, toshibaFr5Zh4Loss: 0.48 },
  { tick: '-9s', idqPa4Pa8: 13.9, toshibaPa4Fr5: 19.4, idqMrs2Lyon: 23.1, toshibaFr5Zh4: 36.2, avgRotationLatencyMs: 23.2, avgPacketLossPct: 0.19, idqPa4Pa8Loss: 0.05, toshibaPa4Fr5Loss: 0.12, idqMrs2LyonLoss: 0.17, toshibaFr5Zh4Loss: 0.43 },
  { tick: '-6s', idqPa4Pa8: 14.7, toshibaPa4Fr5: 20.4, idqMrs2Lyon: 23.6, toshibaFr5Zh4: 38.0, avgRotationLatencyMs: 24.2, avgPacketLossPct: 0.24, idqPa4Pa8Loss: 0.07, toshibaPa4Fr5Loss: 0.16, idqMrs2LyonLoss: 0.20, toshibaFr5Zh4Loss: 0.52 },
  { tick: '-3s', idqPa4Pa8: 14.1, toshibaPa4Fr5: 19.5, idqMrs2Lyon: 23.2, toshibaFr5Zh4: 36.5, avgRotationLatencyMs: 23.3, avgPacketLossPct: 0.20, idqPa4Pa8Loss: 0.05, toshibaPa4Fr5Loss: 0.13, idqMrs2LyonLoss: 0.18, toshibaFr5Zh4Loss: 0.44 },
  { tick: 'Now', idqPa4Pa8: 14.2, toshibaPa4Fr5: 19.8, idqMrs2Lyon: 23.4, toshibaFr5Zh4: 36.8, avgRotationLatencyMs: 23.6, avgPacketLossPct: 0.21, idqPa4Pa8Loss: 0.05, toshibaPa4Fr5Loss: 0.13, idqMrs2LyonLoss: 0.18, toshibaFr5Zh4Loss: 0.46 },
];

export interface SecuritySolutionsFlowMatrixProps {
  firewalls?: FirewallNode[];
}

export const SecuritySolutionsFlowMatrix: React.FC<SecuritySolutionsFlowMatrixProps> = ({
  firewalls = INITIAL_FIREWALL_NODES,
}) => {
  const [directionFilter, setDirectionFilter] = useState<'ALL' | FlowDirection>('ALL');
  const [featureFilter, setFeatureFilter] = useState<'ALL' | FeatureKey>('ALL');
  const [tenantFilter, setTenantFilter] = useState<'ALL' | string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedRowId, setSelectedRowId] = useState<string>(SECURITY_SOLUTION_FLOWS[0].id);

  // Deterministic 15,000+ hyperscale multi-tenant fleet verification & flow-scale metrics
  const fleetScaleAnalytics = useMemo(() => {
    const fleet = buildHyperscaleFirewallFleet(firewalls, 15000, INITIAL_TENANTS);
    const tenantCanonical = new Map(INITIAL_TENANTS.map((t) => [t.id, t]));
    const tenantBuckets = new Map<
      string,
      {
        shortCode: string;
        name: string;
        vrfId: string;
        vni: number;
        total: number;
        enforcing: number;
        throughputMbps: number;
        byPlatform: Map<FirewallType, { count: number; throughputMbps: number }>;
      }
    >();
    const platformSet = new Set<FirewallType>();

    let enforcingNodes = 0;
    let driftNodes = 0;
    let totalThroughputMbps = 0;
    let totalActiveRules = 0;
    let totalBlockedToday = 0;
    let crossTenantLeaks = 0;

    for (const rec of fleet) {
      if (rec.status === 'enforcing') enforcingNodes++;
      if (rec.initialSyncState === 'drift') driftNodes++;
      totalThroughputMbps += rec.throughputMbps;
      totalActiveRules += rec.activeRulesCount;
      totalBlockedToday += rec.blockedToday;
      platformSet.add(rec.type);

      const expected = tenantCanonical.get(rec.tenantId);
      if (!expected || expected.vrfId !== rec.vrfId || expected.vni !== rec.vni) {
        crossTenantLeaks++;
      }

      let bucket = tenantBuckets.get(rec.tenantShortCode);
      if (!bucket) {
        bucket = {
          shortCode: rec.tenantShortCode,
          name: rec.tenantName,
          vrfId: rec.vrfId,
          vni: rec.vni,
          total: 0,
          enforcing: 0,
          throughputMbps: 0,
          byPlatform: new Map(),
        };
        tenantBuckets.set(rec.tenantShortCode, bucket);
      }
      bucket.total++;
      if (rec.status === 'enforcing') bucket.enforcing++;
      bucket.throughputMbps += rec.throughputMbps;

      const platEntry = bucket.byPlatform.get(rec.type) ?? { count: 0, throughputMbps: 0 };
      platEntry.count++;
      platEntry.throughputMbps += rec.throughputMbps;
      bucket.byPlatform.set(rec.type, platEntry);
    }

    const totalNodes = fleet.length;
    const regionalShards = 32;
    const totalThroughputTbps = Number((totalThroughputMbps / 1_000_000).toFixed(2));
    const aggregateControlPlaneMsgPerSec = SECURITY_SOLUTION_FLOWS.reduce(
      (sum, f) => sum + f.fleetScale.controlPlaneMsgPerSec,
      0
    );

    const attestationSummary: FleetScaleAttestationSummary = {
      totalFirewalls: totalNodes,
      enforcingFirewalls: enforcingNodes,
      driftFirewalls: driftNodes,
      regionsCount: FLEET_REGIONS.length,
      tenantVrfsCount: INITIAL_TENANTS.length,
      platformsCount: platformSet.size,
      regionalShards,
      totalThroughputTbps,
      crossTenantLeaks,
      globalDenyListFanoutSlaMs: 850,
      globalPolicyConvergenceSec: 4.2,
    };

    return {
      totalNodes,
      enforcingNodes,
      driftNodes,
      totalThroughputTbps,
      totalActiveRules,
      totalBlockedToday,
      crossTenantLeaks,
      regionsCount: FLEET_REGIONS.length,
      platformsCount: platformSet.size,
      regionalShards,
      nodesPerShard: Math.ceil(totalNodes / regionalShards),
      aggregateControlPlaneMsgPerSec,
      tenantBuckets,
      attestationSummary,
    };
  }, [firewalls]);

  const computeFlowCoverage = (row: SecuritySolutionFlowRow) => {
    const allowedTenants =
      row.fleetScale.tenantCodes === 'ALL'
        ? INITIAL_TENANTS.map((t) => t.shortCode)
        : row.fleetScale.tenantCodes;

    const scopedTenants =
      tenantFilter === 'ALL'
        ? allowedTenants
        : allowedTenants.filter((code) => code === tenantFilter);

    let nodes = 0;
    let throughputMbps = 0;
    const platformSet = row.fleetScale.platformFilter
      ? new Set<FirewallType>(row.fleetScale.platformFilter)
      : null;

    for (const code of scopedTenants) {
      const bucket = fleetScaleAnalytics.tenantBuckets.get(code);
      if (!bucket) continue;
      if (!platformSet) {
        nodes += bucket.total;
        throughputMbps += bucket.throughputMbps;
      } else {
        for (const [plat, stats] of bucket.byPlatform.entries()) {
          if (platformSet.has(plat)) {
            nodes += stats.count;
            throughputMbps += stats.throughputMbps;
          }
        }
      }
    }

    const baseTotal =
      tenantFilter === 'ALL'
        ? fleetScaleAnalytics.totalNodes
        : fleetScaleAnalytics.tenantBuckets.get(tenantFilter)?.total || 1;
    const pct = Math.min(100, Math.round((nodes / Math.max(1, baseTotal)) * 100));
    const throughputTbps = Number((throughputMbps / 1_000_000).toFixed(2));
    return { nodes, pct, throughputTbps };
  };

  const [qkdLinks, setQkdLinks] = useState<QkdBackboneLinkStatus[]>(INITIAL_QKD_BACKBONE_LINKS);
  const [qkdLatencyHistory, setQkdLatencyHistory] = useState<QkdLatencyHistoryPoint[]>(
    INITIAL_QKD_LATENCY_HISTORY
  );
  const [qkdVendorFilter, setQkdVendorFilter] = useState<'ALL' | 'ID Quantique' | 'Toshiba'>('ALL');
  const [correlationScope, setCorrelationScope] = useState<QkdCorrelationScope>('ALL');
  const [correlationWindow, setCorrelationWindow] = useState<'24H' | 'LIVE'>('24H');
  const [isQkdPolling, setIsQkdPolling] = useState<boolean>(true);
  const [rotationFeedback, setRotationFeedback] = useState<string | null>(null);

  const [qkdAlerts, setQkdAlerts] = useState<QkdBackboneAlert[]>(INITIAL_QKD_BACKBONE_ALERTS);
  const [qkdAlertCategoryFilter, setQkdAlertCategoryFilter] = useState<'ALL' | QkdAlertCategory>('ALL');
  const [qkdAlertShowOpenOnly, setQkdAlertShowOpenOnly] = useState<boolean>(false);
  const [isQkdAlertStreamLive, setIsQkdAlertStreamLive] = useState<boolean>(true);
  const [simAlertCursor, setSimAlertCursor] = useState<number>(0);

  useEffect(() => {
    if (!isQkdPolling) return;
    const interval = window.setInterval(() => {
      const now = new Date();
      const label = now.toISOString().slice(11, 19);
      setQkdLinks((prev) => {
        const updated = prev.map((link, idx) => {
          const wave = Math.sin(now.getSeconds() * 0.6 + idx * 1.7);
          const nextLatency = Number(
            Math.max(10.5, Math.min(46.5, link.keyRotationLatencyMs + wave * 1.1)).toFixed(1)
          );
          const nextLoss = Number(
            Math.max(
              0.02,
              Math.min(0.95, (nextLatency - 9.5) * 0.0155 + (wave * 0.02))
            ).toFixed(2)
          );
          const nextQber = Number(
            Math.max(1.2, Math.min(6.4, link.qberPct + wave * 0.08)).toFixed(2)
          );
          const nextAge = Number((0.2 + ((now.getSeconds() + idx * 2) % 9) * 0.1).toFixed(1));
          return {
            ...link,
            lastHeartbeatAgeSec: nextAge,
            keyRotationLatencyMs: nextLatency,
            fiberPacketLossPct: nextLoss,
            qberPct: nextQber,
            heartbeatStatus: (nextLatency >= 34 ? 'ELEVATED_LATENCY' : 'NOMINAL') as
              | 'NOMINAL'
              | 'ELEVATED_LATENCY',
          };
        });

        const avgLat = Number(
          (
            updated.reduce((sum, l) => sum + l.keyRotationLatencyMs, 0) /
            Math.max(1, updated.length)
          ).toFixed(1)
        );
        const avgLoss = Number(
          (
            updated.reduce((sum, l) => sum + l.fiberPacketLossPct, 0) /
            Math.max(1, updated.length)
          ).toFixed(2)
        );

        setQkdLatencyHistory((hist) => [
          ...hist.slice(-9),
          {
            tick: label,
            idqPa4Pa8: updated[0]?.keyRotationLatencyMs ?? 14.2,
            toshibaPa4Fr5: updated[1]?.keyRotationLatencyMs ?? 19.8,
            idqMrs2Lyon: updated[2]?.keyRotationLatencyMs ?? 23.4,
            toshibaFr5Zh4: updated[3]?.keyRotationLatencyMs ?? 36.8,
            avgRotationLatencyMs: avgLat,
            avgPacketLossPct: avgLoss,
            idqPa4Pa8Loss: updated[0]?.fiberPacketLossPct ?? 0.05,
            toshibaPa4Fr5Loss: updated[1]?.fiberPacketLossPct ?? 0.13,
            idqMrs2LyonLoss: updated[2]?.fiberPacketLossPct ?? 0.18,
            toshibaFr5Zh4Loss: updated[3]?.fiberPacketLossPct ?? 0.46,
          },
        ]);

        return updated;
      });
    }, 2500);

    return () => window.clearInterval(interval);
  }, [isQkdPolling]);

  const filteredQkdLinks = useMemo(() => {
    if (qkdVendorFilter === 'ALL') return qkdLinks;
    return qkdLinks.filter((l) => l.vendor === qkdVendorFilter);
  }, [qkdLinks, qkdVendorFilter]);

  const correlationSeries = useMemo<QkdCorrelationPoint[]>(() => {
    if (correlationWindow === '24H') {
      return HISTORICAL_24H_CORRELATION_BY_LINK[correlationScope];
    }
    return qkdLatencyHistory.map((pt) => {
      if (correlationScope === 'qkd-link-idq-01') {
        return {
          windowLabel: pt.tick,
          rotationLatencyMs: pt.idqPa4Pa8,
          packetLossPct: pt.idqPa4Pa8Loss,
        };
      }
      if (correlationScope === 'qkd-link-toshiba-02') {
        return {
          windowLabel: pt.tick,
          rotationLatencyMs: pt.toshibaPa4Fr5,
          packetLossPct: pt.toshibaPa4Fr5Loss,
        };
      }
      if (correlationScope === 'qkd-link-idq-03') {
        return {
          windowLabel: pt.tick,
          rotationLatencyMs: pt.idqMrs2Lyon,
          packetLossPct: pt.idqMrs2LyonLoss,
        };
      }
      if (correlationScope === 'qkd-link-toshiba-04') {
        return {
          windowLabel: pt.tick,
          rotationLatencyMs: pt.toshibaFr5Zh4,
          packetLossPct: pt.toshibaFr5Zh4Loss,
        };
      }
      return {
        windowLabel: pt.tick,
        rotationLatencyMs: pt.avgRotationLatencyMs,
        packetLossPct: pt.avgPacketLossPct,
      };
    });
  }, [correlationScope, correlationWindow, qkdLatencyHistory]);

  useEffect(() => {
    if (!isQkdAlertStreamLive) return;
    const streamTimer = window.setInterval(() => {
      setSimAlertCursor((prevCursor) => {
        const template = SIMULATED_QKD_ALERT_POOL[prevCursor % SIMULATED_QKD_ALERT_POOL.length];
        const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
        const nextAlert: QkdBackboneAlert = {
          ...template,
          id: `qkd-alrt-live-${Date.now()}-${prevCursor}`,
          detectedAtUtc: nowUtc,
          acknowledged: false,
        };
        setQkdAlerts((prev) => [nextAlert, ...prev].slice(0, 16));
        return prevCursor + 1;
      });
    }, 22000);
    return () => window.clearInterval(streamTimer);
  }, [isQkdAlertStreamLive]);

  const handleInjectQkdAlert = () => {
    const template = SIMULATED_QKD_ALERT_POOL[simAlertCursor % SIMULATED_QKD_ALERT_POOL.length];
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const nextAlert: QkdBackboneAlert = {
      ...template,
      id: `qkd-alrt-sim-${Date.now()}`,
      detectedAtUtc: nowUtc,
      acknowledged: false,
    };
    setQkdAlerts((prev) => [nextAlert, ...prev].slice(0, 16));
    setSimAlertCursor((c) => c + 1);
  };

  const handleAcknowledgeQkdAlert = (alertId: string) => {
    setQkdAlerts((prev) =>
      prev.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a))
    );
  };

  const handleAcknowledgeAllQkdAlerts = () => {
    setQkdAlerts((prev) => prev.map((a) => ({ ...a, acknowledged: true })));
  };

  const qkdAlertCounts = useMemo(() => {
    const open = qkdAlerts.filter((a) => !a.acknowledged);
    return {
      totalOpen: open.length,
      latencyOpen: open.filter((a) => a.category === 'LATENCY_SPIKE').length,
      syncOpen: open.filter((a) => a.category === 'KEY_SYNC_ERROR').length,
      physicalOpen: open.filter((a) => a.category === 'PHYSICAL_SECURITY_BREACH').length,
    };
  }, [qkdAlerts]);

  const filteredQkdAlerts = useMemo(() => {
    return qkdAlerts.filter((a) => {
      if (qkdAlertCategoryFilter !== 'ALL' && a.category !== qkdAlertCategoryFilter) {
        return false;
      }
      if (qkdAlertShowOpenOnly && a.acknowledged) {
        return false;
      }
      return true;
    });
  }, [qkdAlerts, qkdAlertCategoryFilter, qkdAlertShowOpenOnly]);

  const correlationMetrics = useMemo(() => {
    const latencies = correlationSeries.map((p) => p.rotationLatencyMs);
    const losses = correlationSeries.map((p) => p.packetLossPct);
    const pearsonR = computePearsonCorrelation(latencies, losses);
    const peakLoss = Math.max(...losses, 0);
    const peakLatency = Math.max(...latencies, 0);
    const meanLoss =
      losses.length > 0 ? losses.reduce((sum, v) => sum + v, 0) / losses.length : 0;
    const strength =
      pearsonR >= 0.8
        ? 'Strong Positive'
        : pearsonR >= 0.5
          ? 'Moderate Positive'
          : 'Weak / Independent';

    const predictiveRisk: 'URGENT_MAINTENANCE' | 'PREVENTIVE_WATCH' | 'NOMINAL' =
      peakLoss >= 0.65 || peakLatency >= 42
        ? 'URGENT_MAINTENANCE'
        : peakLoss >= 0.4 || peakLatency >= 31
          ? 'PREVENTIVE_WATCH'
          : 'NOMINAL';

    const predictedBreachHorizon =
      predictiveRisk === 'URGENT_MAINTENANCE'
        ? '~4.5h to 50ms SLA breach'
        : predictiveRisk === 'PREVENTIVE_WATCH'
          ? '~16h to 0.50% loss ceiling'
          : '>72h (Within SLA Envelope)';

    const confidencePct =
      predictiveRisk === 'URGENT_MAINTENANCE'
        ? Math.min(97, Math.round(78 + Math.abs(pearsonR) * 18))
        : predictiveRisk === 'PREVENTIVE_WATCH'
          ? Math.min(89, Math.round(64 + Math.abs(pearsonR) * 20))
          : Math.min(94, Math.round(70 + Math.abs(pearsonR) * 16));

    const recommendedAction =
      predictiveRisk === 'URGENT_MAINTENANCE'
        ? 'Dispatch OTDR splice inspection & pre-stage failover to diverse dark strand before rollover breach.'
        : predictiveRisk === 'PREVENTIVE_WATCH'
          ? 'Schedule optical power budget calibration and clean LC/APC patch connectors during next maintenance window.'
          : 'No corrective fiber maintenance required; retain automated 1.0s heartbeat & ETSI 014 rollover cadence.';

    return {
      pearsonR,
      strength,
      peakLoss: peakLoss.toFixed(2),
      peakLatency: peakLatency.toFixed(1),
      meanLoss: meanLoss.toFixed(2),
      predictiveRisk,
      predictedBreachHorizon,
      confidencePct,
      recommendedAction,
    };
  }, [correlationSeries]);

  const handleDispatchPredictiveMaintenanceAlert = () => {
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const targetLink =
      correlationScope === 'ALL'
        ? qkdLinks[3] || qkdLinks[0]
        : qkdLinks.find((l) => l.id === correlationScope) || qkdLinks[0];
    const scopeLabel =
      correlationScope === 'ALL'
        ? `Backbone Aggregate (${targetLink.applianceName} Peak)`
        : targetLink.applianceName;

    const newMaintAlert: QkdBackboneAlert = {
      id: `qkd-pred-maint-${Date.now()}`,
      category: 'LATENCY_SPIKE',
      severity:
        correlationMetrics.predictiveRisk === 'URGENT_MAINTENANCE'
          ? 'CRITICAL'
          : correlationMetrics.predictiveRisk === 'PREVENTIVE_WATCH'
            ? 'HIGH'
            : 'MEDIUM',
      title: `Predictive Maintenance Trigger: ${correlationMetrics.predictedBreachHorizon}`,
      linkedQkdLinkId: targetLink.id as QkdCorrelationScope,
      applianceName: scopeLabel,
      backboneSegment: targetLink.backboneSegment,
      telemetryMetric: `r = ${correlationMetrics.pearsonR >= 0 ? '+' : ''}${correlationMetrics.pearsonR.toFixed(2)} · Peak ${correlationMetrics.peakLatency} ms · Loss ${correlationMetrics.peakLoss}% (${correlationMetrics.confidencePct}% conf.)`,
      remediationSummary: correlationMetrics.recommendedAction,
      detectedAtUtc: nowUtc,
      acknowledged: false,
      isPredictive: true,
    };

    setQkdAlerts((prev) => [newMaintAlert, ...prev].slice(0, 16));
    setQkdAlertCategoryFilter('ALL');
    setRotationFeedback(
      `Predictive maintenance alert logged for ${scopeLabel} (${correlationMetrics.predictedBreachHorizon}).`
    );
    window.setTimeout(() => setRotationFeedback(null), 5000);
  };

  const qkdTelemetrySummary = useMemo(() => {
    const avgLatency =
      qkdLinks.length > 0
        ? (
            qkdLinks.reduce((sum, l) => sum + l.keyRotationLatencyMs, 0) / qkdLinks.length
          ).toFixed(1)
        : '0.0';
    const maxQber = Math.max(...qkdLinks.map((l) => l.qberPct)).toFixed(2);
    const totalKeyRate = qkdLinks.reduce((sum, l) => sum + l.secureKeyRateKbps, 0);
    const nominalCount = qkdLinks.filter((l) => l.heartbeatStatus === 'NOMINAL').length;
    return { avgLatency, maxQber, totalKeyRate, nominalCount };
  }, [qkdLinks]);

  const handleForceRotateLink = (linkId: string) => {
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    let rotatedLabel = '';
    setQkdLinks((prev) =>
      prev.map((link) => {
        if (link.id !== linkId) return link;
        const prefix = link.vendor === 'ID Quantique' ? 'qk_idq_' : 'qk_tsh_';
        const suffix = Math.floor(Math.random() * 0xffffffff)
          .toString(16)
          .padStart(8, '0');
        const freshLatency = Number(Math.max(11.4, link.keyRotationLatencyMs - 1.4).toFixed(1));
        rotatedLabel = `${link.applianceName} rotated to ${prefix}${suffix} (${freshLatency} ms)`;
        return {
          ...link,
          activeKeyId: `${prefix}${suffix}`,
          keyRotationLatencyMs: freshLatency,
          lastHeartbeatAgeSec: 0.1,
          rotationsToday: link.rotationsToday + 1,
          lastRotatedUtc: nowUtc,
          keyPoolFillPct: Math.max(45, link.keyPoolFillPct - 1),
        };
      })
    );
    if (rotatedLabel) {
      setRotationFeedback(rotatedLabel);
      window.setTimeout(() => setRotationFeedback(null), 4500);
    }
  };

  const handleRotateAllBackboneKeys = () => {
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    setQkdLinks((prev) =>
      prev.map((link) => {
        const prefix = link.vendor === 'ID Quantique' ? 'qk_idq_' : 'qk_tsh_';
        const suffix = Math.floor(Math.random() * 0xffffffff)
          .toString(16)
          .padStart(8, '0');
        return {
          ...link,
          activeKeyId: `${prefix}${suffix}`,
          lastHeartbeatAgeSec: 0.1,
          rotationsToday: link.rotationsToday + 1,
          lastRotatedUtc: nowUtc,
          keyPoolFillPct: Math.max(45, link.keyPoolFillPct - 1),
        };
      })
    );
    setRotationFeedback(
      `Executed synchronized ETSI GS QKD 014 key rollover across all ${qkdLinks.length} ID Quantique & Toshiba backbone links (${nowUtc}).`
    );
    window.setTimeout(() => setRotationFeedback(null), 5000);
  };

  const filteredFlows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return SECURITY_SOLUTION_FLOWS.filter((row) => {
      if (directionFilter !== 'ALL' && row.flowDirection !== directionFilter) return false;
      if (featureFilter !== 'ALL' && !row.featureSet[featureFilter]) return false;
      if (
        tenantFilter !== 'ALL' &&
        row.fleetScale.tenantCodes !== 'ALL' &&
        !row.fleetScale.tenantCodes.includes(tenantFilter)
      ) {
        return false;
      }
      if (!q) return true;
      return (
        row.solutionCategory.toLowerCase().includes(q) ||
        row.commercialVendors.toLowerCase().includes(q) ||
        row.openSourceOptions.toLowerCase().includes(q) ||
        row.portsAndProtocols.toLowerCase().includes(q) ||
        row.sourceZone.toLowerCase().includes(q) ||
        row.destinationZone.toLowerCase().includes(q) ||
        row.fleetScale.scopeLabel.toLowerCase().includes(q) ||
        row.fleetScale.vrfIsolationMode.toLowerCase().includes(q)
      );
    });
  }, [directionFilter, featureFilter, tenantFilter, searchQuery]);

  const [showFlowDryRun, setShowFlowDryRun] = useState(false);
  const [dryRunMatchedFlowId, setDryRunMatchedFlowId] = useState<string | null>(null);
  const [targetedFlowRule, setTargetedFlowRule] = useState<DryRunEvaluableRule | null>(null);
  const [targetedFlowTick, setTargetedFlowTick] = useState(0);

  const flowMatrixVirtualFw = useMemo<FirewallNode>(
    () => ({
      id: 'fw-flow-matrix-validator',
      name: `AegisCore ${fleetScaleAnalytics.totalNodes.toLocaleString()}-Firewall Matrix Validator`,
      type: 'linux_nftables',
      osVersion: 'Linux 6.12 LTS · nftables 1.1 / eBPF · 32 Regional Shards',
      ip: '10.42.0.1',
      location: 'Global 6-Region Fleet (EU/US/APAC/LATAM · 32 Shards)',
      status: 'enforcing',
      uptime: '412d 09h 14m',
      uptimeSeconds: 35630040,
      cpuUsage: 14,
      memoryUsage: 28,
      latencyMs: 1.4,
      packetLossPct: 0.0,
      activeRulesCount: SECURITY_SOLUTION_FLOWS.length,
      blockedToday: fleetScaleAnalytics.totalBlockedToday,
      throughputMbps: Math.round(fleetScaleAnalytics.totalThroughputTbps * 1_000_000),
      interfaces: [],
      activeDynamicTables: [],
      configPreview: `# Matrix of Flows Pre-Flight Policy Evaluator (${fleetScaleAnalytics.totalNodes.toLocaleString()} Firewalls · ${SECURITY_SOLUTION_FLOWS.length} Flows)`,
      cliCommandSample: 'nft list ruleset inet aegis_flow_matrix',
    }),
    [fleetScaleAnalytics.totalBlockedToday, fleetScaleAnalytics.totalNodes, fleetScaleAnalytics.totalThroughputTbps]
  );

  const dryRunFlowRules = useMemo<DryRunEvaluableRule[]>(
    () =>
      filteredFlows.map((row) => ({
        id: row.id.replace(/^flow-/, 'FLW-').toUpperCase(),
        name: `${row.solutionCategory} (${row.sourceZone} -> ${row.destinationZone})`,
        sourceSubnet:
          row.flowDirection === 'EAST_WEST'
            ? '10.42.0.0/16'
            : row.flowDirection === 'CONTROL_PLANE'
              ? '10.42.10.0/24'
              : 'any',
        destSubnet:
          row.id === 'flow-ot-diode' || row.id === 'flow-preflight-dryrun-sandbox'
            ? '172.20.40.0/20'
            : row.id === 'flow-central-bank-clearing'
              ? '10.20.20.0/24'
              : 'any',
        protocolPorts: row.portsAndProtocols,
        action: row.featureSet.mtlsZeroTrust ? 'ALLOW_BROKERED_MTLS' : 'DENY_LATERAL',
        status: 'ENFORCING',
        identityRequirement: row.featureSet.mtlsZeroTrust
          ? 'SPIFFE SVID + mTLS 1.3'
          : 'Zero Trust Default-Deny',
        zoneLabel: row.flowDirection,
      })),
    [filteredFlows]
  );

  const selectedFlow = useMemo(
    () =>
      filteredFlows.find((r) => r.id === selectedRowId) ||
      filteredFlows[0] ||
      SECURITY_SOLUTION_FLOWS[0],
    [filteredFlows, selectedRowId]
  );

  const selectedFlowCoverage = computeFlowCoverage(selectedFlow);

  const handleExportCsv = () => {
    const header = [
      'Category',
      'Commercial Vendors',
      'Open-Source Options',
      'Source Zone',
      'Destination Zone',
      'Direction',
      'Ports & Protocols',
      'Transport Crypto',
      'Telemetry Export',
      'Fleet Nodes Enforced',
      'Tenant VRF Scope',
      'Shard Fan-Out SLA',
      'VRF Isolation Mode',
    ].join(',');
    const rows = filteredFlows.map((r) => {
      const cov = computeFlowCoverage(r);
      return [
        r.solutionCategory,
        r.commercialVendors,
        r.openSourceOptions,
        r.sourceZone,
        r.destinationZone,
        r.flowDirection,
        r.portsAndProtocols,
        r.transportCrypto,
        r.telemetryExport,
        `${cov.nodes} (${cov.pct}%)`,
        r.fleetScale.tenantCodes === 'ALL'
          ? 'ALL 6 TENANTS (VRF-1010..6060)'
          : r.fleetScale.tenantCodes.join(' | '),
        r.fleetScale.shardFanoutSla,
        r.fleetScale.vrfIsolationMode,
      ]
        .map((v) => `"${v.replace(/"/g, '""')}"`)
        .join(',');
    });
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-15k-fleet-flow-matrix-${filteredFlows.length}flows.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const formatDirection = (dir: FlowDirection) => {
    switch (dir) {
      case 'NORTH_SOUTH':
        return { label: 'North-South', color: 'text-cyan-400' };
      case 'EAST_WEST':
        return { label: 'East-West', color: 'text-purple-400' };
      case 'CONTROL_PLANE':
        return { label: 'Control / Mgmt', color: 'text-amber-400' };
      case 'QUANTUM_OPTICAL':
        return { label: 'Optical / QKD', color: 'text-emerald-400' };
    }
  };

  return (
    <section className="flow-matrix-card bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Network className="w-4 h-4 shrink-0" />
            <span>Enterprise Architecture Flow Matrix · Commercial &amp; Open-Source Feature Mapping</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Security Solutions Network Flow &amp; Feature-Set Matrix
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Complete {SECURITY_SOLUTION_FLOWS.length}-flow port, protocol, encryption, telemetry, and multi-tenant VRF matrix validated across{' '}
            <strong className="text-slate-200">{fleetScaleAnalytics.totalNodes.toLocaleString()} firewalls</strong> (6 global regions · 32 control shards · 10 OS platforms), covering Hyperscale Policy Sync, VXLAN EVPN/FlowSpec Anti-Leak, Sub-Second Global Deny-List Fan-Out, Central Bank Clearing Rails, NGFW, ZTNA, East-West Micro-Segmentation, NetHSM PKCS#11/ML-DSA-65, QKD Optical Links, and OT/ICS Diodes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 self-start lg:self-auto">
          <button
            type="button"
            onClick={() => {
              const next = !showFlowDryRun;
              setShowFlowDryRun(next);
              if (!next) {
                setDryRunMatchedFlowId(null);
                setTargetedFlowRule(null);
              } else {
                window.setTimeout(() => {
                  document
                    .getElementById('flow-matrix-table-section')
                    ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }, 60);
              }
            }}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border text-xs font-mono font-semibold transition-colors whitespace-nowrap cursor-pointer ${
              showFlowDryRun
                ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/80'
                : 'bg-slate-950 hover:bg-slate-800 border-cyan-700/70 hover:border-cyan-400/80 text-cyan-300'
            }`}
          >
            <FlaskConical className="w-3.5 h-3.5 text-cyan-400" />
            <span>{showFlowDryRun ? 'Hide Dry-Run Simulator' : 'Pre-Flight Flow Dry-Run'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Matrix CSV</span>
          </button>
        </div>
      </div>

      {/* 15,000+ Hyperscale Fleet Flow Capacity & Multi-Tenant VRF Verification Strip */}
      <div
        data-testid="hyperscale-flow-matrix-verification"
        className="bg-slate-950 border border-cyan-900/50 rounded-xl p-4 space-y-3.5"
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 text-[11px] font-mono text-cyan-300 font-semibold">
              <Server className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>15,000+ Hyperscale Firewall Fleet Flow Verification &amp; Control-Plane Capacity</span>
            </div>
            <p className="text-[11px] text-slate-400">
              Deterministic topology audit binding all {SECURITY_SOLUTION_FLOWS.length} network flows across{' '}
              {fleetScaleAnalytics.totalNodes.toLocaleString()} firewalls, {fleetScaleAnalytics.regionsCount} regions,{' '}
              {fleetScaleAnalytics.platformsCount} OS platforms, and {fleetScaleAnalytics.regionalShards} regional control-plane shards.
            </p>
          </div>
          <div className="inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold text-emerald-400 shrink-0">
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>
              VRF Anti-Leak Audit: {fleetScaleAnalytics.crossTenantLeaks} /{' '}
              {fleetScaleAnalytics.totalNodes.toLocaleString()} leaks
            </span>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-5 gap-2.5 font-mono">
          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] text-slate-400">Managed Fleet Nodes</div>
            <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
              {fleetScaleAnalytics.totalNodes.toLocaleString()}
            </div>
            <div className="text-[10px] text-emerald-400 tabular-nums">
              {fleetScaleAnalytics.enforcingNodes.toLocaleString()} enforcing · {fleetScaleAnalytics.driftNodes} drift
            </div>
          </div>

          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] text-slate-400">Verified Flows &amp; Shards</div>
            <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
              {SECURITY_SOLUTION_FLOWS.length} Flows · {fleetScaleAnalytics.regionalShards} Shards
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              ~{fleetScaleAnalytics.nodesPerShard} firewalls / shard
            </div>
          </div>

          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] text-slate-400">Aggregate Fleet Capacity</div>
            <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
              {fleetScaleAnalytics.totalThroughputTbps.toFixed(2)} Tbps
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              {(fleetScaleAnalytics.totalActiveRules / 1_000_000).toFixed(2)}M active rules
            </div>
          </div>

          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
            <div className="text-[10px] text-slate-400">Control-Plane Fan-Out</div>
            <div className="text-lg font-bold text-emerald-300 tabular-nums mt-0.5">
              &lt;850ms Ban · &lt;4.2s Sync
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              {(fleetScaleAnalytics.aggregateControlPlaneMsgPerSec / 1000).toFixed(1)}k msg/s bus ceiling
            </div>
          </div>

          <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 col-span-2 lg:col-span-1">
            <div className="text-[10px] text-slate-400">Multi-Tenant VRF Isolation</div>
            <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
              6 VRFs · 0 Leaks
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              VRF-1010..6060 · VNI 10100..60600
            </div>
          </div>
        </div>

        {/* Interactive Tenant VRF Scope Bar */}
        <div className="flex flex-wrap items-center gap-1.5 pt-1 font-mono text-[10.5px]">
          <span className="text-slate-500 mr-1">Scope by Tenant VRF:</span>
          <button
            type="button"
            onClick={() => setTenantFilter('ALL')}
            className={`px-2.5 py-1 rounded-md border transition-colors cursor-pointer ${
              tenantFilter === 'ALL'
                ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200 font-semibold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            All Tenants ({fleetScaleAnalytics.totalNodes.toLocaleString()})
          </button>
          {INITIAL_TENANTS.map((t) => {
            const bucket = fleetScaleAnalytics.tenantBuckets.get(t.shortCode);
            const isActive = tenantFilter === t.shortCode;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTenantFilter(isActive ? 'ALL' : t.shortCode)}
                className={`px-2.5 py-1 rounded-md border transition-colors cursor-pointer tabular-nums ${
                  isActive
                    ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200 font-semibold'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {t.shortCode} · {t.vrfId} ({(bucket?.total ?? 0).toLocaleString()})
              </button>
            );
          })}
        </div>
      </div>

      {/* Automated Regulatory Compliance Verification Engine for Matrix of Flows */}
      <MatrixOfFlowsComplianceVerifier
        rows={SECURITY_SOLUTION_FLOWS}
        fleetScale={fleetScaleAnalytics.attestationSummary}
      />

      {/* QKD QUANTUM LINK STATUS WIDGET (ID Quantique & Toshiba Backbone Heartbeat + Key Rotation Latency) */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-3.5">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <Activity className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span className="text-emerald-400 font-semibold">QKD Quantum Link Status</span>
              <span aria-hidden="true">·</span>
              <span>ID Quantique &amp; Toshiba Fiber Backbone</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums text-cyan-300">
                {isQkdPolling ? 'Heartbeat Active (1.0s)' : 'Telemetry Paused'}
              </span>
            </div>
            <h3 className="text-sm font-bold text-slate-100">
              Live Optical QKD Heartbeat &amp; ETSI GS QKD 014 Key Rotation Latency
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px]">
              {(['ALL', 'ID Quantique', 'Toshiba'] as const).map((vendorOpt) => (
                <button
                  key={vendorOpt}
                  type="button"
                  onClick={() => setQkdVendorFilter(vendorOpt)}
                  className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    qkdVendorFilter === vendorOpt
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {vendorOpt === 'ALL' ? 'All Links' : vendorOpt}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setIsQkdPolling((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-medium text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
            >
              {isQkdPolling ? (
                <>
                  <Pause className="w-3.5 h-3.5 text-amber-400" />
                  <span>Pause Poll</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Resume Poll</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleRotateAllBackboneKeys}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/40 text-purple-200 text-[11px] font-semibold transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Rotate All Keys</span>
            </button>
          </div>
        </div>

        {/* Unboxed Backbone Telemetry Summary Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs font-mono tabular-nums">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
            <span className="text-slate-300">
              Heartbeat Nominal:{' '}
              <strong className="text-emerald-400">
                {qkdTelemetrySummary.nominalCount}/{qkdLinks.length}
              </strong>
            </span>
            <span className="text-slate-300">
              Mean Key Rotation:{' '}
              <strong className="text-cyan-300">{qkdTelemetrySummary.avgLatency} ms</strong>
              <span className="text-slate-500"> (SLA &lt;50ms)</span>
            </span>
            <span className="text-slate-300">
              Peak QBER:{' '}
              <strong className="text-purple-300">{qkdTelemetrySummary.maxQber}%</strong>
              <span className="text-slate-500"> (Abort &gt;11%)</span>
            </span>
            <span className="text-slate-300">
              Aggregate Key Rate:{' '}
              <strong className="text-emerald-400">
                {qkdTelemetrySummary.totalKeyRate.toLocaleString()} kbps
              </strong>
            </span>
          </div>
          {rotationFeedback && (
            <div className="inline-flex items-center gap-1.5 text-[11px] font-sans font-medium text-emerald-400">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>{rotationFeedback}</span>
            </div>
          )}
        </div>

        {/* Main QKD Workspace (8 cols) + Active Alert Stream Sidebar (4 cols) */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          {/* Left 8 Columns: Dual-Axis Correlation + Predictive Maintenance, Live Latency Trend, and Per-Link Heartbeat Table */}
          <div className="xl:col-span-8 space-y-4 min-w-0">
            {/* Dual-Axis Historical Correlation Trend Chart (Key Rotation Latency ms vs Fiber Packet Loss %) */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                <div>
                  <div className="text-xs font-semibold text-slate-100">
                    Dual-Axis Historical Correlation: Key Rotation Latency (ms) vs. Fiber Packet Loss (%)
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] font-mono tabular-nums text-slate-400 mt-0.5">
                    <span>
                      Pearson r:{' '}
                      <strong
                        className={
                          correlationMetrics.pearsonR >= 0.8
                            ? 'text-rose-400'
                            : correlationMetrics.pearsonR >= 0.5
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }
                      >
                        {correlationMetrics.pearsonR >= 0 ? '+' : ''}
                        {correlationMetrics.pearsonR.toFixed(2)}
                      </strong>{' '}
                      ({correlationMetrics.strength})
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span>
                      Peak Loss: <strong className="text-rose-300">{correlationMetrics.peakLoss}%</strong>
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span>
                      Peak Latency:{' '}
                      <strong className="text-cyan-300">{correlationMetrics.peakLatency} ms</strong>
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span>
                      Mean Loss: <strong className="text-slate-200">{correlationMetrics.meanLoss}%</strong>
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                  <select
                    aria-label="Select QKD fiber link for correlation chart"
                    value={correlationScope}
                    onChange={(e) => setCorrelationScope(e.target.value as QkdCorrelationScope)}
                    className="bg-slate-950 border border-slate-700 rounded-md px-2.5 py-1 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
                  >
                    <option value="ALL">All Fiber Links (Mean)</option>
                    <option value="qkd-link-idq-01">IDQ PA4↔PA8 (18 km)</option>
                    <option value="qkd-link-toshiba-02">Toshiba PA4↔FR5 (84 km)</option>
                    <option value="qkd-link-idq-03">IDQ MRS2↔Lyon (62 km)</option>
                    <option value="qkd-link-toshiba-04">Toshiba FR5↔ZH4 (98 km)</option>
                  </select>

                  <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-md font-mono text-[10.5px]">
                    <button
                      type="button"
                      onClick={() => setCorrelationWindow('24H')}
                      className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                        correlationWindow === '24H'
                          ? 'bg-slate-800 text-cyan-300 font-semibold'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      24h History
                    </button>
                    <button
                      type="button"
                      onClick={() => setCorrelationWindow('LIVE')}
                      className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                        correlationWindow === 'LIVE'
                          ? 'bg-slate-800 text-emerald-300 font-semibold'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Live Window
                    </button>
                  </div>
                </div>
              </div>

              <div className="h-[225px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={correlationSeries}
                    margin={{ top: 10, right: 8, left: -12, bottom: 2 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="windowLabel"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <YAxis
                      yAxisId="latency"
                      domain={[0, 60]}
                      unit="ms"
                      stroke="#22d3ee"
                      tick={{ fill: '#67e8f9', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <YAxis
                      yAxisId="loss"
                      orientation="right"
                      domain={[0, 1.0]}
                      unit="%"
                      stroke="#fb7185"
                      tick={{ fill: '#fda4af', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#020617',
                        borderColor: '#334155',
                        borderRadius: 8,
                        fontSize: 11,
                        fontFamily: 'monospace',
                      }}
                      formatter={(value: unknown, name?: string | number) => {
                        const num = typeof value === 'number' ? value : Number(value);
                        const label = String(name ?? '');
                        if (label === 'Fiber Packet Loss') {
                          return [`${num.toFixed(2)}%`, label];
                        }
                        return [`${num.toFixed(1)} ms`, label];
                      }}
                      labelFormatter={(label, payload) => {
                        const note = (
                          payload?.[0]?.payload as QkdCorrelationPoint | undefined
                        )?.opticalEvent;
                        return note ? `${label} — ${note}` : String(label);
                      }}
                    />
                    <ReferenceLine
                      yAxisId="latency"
                      y={40}
                      stroke="#f59e0b"
                      strokeDasharray="3 3"
                      label={{
                        value: '40ms Maint. Threshold',
                        position: 'insideTopLeft',
                        fill: '#fbbf24',
                        fontSize: 10,
                      }}
                    />
                    <ReferenceLine
                      yAxisId="loss"
                      y={0.5}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{
                        value: '0.50% Loss Alert',
                        position: 'insideTopRight',
                        fill: '#fb7185',
                        fontSize: 10,
                      }}
                    />
                    <Bar
                      yAxisId="loss"
                      dataKey="packetLossPct"
                      name="Fiber Packet Loss"
                      fill="#f43f5e"
                      fillOpacity={0.55}
                      radius={[3, 3, 0, 0]}
                      maxBarSize={24}
                      isAnimationActive={false}
                    />
                    <Area
                      yAxisId="latency"
                      type="monotone"
                      dataKey="rotationLatencyMs"
                      name="Key Rotation Latency"
                      stroke="#22d3ee"
                      strokeWidth={2}
                      fill="#22d3ee"
                      fillOpacity={0.15}
                      dot={{ r: 2.5, fill: '#22d3ee', strokeWidth: 0 }}
                      activeDot={{ r: 4, fill: '#67e8f9' }}
                      isAnimationActive={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-slate-400">
                <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1">
                  <span className="inline-flex items-center gap-1.5 text-cyan-300">
                    <span className="w-2.5 h-0.5 bg-cyan-400" aria-hidden="true" />
                    Key Rotation Latency (ms, Left Axis)
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-rose-300">
                    <span className="w-2 h-2 rounded-xs bg-rose-500/80" aria-hidden="true" />
                    Fiber Packet Loss (%, Right Axis)
                  </span>
                  <span className="inline-flex items-center gap-1.5 text-amber-300">
                    <span className="w-2.5 h-0.5 border-t border-dashed border-amber-400" aria-hidden="true" />
                    40ms Predictive Trigger
                  </span>
                </div>
                <span className="text-slate-500">Click any appliance row below to isolate its fiber span</span>
              </div>

              {/* Predictive Maintenance Forecast Strip */}
              <div className="pt-3 border-t border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono tabular-nums">
                    <Wrench
                      className={`w-3.5 h-3.5 shrink-0 ${
                        correlationMetrics.predictiveRisk === 'URGENT_MAINTENANCE'
                          ? 'text-rose-400'
                          : correlationMetrics.predictiveRisk === 'PREVENTIVE_WATCH'
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                      }`}
                    />
                    <span
                      className={`font-semibold ${
                        correlationMetrics.predictiveRisk === 'URGENT_MAINTENANCE'
                          ? 'text-rose-300'
                          : correlationMetrics.predictiveRisk === 'PREVENTIVE_WATCH'
                            ? 'text-amber-300'
                            : 'text-emerald-400'
                      }`}
                    >
                      {correlationMetrics.predictiveRisk === 'URGENT_MAINTENANCE'
                        ? 'Predictive Maintenance Urgent'
                        : correlationMetrics.predictiveRisk === 'PREVENTIVE_WATCH'
                          ? 'Preventive Optical Watch'
                          : 'Predictive Health Nominal'}
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-slate-200">{correlationMetrics.predictedBreachHorizon}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-slate-400">
                      Model Confidence {correlationMetrics.confidencePct}%
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    {correlationMetrics.recommendedAction}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={handleDispatchPredictiveMaintenanceAlert}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start md:self-auto"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Log Maintenance Alert</span>
                </button>
              </div>
            </div>

            {/* Rolling 4-Link Key Rotation Latency Comparison */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <span className="font-semibold text-slate-200">
                  Live Multi-Link Key Rotation Latency Telemetry (ms)
                </span>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] font-mono text-slate-400">
                  <span className="inline-flex items-center gap-1 text-emerald-400">
                    <span className="w-2 h-2 rounded-xs bg-emerald-400" aria-hidden="true" />
                    IDQ PA4↔PA8
                  </span>
                  <span className="inline-flex items-center gap-1 text-cyan-400">
                    <span className="w-2 h-2 rounded-xs bg-cyan-400" aria-hidden="true" />
                    Toshiba PA4↔FR5
                  </span>
                  <span className="inline-flex items-center gap-1 text-purple-400">
                    <span className="w-2 h-2 rounded-xs bg-purple-400" aria-hidden="true" />
                    IDQ MRS2↔Lyon
                  </span>
                  <span className="inline-flex items-center gap-1 text-amber-400">
                    <span className="w-2 h-2 rounded-xs bg-amber-400" aria-hidden="true" />
                    Toshiba FR5↔ZH4
                  </span>
                </div>
              </div>
              <div className="h-[170px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart
                    data={qkdLatencyHistory}
                    margin={{ top: 8, right: 12, left: -14, bottom: 2 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="tick"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <YAxis
                      domain={[0, 55]}
                      unit="ms"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#020617',
                        borderColor: '#334155',
                        borderRadius: 8,
                        fontSize: 11,
                        fontFamily: 'monospace',
                      }}
                    />
                    <ReferenceLine
                      y={50}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{
                        value: '50ms SLA',
                        position: 'insideTopRight',
                        fill: '#fb7185',
                        fontSize: 10,
                      }}
                    />
                    <Line
                      type="monotone"
                      dataKey="idqPa4Pa8"
                      name="IDQ PA4↔PA8"
                      stroke="#10b981"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="toshibaPa4Fr5"
                      name="Toshiba PA4↔FR5"
                      stroke="#22d3ee"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="idqMrs2Lyon"
                      name="IDQ MRS2↔Lyon"
                      stroke="#a855f7"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="toshibaFr5Zh4"
                      name="Toshiba FR5↔ZH4"
                      stroke="#f59e0b"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Integrated Appliance Heartbeat, Key Rotation & Fiber Packet Loss Table */}
            <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-900/50">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400 bg-slate-950/70">
                      <th className="py-2 px-3 font-semibold">QKD Appliance &amp; Backbone</th>
                      <th className="py-2 px-3 font-semibold">Heartbeat</th>
                      <th className="py-2 px-3 font-semibold text-right">Key Rotation</th>
                      <th className="py-2 px-3 font-semibold text-right">Fiber Loss / QBER</th>
                      <th className="py-2 px-3 font-semibold text-right">Control</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredQkdLinks.map((link) => {
                      const isInspected = correlationScope === link.id;
                      return (
                        <tr
                          key={link.id}
                          onClick={() => setCorrelationScope(link.id as QkdCorrelationScope)}
                          className={`transition-colors cursor-pointer ${
                            isInspected ? 'bg-cyan-500/10' : 'hover:bg-slate-900/90'
                          }`}
                        >
                          <td className="py-2.5 px-3 align-top">
                            <div className="flex items-center gap-1.5">
                              <Radio className="w-3.5 h-3.5 text-purple-400 shrink-0" />
                              <span className="font-mono font-semibold text-slate-100">
                                {link.applianceName}
                              </span>
                              {isInspected && (
                                <span className="text-[10px] font-mono text-cyan-300">
                                  · Chart Active
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-cyan-300 mt-0.5">
                              {link.vendor} · {link.model}
                            </div>
                            <div className="text-[10.5px] text-slate-400 mt-0.5">
                              {link.backboneSegment} ({link.fiberSpanKm} km)
                            </div>
                            <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                              Key ID: {link.activeKeyId} · {link.firewallConsumers}
                            </div>
                          </td>

                          <td className="py-2.5 px-3 align-top font-mono tabular-nums whitespace-nowrap">
                            {link.heartbeatStatus === 'NOMINAL' ? (
                              <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold text-[11px]">
                                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                Alive
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-amber-400 font-semibold text-[11px]">
                                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                Elevated RTT
                              </span>
                            )}
                            <div className="text-[10.5px] text-slate-300 mt-0.5">
                              Age {link.lastHeartbeatAgeSec.toFixed(1)}s / {link.heartbeatIntervalSec.toFixed(1)}s
                            </div>
                            <div className="text-[10px] text-slate-500">
                              Missed: {link.missedHeartbeats} · Pool {link.keyPoolFillPct}%
                            </div>
                          </td>

                          <td className="py-2.5 px-3 align-top font-mono tabular-nums text-right whitespace-nowrap">
                            <div
                              className={`font-bold text-xs ${
                                link.keyRotationLatencyMs >= 34
                                  ? 'text-amber-300'
                                  : 'text-cyan-300'
                              }`}
                            >
                              {link.keyRotationLatencyMs.toFixed(1)} ms
                            </div>
                            <div className="text-[10px] text-slate-400 mt-0.5">
                              {link.rotationsToday.toLocaleString()} rollovers
                            </div>
                            <div className="text-[10px] text-slate-500">
                              {link.lastRotatedUtc}
                            </div>
                          </td>

                          <td className="py-2.5 px-3 align-top font-mono tabular-nums text-right whitespace-nowrap">
                            <div
                              className={`font-semibold ${
                                link.fiberPacketLossPct >= 0.45
                                  ? 'text-rose-400'
                                  : link.fiberPacketLossPct >= 0.2
                                    ? 'text-amber-300'
                                    : 'text-emerald-400'
                              }`}
                            >
                              {link.fiberPacketLossPct.toFixed(2)}% Loss
                            </div>
                            <div className="text-[10.5px] text-purple-300 mt-0.5">
                              {link.qberPct.toFixed(2)}% QBER · {link.secureKeyRateKbps.toLocaleString()} kbps
                            </div>
                          </td>

                          <td className="py-2.5 px-3 align-top text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleForceRotateLink(link.id);
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-purple-500/20 border border-slate-700 hover:border-purple-500/40 text-slate-200 hover:text-purple-200 text-[11px] font-medium transition-colors cursor-pointer"
                            >
                              <RefreshCw className="w-3 h-3" />
                              <span>Rotate Key</span>
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Right 4 Columns: Active Alert Stream Sidebar inside QKD Quantum Link Status */}
          <aside
            aria-label="QKD Fiber Backbone Active Alert Stream"
            className="xl:col-span-4 bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 space-y-3.5 xl:sticky xl:top-4"
          >
            {/* Sidebar Header */}
            <div className="space-y-2 border-b border-slate-800 pb-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-mono font-semibold text-rose-400">
                  <BellRing className="w-4 h-4 shrink-0" />
                  <span>Active Alert Stream</span>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setIsQkdAlertStreamLive((prev) => !prev)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[10.5px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    {isQkdAlertStreamLive ? (
                      <>
                        <Pause className="w-3 h-3 text-amber-400" />
                        <span>Live</span>
                      </>
                    ) : (
                      <>
                        <Play className="w-3 h-3 text-emerald-400" />
                        <span>Paused</span>
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={handleInjectQkdAlert}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-[10.5px] font-mono text-rose-200 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Zap className="w-3 h-3" />
                    <span>Simulate Event</span>
                  </button>
                </div>
              </div>

              <p className="text-[11px] text-slate-400 leading-relaxed">
                Real-time fiber backbone stream tracking key-rotation latency spikes, ETSI 014 key synchronization errors, and physical optical security breaches.
              </p>

              {/* Unboxed Inline Counters */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5 text-[11px] font-mono tabular-nums">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-slate-300">
                    Open: <strong className="text-slate-100">{qkdAlertCounts.totalOpen}</strong>
                  </span>
                  <span aria-hidden="true" className="text-slate-700">·</span>
                  <span className="text-amber-400">
                    Latency: <strong>{qkdAlertCounts.latencyOpen}</strong>
                  </span>
                  <span aria-hidden="true" className="text-slate-700">·</span>
                  <span className="text-purple-300">
                    Sync: <strong>{qkdAlertCounts.syncOpen}</strong>
                  </span>
                  <span aria-hidden="true" className="text-slate-700">·</span>
                  <span className="text-rose-400">
                    Physical: <strong>{qkdAlertCounts.physicalOpen}</strong>
                  </span>
                </div>
              </div>

              {/* 4-Way Event Category Filter Bar */}
              <div className="grid grid-cols-4 gap-1 p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[10.5px]">
                {(
                  [
                    { id: 'ALL', label: 'All' },
                    { id: 'LATENCY_SPIKE', label: 'Latency' },
                    { id: 'KEY_SYNC_ERROR', label: 'Key Sync' },
                    { id: 'PHYSICAL_SECURITY_BREACH', label: 'Physical' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setQkdAlertCategoryFilter(tab.id)}
                    className={`px-1.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap truncate ${
                      qkdAlertCategoryFilter === tab.id
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {/* Open-Only Filter + Acknowledge All Utility Row */}
              <div className="flex items-center justify-between gap-2 text-[10.5px] font-mono">
                <button
                  type="button"
                  onClick={() => setQkdAlertShowOpenOnly((prev) => !prev)}
                  className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                    qkdAlertShowOpenOnly ? 'text-cyan-300 font-semibold' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <span
                    className={`w-3.5 h-3.5 rounded-xs border inline-flex items-center justify-center ${
                      qkdAlertShowOpenOnly
                        ? 'bg-cyan-500/20 border-cyan-400 text-cyan-300'
                        : 'border-slate-700 bg-slate-950'
                    }`}
                  >
                    {qkdAlertShowOpenOnly && <Check className="w-2.5 h-2.5" />}
                  </span>
                  <span>Unacknowledged only</span>
                </button>

                {qkdAlertCounts.totalOpen > 0 && (
                  <button
                    type="button"
                    onClick={handleAcknowledgeAllQkdAlerts}
                    className="text-slate-400 hover:text-emerald-400 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    Acknowledge All
                  </button>
                )}
              </div>
            </div>

            {/* Alert Stream Feed */}
            <div className="space-y-2.5 max-h-[680px] overflow-y-auto pr-0.5">
              {filteredQkdAlerts.length === 0 ? (
                <div className="border border-slate-800 rounded-lg p-5 text-center space-y-2 bg-slate-950/60">
                  <div className="text-xs font-medium text-slate-300">
                    No matching fiber backbone alerts
                  </div>
                  <p className="text-[11px] text-slate-500">
                    All events in this filter view are cleared or acknowledged.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setQkdAlertCategoryFilter('ALL');
                      setQkdAlertShowOpenOnly(false);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    Reset Filters
                  </button>
                </div>
              ) : (
                filteredQkdAlerts.map((alert) => {
                  const isFocusedLink = correlationScope === alert.linkedQkdLinkId;
                  const categoryMeta =
                    alert.category === 'PHYSICAL_SECURITY_BREACH'
                      ? {
                          label: 'Physical Breach',
                          color: 'text-rose-400',
                          border: alert.acknowledged ? 'border-slate-800/80' : 'border-rose-500/35',
                          Icon: ShieldAlert,
                        }
                      : alert.category === 'KEY_SYNC_ERROR'
                        ? {
                            label: 'Key Sync Error',
                            color: 'text-purple-300',
                            border: alert.acknowledged ? 'border-slate-800/80' : 'border-purple-500/35',
                            Icon: KeySquare,
                          }
                        : {
                            label: alert.isPredictive ? 'Predictive Maint.' : 'Latency Spike',
                            color: 'text-amber-300',
                            border: alert.acknowledged ? 'border-slate-800/80' : 'border-amber-500/35',
                            Icon: AlertTriangle,
                          };
                  const CategoryIcon = categoryMeta.Icon;

                  return (
                    <div
                      key={alert.id}
                      onClick={() => setCorrelationScope(alert.linkedQkdLinkId)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setCorrelationScope(alert.linkedQkdLinkId);
                        }
                      }}
                      className={`rounded-lg border p-3 space-y-1.5 transition-colors cursor-pointer ${categoryMeta.border} ${
                        alert.acknowledged
                          ? 'bg-slate-950/40 opacity-75 hover:opacity-100'
                          : isFocusedLink
                            ? 'bg-cyan-500/10'
                            : 'bg-slate-950/85 hover:bg-slate-950'
                      }`}
                    >
                      {/* Unboxed Metadata Header */}
                      <div className="flex flex-wrap items-center justify-between gap-1.5 text-[10.5px] font-mono tabular-nums">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <CategoryIcon className={`w-3.5 h-3.5 shrink-0 ${categoryMeta.color}`} />
                          <span className={`font-semibold ${categoryMeta.color}`}>
                            {categoryMeta.label}
                          </span>
                          <span aria-hidden="true" className="text-slate-600">·</span>
                          <span
                            className={
                              alert.severity === 'CRITICAL'
                                ? 'text-rose-400 font-semibold'
                                : alert.severity === 'HIGH'
                                  ? 'text-amber-300'
                                  : 'text-slate-400'
                            }
                          >
                            {alert.severity}
                          </span>
                        </div>
                        <span className="text-slate-500 shrink-0">{alert.detectedAtUtc}</span>
                      </div>

                      <div className="text-xs font-semibold text-slate-100 leading-snug">
                        {alert.title}
                      </div>

                      <div className="text-[10.5px] font-mono text-cyan-300">
                        {alert.applianceName} · <span className="text-slate-400">{alert.backboneSegment}</span>
                      </div>

                      <div className="text-[10.5px] font-mono tabular-nums text-slate-200">
                        {alert.telemetryMetric}
                      </div>

                      <p className="text-[11px] text-slate-400 leading-relaxed">
                        {alert.remediationSummary}
                      </p>

                      <div className="pt-1 flex items-center justify-between gap-2 text-[10.5px] font-mono">
                        <span className={isFocusedLink ? 'text-cyan-300' : 'text-slate-500'}>
                          {isFocusedLink ? 'Chart Focused' : 'Click to inspect span'}
                        </span>

                        {alert.acknowledged ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="w-3 h-3" />
                            <span>Acknowledged</span>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleAcknowledgeQkdAlert(alert.id);
                            }}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-emerald-500/20 border border-slate-700 hover:border-emerald-500/40 text-slate-200 hover:text-emerald-200 transition-colors cursor-pointer whitespace-nowrap"
                          >
                            <Check className="w-3 h-3" />
                            <span>Acknowledge</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </aside>
        </div>
      </div>

      {/* Filter Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'ALL', label: 'All Flows' },
                { id: 'NORTH_SOUTH', label: 'North-South' },
                { id: 'EAST_WEST', label: 'East-West' },
                { id: 'CONTROL_PLANE', label: 'Control / Mgmt' },
                { id: 'QUANTUM_OPTICAL', label: 'Optical / QKD' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setDirectionFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  directionFilter === tab.id
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter by capability feature"
            value={featureFilter}
            onChange={(e) => setFeatureFilter(e.target.value as 'ALL' | FeatureKey)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Feature Capabilities</option>
            {FEATURE_KEYS.map((f) => (
              <option key={f.key} value={f.key}>
                Requires: {f.label}
              </option>
            ))}
          </select>
        </div>

        <div className="relative w-full xl:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search vendor, port, protocol..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Inline Pre-Flight Flow Dry-Run Simulator */}
      {showFlowDryRun && (
        <FirewallDryRunSimulator
          activeFw={flowMatrixVirtualFw}
          rules={dryRunFlowRules}
          targetedRule={targetedFlowRule}
          targetedRuleTick={targetedFlowTick}
          onClose={() => {
            setShowFlowDryRun(false);
            setDryRunMatchedFlowId(null);
            setTargetedFlowRule(null);
          }}
          onMatchedRuleChange={(matchedRuleId) => setDryRunMatchedFlowId(matchedRuleId)}
        />
      )}

      {/* Main Feature & Flow Matrix Table */}
      <div
        id="flow-matrix-table-section"
        className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden scroll-mt-6"
      >
        <div className="overflow-x-auto px-2 py-1.5">
          <table className="fw-policy-table-elevated w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
                <th className="py-3 px-3 font-semibold min-w-[200px]">Security Solution</th>
                <th className="py-3 px-3 font-semibold min-w-[210px]">Network Flow Path</th>
                <th className="py-3 px-3 font-semibold min-w-[180px]">Ports &amp; Protocols</th>
                <th className="py-3 px-3 font-semibold min-w-[150px] whitespace-nowrap">
                  15k+ Fleet Coverage
                </th>
                {FEATURE_KEYS.map((f) => (
                  <th key={f.key} className="py-3 px-2 font-semibold text-center whitespace-nowrap">
                    {f.label}
                  </th>
                ))}
                <th className="py-3 px-2.5 font-semibold text-right whitespace-nowrap">
                  Simulate
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredFlows.length === 0 ? (
                <tr>
                  <td colSpan={5 + FEATURE_KEYS.length} className="py-8 text-center text-slate-400">
                    No security flows match the current filters.
                  </td>
                </tr>
              ) : (
                filteredFlows.map((row) => {
                  const dirMeta = formatDirection(row.flowDirection);
                  const isSelected = selectedFlow.id === row.id;
                  const normalizedFlowRuleId = row.id.replace(/^flow-/, 'FLW-').toUpperCase();
                  const isDryRunMatch = dryRunMatchedFlowId === normalizedFlowRuleId;
                  const coverage = computeFlowCoverage(row);
                  return (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedRowId(row.id)}
                      className={`fw-policy-row-interactive cursor-pointer ${
                        row.featureSet.pqcOrQkd ? 'fw-policy-row-allow' : ''
                      } ${
                        isDryRunMatch
                          ? 'fw-policy-row-dryrun-match'
                          : isSelected
                            ? 'bg-cyan-950/35'
                            : ''
                      }`}
                    >
                      <td className="py-3 px-3 align-top">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="fw-policy-row-id font-semibold text-slate-100">
                            {row.solutionCategory}
                          </span>
                          {isDryRunMatch && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-cyan-400/80 bg-cyan-950/90 text-cyan-200 text-[9px] font-mono font-bold uppercase whitespace-nowrap">
                              <FlaskConical className="w-2.5 h-2.5 text-cyan-300" />
                              <span>Dry-Run Match</span>
                            </span>
                          )}
                        </div>
                        <div className={`text-[10.5px] font-mono mt-0.5 ${dirMeta.color}`}>
                          {dirMeta.label}
                        </div>
                      </td>
                      <td className="py-3 px-3 align-top text-[11px]">
                        <div className="flex items-center gap-1.5 text-slate-200 flex-wrap">
                          <span>{row.sourceZone}</span>
                          <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />
                          <span>{row.destinationZone}</span>
                        </div>
                      </td>
                      <td className="py-3 px-3 align-top font-mono text-[10.5px] text-cyan-200 tabular-nums">
                        {row.portsAndProtocols}
                      </td>
                      <td className="py-3 px-3 align-top font-mono text-[10.5px] tabular-nums">
                        <div className="text-emerald-300 font-semibold whitespace-nowrap">
                          {coverage.nodes.toLocaleString()} nodes ({coverage.pct}%)
                        </div>
                        <div className="text-slate-400 text-[10px] mt-0.5">
                          {row.fleetScale.shardFanoutSla}
                        </div>
                      </td>
                      {FEATURE_KEYS.map((f) => {
                        const supported = row.featureSet[f.key];
                        return (
                          <td key={f.key} className="py-3 px-2 text-center align-middle">
                            {supported ? (
                              <CheckCircle2
                                aria-label={`${f.label} supported`}
                                className="w-4 h-4 text-emerald-400 mx-auto"
                              />
                            ) : (
                              <span className="text-slate-700 font-mono">—</span>
                            )}
                          </td>
                        );
                      })}
                      <td className="py-3 px-2.5 text-right align-middle whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedRowId(row.id);
                            const target =
                              dryRunFlowRules.find((r) => r.id === normalizedFlowRuleId) ?? null;
                            setTargetedFlowRule(target);
                            setTargetedFlowTick((t) => t + 1);
                            setShowFlowDryRun(true);
                          }}
                          title={`Run pre-flight dry-run packet test for ${row.solutionCategory}`}
                          className="fw-row-dryrun-trigger inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-700/80 bg-slate-900/90 text-[10px] font-mono font-semibold text-cyan-200 hover:text-cyan-100 whitespace-nowrap cursor-pointer"
                        >
                          <FlaskConical className="w-3 h-3 text-cyan-400" />
                          <span>Dry-Run</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Row Deep-Dive Inspector */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
        <div className="lg:col-span-5 space-y-2">
          <div className="flex items-center gap-2 font-bold text-slate-100">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>{selectedFlow.solutionCategory}</span>
          </div>
          <p className="text-slate-400 leading-relaxed">{selectedFlow.architectureNotes}</p>
          <div className="pt-1.5 border-t border-slate-800/80 grid grid-cols-2 gap-2 font-mono text-[10.5px]">
            <div>
              <div className="text-slate-500 text-[10px]">15k+ Fleet Enforcement</div>
              <div className="text-emerald-300 font-semibold tabular-nums">
                {selectedFlowCoverage.nodes.toLocaleString()} firewalls ({selectedFlowCoverage.pct}%) · {selectedFlowCoverage.throughputTbps.toFixed(2)} Tbps
              </div>
            </div>
            <div>
              <div className="text-slate-500 text-[10px]">Shard Fan-Out &amp; Isolation</div>
              <div className="text-cyan-300">{selectedFlow.fleetScale.shardFanoutSla}</div>
            </div>
          </div>
        </div>
        <div className="lg:col-span-4 space-y-2 font-mono text-[11px]">
          <div>
            <div className="text-slate-500 text-[10px]">Commercial Leaders</div>
            <div className="text-slate-200">{selectedFlow.commercialVendors}</div>
          </div>
          <div>
            <div className="text-slate-500 text-[10px]">Open-Source Stack</div>
            <div className="text-emerald-400">{selectedFlow.openSourceOptions}</div>
          </div>
          <div>
            <div className="text-slate-500 text-[10px]">VRF / Tenant Isolation Control</div>
            <div className="text-slate-300">{selectedFlow.fleetScale.vrfIsolationMode}</div>
          </div>
        </div>
        <div className="lg:col-span-3 space-y-2 font-mono text-[11px]">
          <div className="flex items-start gap-1.5">
            <Lock className="w-3.5 h-3.5 text-purple-400 shrink-0 mt-0.5" />
            <div>
              <div className="text-slate-500 text-[10px]">Transport Encryption</div>
              <div className="text-slate-200">{selectedFlow.transportCrypto}</div>
            </div>
          </div>
          <div className="flex items-start gap-1.5">
            <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
            <div>
              <div className="text-slate-500 text-[10px]">Telemetry Ingest</div>
              <div className="text-cyan-300">{selectedFlow.telemetryExport}</div>
            </div>
          </div>
        </div>
      </div>

      {/* QUANTUM KEY DISTRIBUTION (QKD) HARDWARE & OPENBSD / LINUX FIREWALL COMPATIBILITY */}
      <div className="pt-4 border-t border-slate-800 space-y-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-purple-400 font-semibold">
            <KeyRound className="w-4 h-4 shrink-0" />
            <span>Quantum Key Distribution (QKD) Hardware &amp; Simulation Frameworks · ETSI GS QKD 014</span>
          </div>
          <h3 className="text-base font-bold text-slate-100">
            QKD Hardware Vendors, Open-Source Simulators &amp; OpenBSD / Linux Firewall Compatibility
          </h3>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Compares production optical QKD hardware from <strong className="text-slate-200">ID Quantique</strong>, <strong className="text-slate-200">Toshiba</strong>, <strong className="text-slate-200">NEC</strong>, <strong className="text-slate-200">LuxQuanta</strong>, and <strong className="text-slate-200">QuintessenceLabs</strong> alongside open-source simulation frameworks (<strong className="text-slate-200">QKDNetSim</strong>, <strong className="text-slate-200">QuISP</strong>, <strong className="text-slate-200">NetSquid</strong>), and maps exact integration paths into our OpenBSD PF and Linux nftables firewalls.
          </p>
        </div>

        {/* Vendors & Open-Source Frameworks Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
          {QKD_HARDWARE_AND_SIMULATORS.map((item) => (
            <div
              key={item.id}
              className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2 flex flex-col justify-between"
            >
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[10.5px] font-mono">
                  <span
                    className={
                      item.kind === 'HARDWARE_VENDOR'
                        ? 'text-purple-400 font-semibold'
                        : 'text-emerald-400 font-semibold'
                    }
                  >
                    {item.kind === 'HARDWARE_VENDOR' ? 'QKD Hardware Vendor' : 'Open-Source Simulator'}
                  </span>
                  <span className="text-slate-500">{item.origin}</span>
                </div>
                <div className="font-bold text-sm text-slate-100">{item.vendorOrProject}</div>
                <div className="text-xs text-cyan-300 font-mono">{item.productLine}</div>
                <div className="text-[11px] text-slate-300 pt-1">{item.qkdProtocol}</div>
              </div>
              <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[11px]">
                <div className="font-mono text-emerald-400">{item.apiStandard}</div>
                <div className="text-slate-400 leading-snug">{item.keyRateOrRole}</div>
              </div>
            </div>
          ))}
        </div>

        {/* OpenBSD & Linux Firewall QKD Compatibility Table */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
              <Server className="w-4 h-4 text-cyan-400" />
              <span>Compatibility Matrix: Existing OpenBSD &amp; Linux Firewalls ↔ QKD Hardware (ETSI GS QKD 014)</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-purple-400" />
              <span>mTLS KME VLAN + RFC 8784 / PSK Injection</span>
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
                  <th className="py-2.5 px-3 font-semibold">Firewall &amp; VPN Engine</th>
                  <th className="py-2.5 px-3 font-semibold">ETSI GS QKD 014 Integration Path</th>
                  <th className="py-2.5 px-3 font-semibold">Compatible QKD Vendors</th>
                  <th className="py-2.5 px-3 font-semibold">Key Rotation &amp; PQC Fallback</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {FIREWALL_QKD_COMPATIBILITY_TABLE.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-3 px-3 align-top">
                      <div className="font-semibold text-slate-100">{row.firewallPlatform}</div>
                      <div className="text-[10.5px] font-mono text-slate-400 mt-0.5">
                        {row.osAndEngine}
                      </div>
                    </td>
                    <td className="py-3 px-3 align-top text-slate-300 max-w-[260px] leading-snug">
                      {row.qkdIntegrationPath}
                    </td>
                    <td className="py-3 px-3 align-top font-mono text-[11px] text-cyan-300 max-w-[210px]">
                      {row.supportedVendors}
                    </td>
                    <td className="py-3 px-3 align-top text-[11px] space-y-1 max-w-[250px]">
                      <div className="text-slate-200">{row.keyRotationMechanism}</div>
                      <div className="font-mono text-purple-300 text-[10.5px]">
                        Fallback: {row.hybridPqcFallback}
                      </div>
                    </td>
                    <td className="py-3 px-3 align-top text-right font-mono text-[11px] whitespace-nowrap">
                      {row.compatibilityLevel === 'NATIVE_READY' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Native Ready
                        </span>
                      ) : row.compatibilityLevel === 'SIDECAR_VERIFIED' ? (
                        <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Sidecar Verified
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Experimental
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
};
