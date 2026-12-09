export type ComplianceAuditActionType =
  | 'FIREWALL_RULE_CHANGE'
  | 'QUARANTINE_ACTION'
  | 'PLAYBOOK_EXECUTION';

export type ComplianceAuditActorType = 'SOC_ENGINEER' | 'AI_AGENT';

export interface ComplianceAuditLogEntry {
  id: string;
  timestampUtc: string;
  actionType: ComplianceAuditActionType;
  actorType: ComplianceAuditActorType;
  actorId: string;
  actorName: string;
  targetAsset: string;
  summary: string;
  complianceRef: string;
  outcome: 'ENFORCED' | 'REVERTED' | 'VERIFIED';
}

export interface GlobalDenyListEntry {
  id: string;
  indicator: string;
  type: 'IPv4' | 'SHA256';
  severity: 'critical' | 'high' | 'medium';
  addedBy: string;
  addedAtUtc: string;
  reason: string;
  syncedFirewallsCount: number;
}

export const INITIAL_COMPLIANCE_AUDIT_LOG_30D: ComplianceAuditLogEntry[] = [
  {
    id: 'AUD-2026-0942',
    timestampUtc: '2026-12-07T08:42:18Z',
    actionType: 'FIREWALL_RULE_CHANGE',
    actorType: 'AI_AGENT',
    actorId: 'AI-AGENT-SOAR-01',
    actorName: 'AegisCore Autonomous Responder',
    targetAsset: 'All 6 Perimeter Firewalls',
    summary: 'Synced Global Deny List indicator 198.51.100.187 across OpenBSD PF, FreeBSD IPFW, Linux XDP & PAN-OS tables.',
    complianceRef: 'NIS2 Art. 21 · ARTEX-DC-01',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0939',
    timestampUtc: '2026-12-07T06:15:04Z',
    actionType: 'PLAYBOOK_EXECUTION',
    actorType: 'AI_AGENT',
    actorId: 'AI-AGENT-SOAR-01',
    actorName: 'AegisCore Autonomous Responder',
    targetAsset: 'PB-SOAR-01 (C2 Beaconing Lockdown)',
    summary: 'Executed 4-step automated containment playbook against anonymous memfd_create C2 beacon (MTTC 3.6s).',
    complianceRef: 'DORA Art. 17 · ARTEX-DC-03',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0934',
    timestampUtc: '2026-12-06T22:09:47Z',
    actionType: 'QUARANTINE_ACTION',
    actorType: 'SOC_ENGINEER',
    actorId: 'SOC-ENG-M.CHEN',
    actorName: 'Marcus Chen (Tier-3 SOC Lead)',
    targetAsset: 'edr-linux-prod-01 (10.42.8.19)',
    summary: 'Isolated compromised container host into cgroup freeze and captured volatile RAM forensic bundle.',
    complianceRef: 'SecNumCloud 3.2 · ARTEX-DC-02',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0928',
    timestampUtc: '2026-12-05T17:33:12Z',
    actionType: 'FIREWALL_RULE_CHANGE',
    actorType: 'SOC_ENGINEER',
    actorId: 'SOC-ENG-E.ROSTOVA',
    actorName: 'Elena Rostova (NetSec Architect)',
    targetAsset: 'fw-openbsd-01 (DE-CIX Edge)',
    summary: 'Deployed temporary 4h upstream BGP route-map RPKI_HIJACK_REJECT_49544 for invalid prefix 185.220.104.0/24.',
    complianceRef: 'RFC 6811 · ARTEX-DC-06',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0919',
    timestampUtc: '2026-12-03T14:51:29Z',
    actionType: 'PLAYBOOK_EXECUTION',
    actorType: 'AI_AGENT',
    actorId: 'AI-AGENT-NET-02',
    actorName: 'Predictive Behavioral Modeler',
    targetAsset: 'PB-SOAR-02 (SYN Flood Inoculation)',
    summary: 'Activated OpenBSD PF synproxy & Linux SmartNIC XDP rate-drop during 38k pps volumetric ingress spike.',
    complianceRef: 'DORA Art. 9 · ARTEX-DC-01',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0911',
    timestampUtc: '2026-12-01T09:18:55Z',
    actionType: 'QUARANTINE_ACTION',
    actorType: 'AI_AGENT',
    actorId: 'AI-AGENT-HUNTER-03',
    actorName: 'Deep Threat Hunter',
    targetAsset: 'ZTNA Peer dev-laptop-09 (172.16.44.12)',
    summary: 'Quarantined peer due to UEFI Secure Boot posture drift and revoked ephemeral SPIFFE SVID lease.',
    complianceRef: 'NIST SP 800-207 · ARTEX-DC-05',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0902',
    timestampUtc: '2026-11-28T19:04:33Z',
    actionType: 'FIREWALL_RULE_CHANGE',
    actorType: 'SOC_ENGINEER',
    actorId: 'SOC-ENG-A.PATEL',
    actorName: 'Arjun Patel (Crypto Custody Eng)',
    targetAsset: 'fw-linux-ebpf-01 (VLAN-9 HSM Guard)',
    summary: 'Restricted TCP/1792 NTLS ingress strictly to EU-PQC-HA01 quorum subnets after PED tamper warning.',
    complianceRef: 'FIPS 140-3 L3 · ARTEX-DC-04',
    outcome: 'VERIFIED',
  },
  {
    id: 'AUD-2026-0891',
    timestampUtc: '2026-11-24T11:27:41Z',
    actionType: 'PLAYBOOK_EXECUTION',
    actorType: 'SOC_ENGINEER',
    actorId: 'SOC-ENG-M.CHEN',
    actorName: 'Marcus Chen (Tier-3 SOC Lead)',
    targetAsset: 'PB-SOAR-03 (Ransomware Lateral Isolation)',
    summary: 'Ran purple-team TIBER-EU containment drill across FreeBSD IPFW dummynet and eBPF LSM sensors.',
    complianceRef: 'DORA Art. 25 TLPT · ARTEX-DC-02',
    outcome: 'VERIFIED',
  },
  {
    id: 'AUD-2026-0876',
    timestampUtc: '2026-11-19T16:40:09Z',
    actionType: 'QUARANTINE_ACTION',
    actorType: 'AI_AGENT',
    actorId: 'AI-AGENT-SOAR-01',
    actorName: 'AegisCore Autonomous Responder',
    targetAsset: '91.240.118.172 (OT Substation Probe)',
    summary: 'Injected rogue IEC-104 scanner IP into perimeter quarantine tables across Frankfurt & Zurich gateways.',
    complianceRef: 'NIS2 Art. 21 · IEC 62443',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0864',
    timestampUtc: '2026-11-15T07:55:22Z',
    actionType: 'FIREWALL_RULE_CHANGE',
    actorType: 'SOC_ENGINEER',
    actorId: 'SOC-ENG-E.ROSTOVA',
    actorName: 'Elena Rostova (NetSec Architect)',
    targetAsset: 'fw-paloalto-01 (PA-5450 Cluster)',
    summary: 'Updated Dynamic Address Group artex-c2-drop with 14 verified CISA KEV & abuse.ch Feodo indicators.',
    complianceRef: 'SecNumCloud 3.2 · ARTEX-DC-03',
    outcome: 'ENFORCED',
  },
  {
    id: 'AUD-2026-0852',
    timestampUtc: '2026-11-11T13:12:48Z',
    actionType: 'PLAYBOOK_EXECUTION',
    actorType: 'AI_AGENT',
    actorId: 'AI-AGENT-SOAR-01',
    actorName: 'AegisCore Autonomous Responder',
    targetAsset: 'PB-ARTEX-05 (East-West ML-KEM-768 Rekey)',
    summary: 'Rotated short-lived ZTNA tunnel keys across 12 enclave nodes following legacy cipher drift alert.',
    complianceRef: 'NIST PQC · ARTEX-DC-05',
    outcome: 'VERIFIED',
  },
  {
    id: 'AUD-2026-0840',
    timestampUtc: '2026-11-08T10:05:19Z',
    actionType: 'FIREWALL_RULE_CHANGE',
    actorType: 'SOC_ENGINEER',
    actorId: 'SOC-ENG-A.PATEL',
    actorName: 'Arjun Patel (Crypto Custody Eng)',
    targetAsset: 'fw-freebsd-01 (Ashburn US-East)',
    summary: 'Applied hardened IPFW dummynet egress ceiling (64 Kbps) for unverified archival telemetry pipes.',
    complianceRef: 'ISO 27001 A.13 · ARTEX-DC-01',
    outcome: 'ENFORCED',
  },
];

export const INITIAL_GLOBAL_DENY_LIST: GlobalDenyListEntry[] = [
  {
    id: 'gdl-01',
    indicator: '198.51.100.187',
    type: 'IPv4',
    severity: 'critical',
    addedBy: 'AI-AGENT-SOAR-01',
    addedAtUtc: '2026-12-07T08:42:18Z',
    reason: 'Active C2 redirector (CISA KEV / telemetry stream match)',
    syncedFirewallsCount: 6,
  },
  {
    id: 'gdl-02',
    indicator: '3d9c104ab7f29e11c8d504a39b2e10fc77a98bc431d04f210ea89b2134c01ff9',
    type: 'SHA256',
    severity: 'critical',
    addedBy: 'SOC-ENG-M.CHEN',
    addedAtUtc: '2026-12-06T22:11:05Z',
    reason: 'Unsigned memfd_create in-memory loader hash blocked across EDR & NGFW IPS',
    syncedFirewallsCount: 6,
  },
];
