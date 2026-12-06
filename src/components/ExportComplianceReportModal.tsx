import React, { useState, useMemo } from 'react';
import { 
  FileText, 
  Download, 
  Printer, 
  X, 
  Check, 
  Copy, 
  ShieldCheck, 
  Calendar,
  Layers,
  Lock,
  Terminal,
  FileCode,
  Bot,
  User,
  History,
  Search,
  Filter,
  CheckCircle2,
  Clock,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  Database,
  ArrowUpDown
} from 'lucide-react';
import { IncidentAnalysisResult, TelemetryEvent, FirewallNode, EdrSensor } from '../types/security';
import { useI18n } from '../i18n/translations';

export interface FirewallFleetAuditRecord {
  id: string;
  timestamp: string;
  relativeTime: string;
  changeType: 'AI-DRIVEN (SOAR)' | 'MANUAL ADMIN';
  operator: string;
  firewallId: string;
  firewallName: string;
  osType: 'OpenBSD PF' | 'FreeBSD IPFW' | 'Linux eBPF/nftables' | 'Palo Alto PAN-OS' | 'FortiGate FortiOS' | 'Hirschmann Tofino';
  action: 'BLOCK_TABLE_ADD' | 'RATE_LIMIT_RULE' | 'PORT_ISOLATION' | 'PQC_HANDSHAKE_ENFORCE' | 'RULE_MODIFICATION' | 'ROLLBACK_REVERT' | 'WHITELIST_EXCEPTION';
  commandSnippet: string;
  reason: string;
  complianceStatus: 'VERIFIED_COMPLIANT' | 'SANDBOX_VERIFIED' | 'CHANGE_CONTROL_APPROVED';
  sandboxExitCode: number;
  rollbackSnapshotId: string;
  sha256VerificationHash: string;
}

export const FLEET_AUDIT_TRAIL_30_DAYS: FirewallFleetAuditRecord[] = [
  {
    id: 'AUD-2026-03-9102',
    timestamp: '2026-03-29T14:22:18Z',
    relativeTime: '2 hours ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-MITRE-T1071)',
    firewallId: 'fw-openbsd-01',
    firewallName: 'OpenBSD Core Ingress PF',
    osType: 'OpenBSD PF',
    action: 'BLOCK_TABLE_ADD',
    commandSnippet: 'pfctl -t bruteforce -T add 185.220.101.5/32 && pfctl -k 185.220.101.5',
    reason: 'Autonomous quarantine of APT28 C2 beaconing detected by Zeek NDR and FreeBSD dummynet sensor.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PF-20260329-01',
    sha256VerificationHash: '8f7a6b4c1e9d2a3f5e7b8c9d0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b'
  },
  {
    id: 'AUD-2026-03-9098',
    timestamp: '2026-03-29T11:05:42Z',
    relativeTime: '5 hours ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-XDP-DOS-KILL)',
    firewallId: 'fw-linux-ebpf-01',
    firewallName: 'Linux Edge Ingress eBPF/XDP',
    osType: 'Linux eBPF/nftables',
    action: 'RATE_LIMIT_RULE',
    commandSnippet: 'bpftool map update id 42 key hex 0a 00 01 05 value hex 00 00 00 00 00 00 00 01 && nft add rule inet filter input ip saddr 198.51.100.187 drop',
    reason: 'Volt Typhoon proxy hive SYN flood suppression at network interface layer with zero userland overhead.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-XDP-20260329-04',
    sha256VerificationHash: '3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b8f7a6b4c1e9d2a3f5e7b8c9d0a1b2c'
  },
  {
    id: 'AUD-2026-03-9084',
    timestamp: '2026-03-28T19:44:11Z',
    relativeTime: '1 day ago',
    changeType: 'MANUAL ADMIN',
    operator: 'SecOps Senior Lead (secadmin_jchen@aegiscore.internal)',
    firewallId: 'fw-paloalto-01',
    firewallName: 'Commercial Palo Alto PA-5450 Enclave',
    osType: 'Palo Alto PAN-OS',
    action: 'PORT_ISOLATION',
    commandSnippet: 'set security-rules rule "Quarantine-Ivanti-ZeroDay" from untrust to DMZ service service-https action drop log-start yes',
    reason: 'Manual mitigation for CISA KEV advisory CVE-2024-21887 web shell injection targeting unpatched DMZ gateway.',
    complianceStatus: 'CHANGE_CONTROL_APPROVED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PANOS-20260328-02',
    sha256VerificationHash: '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b'
  },
  {
    id: 'AUD-2026-03-9071',
    timestamp: '2026-03-28T08:12:30Z',
    relativeTime: '1 day ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-IPFW-STATEFUL)',
    firewallId: 'fw-freebsd-01',
    firewallName: 'FreeBSD Core IPFW / dummynet',
    osType: 'FreeBSD IPFW',
    action: 'BLOCK_TABLE_ADD',
    commandSnippet: 'ipfw table 1 add 194.26.29.112/32 && ipfw table 2 add 194.26.29.112/32 "Sandworm C2"',
    reason: 'Interception of Modbus FC05 write coils probe from Amsterdam Tor relay node.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-IPFW-20260328-01',
    sha256VerificationHash: '7b8c9d0e1f2a3b4c5d6e7f8a9b8f7a6b4c1e9d2a3f5e7b8c9d0a1b2c3d4e5f6a'
  },
  {
    id: 'AUD-2026-03-9055',
    timestamp: '2026-03-27T16:30:00Z',
    relativeTime: '2 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-PQC-FILE-GATEWAY)',
    firewallId: 'fw-tofino-01',
    firewallName: 'Hirschmann Tofino Industrial Gateway',
    osType: 'Hirschmann Tofino',
    action: 'PQC_HANDSHAKE_ENFORCE',
    commandSnippet: 'tofino-cli set rule 14 protocol industrial-pqc action enforce-ml-kem-768 allowed-ciphers "ML-KEM-768+AES-256-GCM"',
    reason: 'Enforced post-quantum cryptographic encapsulation for OT to IT engineering diagnostic file transfers.',
    complianceStatus: 'VERIFIED_COMPLIANT',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-TOFINO-20260327-01',
    sha256VerificationHash: '5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f'
  },
  {
    id: 'AUD-2026-03-9032',
    timestamp: '2026-03-26T10:15:22Z',
    relativeTime: '3 days ago',
    changeType: 'MANUAL ADMIN',
    operator: 'OT Systems Engineer (m.kovacs@ot-operations.internal)',
    firewallId: 'fw-fortigate-01',
    firewallName: 'FortiGate Rugged 70F Industrial',
    osType: 'FortiGate FortiOS',
    action: 'RULE_MODIFICATION',
    commandSnippet: 'config firewall policy\nedit 88\nset schedule "scada-maintenance-window"\nset utm-status enable\nnext\nend',
    reason: 'Scheduled maintenance for OPC UA telemetry server certificate renewal in Level 2 SCADA enclave.',
    complianceStatus: 'CHANGE_CONTROL_APPROVED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-FORTI-20260326-03',
    sha256VerificationHash: '9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d'
  },
  {
    id: 'AUD-2026-03-9018',
    timestamp: '2026-03-25T22:04:45Z',
    relativeTime: '4 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-PF-DYNAMIC-TABLES)',
    firewallId: 'fw-openbsd-01',
    firewallName: 'OpenBSD Core Ingress PF',
    osType: 'OpenBSD PF',
    action: 'BLOCK_TABLE_ADD',
    commandSnippet: 'pfctl -t attackers -T add 103.151.125.9/32 && logger -p security.alert "PF: Banned Lazarus DNP3 scanner"',
    reason: 'Quarantined Singapore maritime IP attempting unauthorized DNP3 outstation reconnaissance.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PF-20260325-02',
    sha256VerificationHash: '4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c'
  },
  {
    id: 'AUD-2026-03-8991',
    timestamp: '2026-03-24T14:18:03Z',
    relativeTime: '5 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-NFT-RATE-LIMIT)',
    firewallId: 'fw-linux-ebpf-01',
    firewallName: 'Linux Edge Ingress eBPF/XDP',
    osType: 'Linux eBPF/nftables',
    action: 'RATE_LIMIT_RULE',
    commandSnippet: 'nft add rule inet filter input tcp dport 22 meter ssh-meter { ip saddr limit rate over 4/minute } drop',
    reason: 'Dynamic mitigation of BlackTech distributed SSH credential stuffing against edge jump box.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-NFT-20260324-01',
    sha256VerificationHash: '2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a'
  },
  {
    id: 'AUD-2026-03-8964',
    timestamp: '2026-03-23T07:55:19Z',
    relativeTime: '6 days ago',
    changeType: 'MANUAL ADMIN',
    operator: 'SecOps Cloud Architect (d.alvarez@aegiscore.internal)',
    firewallId: 'fw-paloalto-01',
    firewallName: 'Commercial Palo Alto PA-5450 Enclave',
    osType: 'Palo Alto PAN-OS',
    action: 'WHITELIST_EXCEPTION',
    commandSnippet: 'set address "AWS-DirectConnect-East" ip-netmask 10.100.0.0/16 && set security-rules rule "Allow-AWS-Audit" to Trust action allow',
    reason: 'Approved change request CR-2026-881 for annual SOC 2 Type II external penetration test IP range.',
    complianceStatus: 'CHANGE_CONTROL_APPROVED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PANOS-20260323-01',
    sha256VerificationHash: '6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e'
  },
  {
    id: 'AUD-2026-03-8940',
    timestamp: '2026-03-21T18:22:34Z',
    relativeTime: '8 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-IPFW-TABLE-EXPIRE)',
    firewallId: 'fw-freebsd-01',
    firewallName: 'FreeBSD Core IPFW / dummynet',
    osType: 'FreeBSD IPFW',
    action: 'BLOCK_TABLE_ADD',
    commandSnippet: 'ipfw table 1 add 177.18.210.4/32 && ipfw pipe 1 config bw 10Kbit/s queue 10',
    reason: 'Restricted FIN7 carbanak syndicate beaconing originating from São Paulo transit BGP router.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-IPFW-20260321-02',
    sha256VerificationHash: '0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c'
  },
  {
    id: 'AUD-2026-03-8911',
    timestamp: '2026-03-19T13:40:50Z',
    relativeTime: '10 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-XDP-SYN-COOKIE)',
    firewallId: 'fw-linux-ebpf-01',
    firewallName: 'Linux Edge Ingress eBPF/XDP',
    osType: 'Linux eBPF/nftables',
    action: 'PORT_ISOLATION',
    commandSnippet: 'sysctl -w net.ipv4.tcp_syncookies=1 && bpftool prog load /opt/aegis/ebpf/syn_drop.o /sys/fs/bpf/syn_drop',
    reason: 'Autonomous activation of kernel-level TCP SYN cookies during high-intensity DDoS spike (3.8M pps).',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-XDP-20260319-01',
    sha256VerificationHash: '8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b'
  },
  {
    id: 'AUD-2026-03-8879',
    timestamp: '2026-03-17T09:11:05Z',
    relativeTime: '12 days ago',
    changeType: 'MANUAL ADMIN',
    operator: 'Principal Network Engineer (t.rossi@aegiscore.internal)',
    firewallId: 'fw-openbsd-01',
    firewallName: 'OpenBSD Core Ingress PF',
    osType: 'OpenBSD PF',
    action: 'RULE_MODIFICATION',
    commandSnippet: 'sed -i \'/table <spamd>/d\' /etc/pf.conf && pfctl -f /etc/pf.conf',
    reason: 'Routine cleanup of obsolete spamd table definitions after migration to AI DNS inspection.',
    complianceStatus: 'CHANGE_CONTROL_APPROVED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PF-20260317-01',
    sha256VerificationHash: '3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b'
  },
  {
    id: 'AUD-2026-03-8850',
    timestamp: '2026-03-15T21:18:30Z',
    relativeTime: '14 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-COBALT-STRIKE-KILL)',
    firewallId: 'fw-paloalto-01',
    firewallName: 'Commercial Palo Alto PA-5450 Enclave',
    osType: 'Palo Alto PAN-OS',
    action: 'BLOCK_TABLE_ADD',
    commandSnippet: 'set address "APT29-C2-185.190.141.2" ip-netmask 185.190.141.2/32 && set address-group "Active-Threats" add "APT29-C2-185.190.141.2"',
    reason: 'Suppression of Cozy Bear malleable C2 profile detected matching JA3 fingerprint 72a589dc2...',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PANOS-20260315-02',
    sha256VerificationHash: '7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d'
  },
  {
    id: 'AUD-2026-03-8822',
    timestamp: '2026-03-12T15:02:14Z',
    relativeTime: '17 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-TOFINO-MODBUS-SANITY)',
    firewallId: 'fw-tofino-01',
    firewallName: 'Hirschmann Tofino Industrial Gateway',
    osType: 'Hirschmann Tofino',
    action: 'PORT_ISOLATION',
    commandSnippet: 'tofino-cli drop modbus function-code 16 unit-id 0x05 register-range 40001-40100',
    reason: 'Autonomous blocking of unauthorized multi-register write attempt targeting Siemens S7 PLC.',
    complianceStatus: 'VERIFIED_COMPLIANT',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-TOFINO-20260312-01',
    sha256VerificationHash: '1f2a3b4c5d6e7f8a9b8f7a6b4c1e9d2a3f5e7b8c9d0a1b2c3d4e5f6a7b8c9d0e'
  },
  {
    id: 'AUD-2026-03-8799',
    timestamp: '2026-03-10T11:45:00Z',
    relativeTime: '19 days ago',
    changeType: 'MANUAL ADMIN',
    operator: 'SecOps Lead Auditor (audit_lead@aegiscore.internal)',
    firewallId: 'fw-linux-ebpf-01',
    firewallName: 'Linux Edge Ingress eBPF/XDP',
    osType: 'Linux eBPF/nftables',
    action: 'ROLLBACK_REVERT',
    commandSnippet: 'nft -f /etc/nftables/backups/SNAP-NFT-20260309-02.nft',
    reason: 'Controlled rollback of experimental eBPF flow dissector during planned change control verification.',
    complianceStatus: 'CHANGE_CONTROL_APPROVED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-NFT-20260309-02',
    sha256VerificationHash: '5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b'
  },
  {
    id: 'AUD-2026-03-8761',
    timestamp: '2026-03-07T04:22:49Z',
    relativeTime: '22 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-KIMSUKY-KERN-DEFENSE)',
    firewallId: 'fw-freebsd-01',
    firewallName: 'FreeBSD Core IPFW / dummynet',
    osType: 'FreeBSD IPFW',
    action: 'BLOCK_TABLE_ADD',
    commandSnippet: 'ipfw table 1 add 175.207.29.41/32 && ipfw add 105 deny all from table(1) to any',
    reason: 'Quarantine of Kimsuky APT supply chain kernel exploit probe against Seoul media corridor.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-IPFW-20260307-01',
    sha256VerificationHash: '9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f'
  },
  {
    id: 'AUD-2026-03-8730',
    timestamp: '2026-03-04T17:33:12Z',
    relativeTime: '25 days ago',
    changeType: 'AI-DRIVEN (SOAR)',
    operator: 'AegisCore Autonomous SOAR Engine (Playbook: PB-BGP-LEAK-DEFENSE)',
    firewallId: 'fw-openbsd-01',
    firewallName: 'OpenBSD Core Ingress PF',
    osType: 'OpenBSD PF',
    action: 'RATE_LIMIT_RULE',
    commandSnippet: 'pfctl -q -t bgp_suspicious -T add 82.221.139.8 && pfctl -sr | grep bgp',
    reason: 'Rate limit enforced on Reykjavik transit peer exhibiting BGP AS-path spoofing characteristics.',
    complianceStatus: 'SANDBOX_VERIFIED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-PF-20260304-03',
    sha256VerificationHash: '4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e'
  },
  {
    id: 'AUD-2026-03-8702',
    timestamp: '2026-03-01T08:00:00Z',
    relativeTime: '28 days ago',
    changeType: 'MANUAL ADMIN',
    operator: 'SecOps Senior Lead (secadmin_jchen@aegiscore.internal)',
    firewallId: 'fw-fortigate-01',
    firewallName: 'FortiGate Rugged 70F Industrial',
    osType: 'FortiGate FortiOS',
    action: 'RULE_MODIFICATION',
    commandSnippet: 'config system global\nset strong-crypto enable\nset admin-sport 8443\nend',
    reason: 'Monthly fleet-wide security hardening baseline alignment across industrial FortiGate appliances.',
    complianceStatus: 'CHANGE_CONTROL_APPROVED',
    sandboxExitCode: 0,
    rollbackSnapshotId: 'SNAP-FORTI-20260301-01',
    sha256VerificationHash: '8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c'
  }
];

interface ExportComplianceReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

export const ExportComplianceReportModal: React.FC<ExportComplianceReportModalProps> = ({
  isOpen,
  onClose,
  latestAnalysis,
  telemetryEvents,
  firewalls,
  edrSensors,
}) => {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const [copiedCommandKey, setCopiedCommandKey] = useState<string | null>(null);
  const [exportFormat, setExportFormat] = useState<'preview' | 'audit_trail' | 'json'>('preview');

  const handleCopyCommand = (key: string, commandText: string) => {
    if (!commandText) return;
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(commandText).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = commandText;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      });
    } else {
      const ta = document.createElement('textarea');
      ta.value = commandText;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedCommandKey(key);
    setTimeout(() => {
      setCopiedCommandKey((current) => (current === key ? null : current));
    }, 2000);
  };

  // Audit Trail filtering & search states
  const [auditSearchQuery, setAuditSearchQuery] = useState('');
  const [auditTypeFilter, setAuditTypeFilter] = useState<'ALL' | 'AI' | 'MANUAL'>('ALL');
  const [auditDeviceFilter, setAuditDeviceFilter] = useState<string>('ALL');
  const [auditPlatformFilter, setAuditPlatformFilter] = useState<string>('ALL');
  const [auditAgentFilter, setAuditAgentFilter] = useState<string>('ALL');
  const [auditViewMode, setAuditViewMode] = useState<'timeline_lanes' | 'detailed_list'>('timeline_lanes');
  const [laneGrouping, setLaneGrouping] = useState<'by_platform' | 'by_initiator'>('by_platform');
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(FLEET_AUDIT_TRAIL_30_DAYS[0].id);
  const [copiedAuditId, setCopiedAuditId] = useState<string | null>(null);

  if (!isOpen) return null;

  const now = new Date();
  const reportId = `REP-${latestAnalysis?.incidentId || 'INC-2026-8910'}-NIST`;
  const reportTimestamp = now.toISOString();

  // Create JSON export payload including the 30-day automated audit trail
  const jsonReport = {
    metadata: {
      reportId,
      classification: 'OFFICIAL USE ONLY // TLP:AMBER',
      generatedAt: reportTimestamp,
      engine: 'AegisCore Unified XDR & Multi-OS Firewall Orchestrator',
      complianceFrameworks: [
        'NIST CSF 2.0 & SP 800-53 Rev. 5 / SP 800-82 Rev. 3',
        'NIS2 Directive (EU 2022/2555 Art. 21 & 23)',
        'ANSSI RGS / SecNumCloud v3.2 / PA-058 / PQC Hybrid Phase 2',
        'PCI-DSS v4.0.1 (Req. 1, 3, 4, 6.3.3, 11.5)',
        'DORA (EU 2022/2554 Ch. II, III & IV)',
      ],
      pqcCryptographicAttestation: {
        dataInTransit: 'NIST FIPS 203 X25519MLKEM768 (Hybrid TLS 1.3)',
        dataAtRest: 'ML-KEM-1024 Wrapped KEK + AES-256-GCM DEK (FIPS 140-3 L3 HSM)',
        artifactSignature: 'NIST FIPS 204 ML-DSA-65 + Ed25519 Dual Signature',
        longTermArchiveSeal: 'NIST FIPS 205 SLH-DSA-SHA2-256f + SHA-256 Merkle Tree',
      },
      cryptographicSha256Seal: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    },
    incidentAnalysis: latestAnalysis,
    telemetrySnapshot: telemetryEvents.slice(0, 30),
    fleetStatusSnapshot: {
      managedFirewalls: firewalls.map(f => ({
        id: f.id,
        name: f.name,
        type: f.type,
        os: f.osVersion,
        ip: f.ip,
        status: f.status,
        rulesCount: f.activeRulesCount,
        blockedToday: f.blockedToday,
        activeDynamicTables: f.activeDynamicTables,
      })),
      managedEdrNodes: edrSensors.map(e => ({
        id: e.id,
        hostname: e.hostname,
        os: e.os,
        ip: e.ip,
        kernelEngine: e.kernelEngine,
        status: e.status,
        anomalyScore: e.anomalyScore,
        suspiciousEventsCount: e.suspiciousEvents.length,
      })),
    },
    automatedAuditTrail30Days: {
      auditPeriodDays: 30,
      totalChanges: FLEET_AUDIT_TRAIL_30_DAYS.length,
      aiDrivenCount: FLEET_AUDIT_TRAIL_30_DAYS.filter(a => a.changeType.includes('AI')).length,
      manualAdminCount: FLEET_AUDIT_TRAIL_30_DAYS.filter(a => a.changeType.includes('MANUAL')).length,
      formalSandboxVerificationRate: '100%',
      records: FLEET_AUDIT_TRAIL_30_DAYS
    }
  };

  // Filtered Audit Records with Platform and AI Agent Filtering
  const filteredAuditRecords = useMemo(() => {
    return FLEET_AUDIT_TRAIL_30_DAYS.filter(item => {
      const matchesSearch = 
        auditSearchQuery.trim() === '' ||
        item.id.toLowerCase().includes(auditSearchQuery.toLowerCase()) ||
        item.commandSnippet.toLowerCase().includes(auditSearchQuery.toLowerCase()) ||
        item.firewallName.toLowerCase().includes(auditSearchQuery.toLowerCase()) ||
        item.reason.toLowerCase().includes(auditSearchQuery.toLowerCase()) ||
        item.operator.toLowerCase().includes(auditSearchQuery.toLowerCase());

      const matchesType = 
        auditTypeFilter === 'ALL' ||
        (auditTypeFilter === 'AI' && item.changeType.includes('AI')) ||
        (auditTypeFilter === 'MANUAL' && item.changeType.includes('MANUAL'));

      const matchesDevice = 
        auditDeviceFilter === 'ALL' || item.firewallId === auditDeviceFilter;

      const matchesPlatform = 
        auditPlatformFilter === 'ALL' || item.osType === auditPlatformFilter;

      const matchesAgent = 
        auditAgentFilter === 'ALL' || 
        (auditAgentFilter === 'ALL_AI' && item.changeType.includes('AI')) ||
        (auditAgentFilter === 'ALL_MANUAL' && item.changeType.includes('MANUAL')) ||
        item.operator.toLowerCase().includes(auditAgentFilter.toLowerCase());

      return matchesSearch && matchesType && matchesDevice && matchesPlatform && matchesAgent;
    });
  }, [auditSearchQuery, auditTypeFilter, auditDeviceFilter, auditPlatformFilter, auditAgentFilter]);

  const handleDownloadJson = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(jsonReport, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `${reportId}-Compliance-Audit.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const handleDownloadAuditCsv = () => {
    const headers = [
      'Audit_ID',
      'Timestamp_UTC',
      'Change_Type',
      'Operator',
      'Firewall_Node',
      'OS_Type',
      'Action_Category',
      'Command_Executed',
      'Justification_Reason',
      'Compliance_Status',
      'Sandbox_Exit_Code',
      'Rollback_Snapshot_ID',
      'SHA256_Checksum'
    ];

    const rows = FLEET_AUDIT_TRAIL_30_DAYS.map(rec => [
      `"${rec.id}"`,
      `"${rec.timestamp}"`,
      `"${rec.changeType}"`,
      `"${rec.operator.replace(/"/g, '""')}"`,
      `"${rec.firewallName}"`,
      `"${rec.osType}"`,
      `"${rec.action}"`,
      `"${rec.commandSnippet.replace(/"/g, '""').replace(/\n/g, ' ')}"`,
      `"${rec.reason.replace(/"/g, '""')}"`,
      `"${rec.complianceStatus}"`,
      rec.sandboxExitCode,
      `"${rec.rollbackSnapshotId}"`,
      `"${rec.sha256VerificationHash}"`
    ]);

    const csvContent = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', url);
    downloadAnchor.setAttribute('download', `AegisCore-Firewall-Fleet-30Day-Audit-Trail.csv`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    URL.revokeObjectURL(url);
  };

  const handlePrintPdf = () => {
    window.print();
  };

  const handleCopyJson = () => {
    navigator.clipboard.writeText(JSON.stringify(jsonReport, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-3 sm:p-6 overflow-y-auto">
      <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-5xl max-h-[92vh] flex flex-col overflow-hidden shadow-2xl">
        {/* Modal Action Bar */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-950">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400 flex items-center justify-center">
              <FileText className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
                <span>Export Offline Compliance &amp; Telemetry Report</span>
                <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800">
                  NIST · NIS2 · ANSSI · PCI-DSS · DORA
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                Official documentation package with full 30-day automated firewall fleet change audit trail
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* View Mode Switcher */}
            <div className="flex items-center bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-xs font-mono mr-2">
              <button
                type="button"
                onClick={() => setExportFormat('preview')}
                className={`px-3 py-1 rounded transition-colors ${
                  exportFormat === 'preview' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Formatted PDF Report
              </button>
              <button
                type="button"
                onClick={() => setExportFormat('audit_trail')}
                className={`px-3 py-1 rounded flex items-center gap-1.5 transition-colors ${
                  exportFormat === 'audit_trail' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <History className="w-3.5 h-3.5 text-cyan-400" />
                <span>Automated Audit Trail (30d)</span>
              </button>
              <button
                type="button"
                onClick={() => setExportFormat('json')}
                className={`px-3 py-1 rounded transition-colors ${
                  exportFormat === 'json' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Structured JSON
              </button>
            </div>

            {exportFormat === 'audit_trail' ? (
              <button
                type="button"
                onClick={handleDownloadAuditCsv}
                className="px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Download Audit CSV
              </button>
            ) : (
              <button
                type="button"
                onClick={handlePrintPdf}
                className="px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                <Printer className="w-3.5 h-3.5" />
                Print / Save PDF
              </button>
            )}

            <button
              type="button"
              onClick={handleDownloadJson}
              className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg border border-slate-700 transition-colors flex items-center gap-1.5 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              Download JSON
            </button>

            <button
              type="button"
              onClick={onClose}
              className="text-slate-400 hover:text-slate-200 p-1.5"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Modal Content */}
        <div className="p-6 overflow-y-auto flex-1 bg-slate-950/80">
          {/* TAB 1: Formatted PDF Report */}
          {exportFormat === 'preview' && (
            <div id="compliance-printable-report" className="bg-slate-900 border border-slate-800 rounded-xl p-8 max-w-4xl mx-auto space-y-6 text-slate-200 shadow-lg font-sans">
              {/* Report Header */}
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-6 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-xs font-mono px-2 py-0.5 rounded bg-red-950 border border-red-800 text-red-300 font-bold">
                      SECURITY INCIDENT AUDIT REPORT
                    </span>
                    <span className="text-xs font-mono text-slate-400">
                      TLP:AMBER
                    </span>
                  </div>
                  <h1 className="text-xl font-bold text-slate-100 tracking-tight">
                    {latestAnalysis?.threatClassification || 'Autonomous Multi-Vector Ingress Containment'}
                  </h1>
                  <p className="text-xs text-slate-400 mt-1 font-mono">
                    Reference ID: <strong className="text-slate-300">{reportId}</strong> · NIST · NIS2 · ANSSI · PCI-DSS v4.0.1 · DORA
                  </p>
                </div>

                <div className="text-right text-xs font-mono text-slate-400 space-y-0.5">
                  <div>Date: <span className="text-slate-200">{now.toLocaleDateString()}</span></div>
                  <div>Generated: <span className="text-slate-200">{now.toLocaleTimeString()} UTC</span></div>
                  <div>Classification: <span className="text-amber-400">RESTRICTED</span></div>
                </div>
              </div>

              {/* Compliance & Attestation Seal */}
              <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-4 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs font-mono">
                <div>
                  <span className="text-slate-500 block text-[10px]">Audited Frameworks</span>
                  <span className="text-cyan-400 font-bold">NIST / NIS2 / ANSSI / PCI-DSS / DORA</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">Severity Assessment</span>
                  <span className="text-red-400 font-bold">{latestAnalysis?.severity || 'CRITICAL'} (Score: {latestAnalysis?.confidenceScore || 94.6}%)</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px]">PQC + SHA-256 Archive Seal</span>
                  <span className="text-emerald-400 truncate block">FIPS 205 SLH-DSA-256f · 9f86d081...</span>
                </div>
              </div>

              {/* Executive Summary */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 border-b border-slate-800 pb-1">
                  1. Executive & Forensic Summary
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {latestAnalysis?.executiveSummary || 
                    'AI Telemetry Engine identified active synchronized beaconing coupled with credential harvesting attempts across edge and backend nodes. Automated quarantine rules were calculated across OpenBSD PF, FreeBSD IPFW, and Linux nftables with zero false-positive disruption to operational production traffic.'}
                </p>
              </div>

              {/* MITRE ATT&CK Mapping */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 border-b border-slate-800 pb-1">
                  2. MITRE ATT&CK Matrix Attribution
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                  {latestAnalysis?.mitreAttacks.map((item, idx) => (
                    <div key={idx} className="bg-slate-950 border border-slate-800 rounded p-2.5 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="text-cyan-400 font-bold">{item.techniqueId}</span>
                        <span className="text-slate-400 text-[10px]">{item.tactic}</span>
                      </div>
                      <div className="text-slate-200 font-sans font-semibold text-[11px]">{item.techniqueName}</div>
                      <div className="text-slate-400 text-[10px] font-sans leading-tight">{item.description}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Predictive Kill-Chain Vector */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 border-b border-slate-800 pb-1">
                  3. Predictive Kill-Chain Behavioral Forecast
                </h3>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2 text-xs font-mono">
                  <div className="flex items-center justify-between">
                    <span>Observed Stage: <strong className="text-amber-400">{latestAnalysis?.predictiveBehaviorModel.currentKillChainPhase}</strong></span>
                    <span>Progression Likelihood: <strong className="text-red-400">{latestAnalysis?.predictiveBehaviorModel.likelihoodOfProgression}%</strong></span>
                  </div>
                  <div>
                    <span>Projected Next Phase: <strong className="text-red-300">{latestAnalysis?.predictiveBehaviorModel.projectedNextPhase}</strong> (Window: {latestAnalysis?.predictiveBehaviorModel.timeToProgressionWindow})</span>
                  </div>
                </div>
              </div>

              {/* Multi-Firewall Enforced Rules Snapshot */}
              <div className="space-y-2.5">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 border-b border-slate-800 pb-1">
                  4. Enforced Multi-Firewall Containment Rules
                </h3>
                <div className="space-y-2.5 text-xs font-mono">
                  {(
                    [
                      {
                        id: 'openbsd-pf',
                        title: 'OpenBSD Packet Filter (PF)',
                        action: latestAnalysis?.automatedRemediations.openbsdPf.action,
                        commands: latestAnalysis?.automatedRemediations.openbsdPf.commands ?? [],
                      },
                      {
                        id: 'freebsd-ipfw',
                        title: 'FreeBSD IPFW',
                        action: latestAnalysis?.automatedRemediations.freebsdIpfw.action,
                        commands: latestAnalysis?.automatedRemediations.freebsdIpfw.commands ?? [],
                      },
                      {
                        id: 'linux-nftables',
                        title: 'Linux nftables & eBPF XDP',
                        action: latestAnalysis?.automatedRemediations.linuxNftables.action,
                        commands: latestAnalysis?.automatedRemediations.linuxNftables.commands ?? [],
                      },
                      {
                        id: 'paloalto-panos',
                        title: 'Commercial Palo Alto PAN-OS',
                        action: latestAnalysis?.automatedRemediations.commercialPanOs.action,
                        commands: (latestAnalysis?.automatedRemediations.commercialPanOs.cliCommand || '')
                          .split('\n')
                          .map((line) => line.trim())
                          .filter(Boolean),
                      },
                    ] as const
                  ).map((platform) => {
                    const allText = platform.commands.join('\n');
                    const allKey = `${platform.id}-all`;
                    return (
                      <div key={platform.id} className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="text-cyan-400 font-bold">{platform.title}</span>
                            {platform.action && (
                              <span className="text-[10px] text-slate-400 ml-2 font-sans">
                                — {platform.action}
                              </span>
                            )}
                          </div>
                          {platform.commands.length > 1 && (
                            <button
                              type="button"
                              onClick={() => handleCopyCommand(allKey, allText)}
                              className={`print:hidden inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
                                copiedCommandKey === allKey
                                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                                  : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300 hover:text-cyan-300'
                              }`}
                            >
                              {copiedCommandKey === allKey ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3 text-cyan-400" />
                              )}
                              <span>
                                {copiedCommandKey === allKey
                                  ? t.incidentControls.copied
                                  : t.incidentControls.copyAll}
                              </span>
                            </button>
                          )}
                        </div>

                        {platform.commands.length > 0 ? (
                          <div className="space-y-1.5">
                            {platform.commands.map((cmd, cmdIdx) => {
                              const cmdKey = `${platform.id}-${cmdIdx}`;
                              const isCopied = copiedCommandKey === cmdKey;
                              return (
                                <div
                                  key={cmdKey}
                                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-slate-900/90 border border-slate-800/90"
                                >
                                  <code className="text-[11px] text-slate-200 overflow-x-auto whitespace-pre">
                                    $ {cmd}
                                  </code>
                                  <button
                                    type="button"
                                    onClick={() => handleCopyCommand(cmdKey, cmd)}
                                    title={t.incidentControls.copyToClipboard}
                                    aria-label={`${t.incidentControls.copyToClipboard}: ${cmd}`}
                                    className={`print:hidden inline-flex items-center gap-1 px-2 py-1 rounded border text-[10px] font-mono transition-colors shrink-0 self-end sm:self-auto cursor-pointer whitespace-nowrap ${
                                      isCopied
                                        ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                                        : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300 hover:text-cyan-300'
                                    }`}
                                  >
                                    {isCopied ? (
                                      <Check className="w-3 h-3 text-emerald-400" />
                                    ) : (
                                      <Copy className="w-3 h-3 text-cyan-400" />
                                    )}
                                    <span>
                                      {isCopied
                                        ? t.incidentControls.copied
                                        : t.incidentControls.copyToClipboard}
                                    </span>
                                  </button>
                                </div>
                              );
                            })}
                          </div>
                        ) : (
                          <div className="text-[11px] text-slate-500 italic">No commands generated</div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Telemetry Sample Audit Table */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 border-b border-slate-800 pb-1">
                  5. Ingested Telemetry Audit Samples ({telemetryEvents.length} events logged)
                </h3>
                <div className="overflow-x-auto text-[11px] font-mono">
                  <table className="w-full text-left">
                    <thead>
                      <tr className="text-slate-500 border-b border-slate-800 text-[10px]">
                        <th className="py-1">Timestamp</th>
                        <th className="py-1">Device</th>
                        <th className="py-1">Action</th>
                        <th className="py-1">Flow</th>
                        <th className="py-1">Message</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-850">
                      {telemetryEvents.slice(0, 8).map((t, idx) => (
                        <tr key={idx}>
                          <td className="py-1 text-slate-400">{t.timestamp}</td>
                          <td className="py-1 text-cyan-400">{t.device}</td>
                          <td className="py-1 font-bold text-red-400">{t.action}</td>
                          <td className="py-1 text-slate-300">{t.srcIp} ➔ {t.dstIp}:{t.dstPort}</td>
                          <td className="py-1 text-slate-400 truncate max-w-xs">{t.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Signoff Footer */}
              <div className="pt-6 border-t border-slate-800 text-xs text-slate-500 flex items-center justify-between font-mono">
                <span>Audited By: AegisCore Autonomous Incident Responder</span>
                <span>Formal Verification: PASS (Zero State Drift)</span>
              </div>
            </div>
          )}

          {/* TAB 2: Automated Audit Trail View (30 Days) */}
          {exportFormat === 'audit_trail' && (
            <div className="space-y-5 max-w-5xl mx-auto">
              {/* Header & KPI Statistics Ribbon */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="p-1 rounded bg-cyan-950 border border-cyan-800 text-cyan-400">
                        <History className="w-4 h-4" />
                      </span>
                      <h2 className="text-base font-bold text-slate-100 font-mono">
                        Automated Firewall Fleet Audit Trail (Last 30 Days)
                      </h2>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">
                      Chronological immutable ledger of all manual and autonomous AI-driven policy injections, block table mutations, and containment interlocks across the multi-OS firewall fleet.
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleDownloadAuditCsv}
                      className="px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg flex items-center gap-1.5 transition-colors font-mono"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Export CSV (.csv)
                    </button>
                  </div>
                </div>

                {/* 4 Stat Cards */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-4">
                  <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3">
                    <span className="text-[10px] font-mono uppercase text-slate-500 block">Total Fleet Modifications</span>
                    <div className="text-xl font-bold font-mono text-cyan-300 mt-0.5">
                      {FLEET_AUDIT_TRAIL_30_DAYS.length}
                    </div>
                    <span className="text-[10px] text-slate-400 font-mono">Last 30 days window</span>
                  </div>

                  <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3">
                    <span className="text-[10px] font-mono uppercase text-purple-400 block flex items-center gap-1">
                      <Bot className="w-3 h-3" />
                      <span>AI-Driven (SOAR)</span>
                    </span>
                    <div className="text-xl font-bold font-mono text-purple-300 mt-0.5">
                      {FLEET_AUDIT_TRAIL_30_DAYS.filter(a => a.changeType.includes('AI')).length}
                      <span className="text-xs text-slate-400 font-normal ml-1">
                        ({Math.round((FLEET_AUDIT_TRAIL_30_DAYS.filter(a => a.changeType.includes('AI')).length / FLEET_AUDIT_TRAIL_30_DAYS.length) * 100)}%)
                      </span>
                    </div>
                    <span className="text-[10px] text-slate-400 font-mono">Autonomous playbooks</span>
                  </div>

                  <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3">
                    <span className="text-[10px] font-mono uppercase text-blue-400 block flex items-center gap-1">
                      <User className="w-3 h-3" />
                      <span>Manual SecOps</span>
                    </span>
                    <div className="text-xl font-bold font-mono text-blue-300 mt-0.5">
                      {FLEET_AUDIT_TRAIL_30_DAYS.filter(a => a.changeType.includes('MANUAL')).length}
                      <span className="text-xs text-slate-400 font-normal ml-1">
                        ({Math.round((FLEET_AUDIT_TRAIL_30_DAYS.filter(a => a.changeType.includes('MANUAL')).length / FLEET_AUDIT_TRAIL_30_DAYS.length) * 100)}%)
                      </span>
                    </div>
                    <span className="text-[10px] text-slate-400 font-mono">Change control approved</span>
                  </div>

                  <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3">
                    <span className="text-[10px] font-mono uppercase text-emerald-400 block flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" />
                      <span>Sandbox Pass Rate</span>
                    </span>
                    <div className="text-xl font-bold font-mono text-emerald-300 mt-0.5">
                      100%
                    </div>
                    <span className="text-[10px] text-slate-400 font-mono">Exit code 0 · Zero syntax errors</span>
                  </div>
                </div>
              </div>

              {/* Search & Multi-Axis Filter Toolbar */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 space-y-3 text-xs font-mono">
                {/* Row 1: Search + View Mode Switcher */}
                <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
                  <div className="relative flex-1 min-w-[220px]">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
                    <input
                      type="text"
                      placeholder="Search by ID, IP, command, playbook, or justification..."
                      value={auditSearchQuery}
                      onChange={(e) => setAuditSearchQuery(e.target.value)}
                      className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs font-mono"
                    />
                  </div>

                  <div className="flex items-center gap-2 self-end sm:self-auto">
                    {/* View Switcher: Timeline Lanes vs Detailed List */}
                    <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800 text-xs">
                      <button
                        type="button"
                        onClick={() => setAuditViewMode('timeline_lanes')}
                        className={`px-3 py-1 rounded flex items-center gap-1.5 transition-colors ${
                          auditViewMode === 'timeline_lanes'
                            ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800 shadow-sm'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        <Clock className="w-3.5 h-3.5" />
                        <span>Timeline Lanes</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setAuditViewMode('detailed_list')}
                        className={`px-3 py-1 rounded flex items-center gap-1.5 transition-colors ${
                          auditViewMode === 'detailed_list'
                            ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800 shadow-sm'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        <FileCode className="w-3.5 h-3.5" />
                        <span>Audit List</span>
                      </button>
                    </div>

                    {auditViewMode === 'timeline_lanes' && (
                      <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800 text-xs">
                        <button
                          type="button"
                          onClick={() => setLaneGrouping('by_platform')}
                          className={`px-2.5 py-1 rounded transition-colors ${
                            laneGrouping === 'by_platform'
                              ? 'bg-slate-800 text-slate-100 font-bold'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                          title="Group into Platform OS vertical lanes"
                        >
                          By Platform
                        </button>
                        <button
                          type="button"
                          onClick={() => setLaneGrouping('by_initiator')}
                          className={`px-2.5 py-1 rounded transition-colors ${
                            laneGrouping === 'by_initiator'
                              ? 'bg-slate-800 text-slate-100 font-bold'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                          title="Group into AI SOAR vs Manual SecOps lanes"
                        >
                          By Agent / Admin
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                {/* Row 2: Granular Filters: Platform, AI Agent, Initiator Type, Device */}
                <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-800/60">
                  {/* Platform Filter */}
                  <div className="flex items-center gap-1">
                    <span className="text-[10px] text-slate-500 uppercase tracking-wider">Platform:</span>
                    <select
                      value={auditPlatformFilter}
                      onChange={(e) => setAuditPlatformFilter(e.target.value)}
                      className="bg-slate-950 border border-slate-800 text-cyan-300 rounded-lg px-2.5 py-1 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs font-mono"
                    >
                      <option value="ALL">All Platforms ({FLEET_AUDIT_TRAIL_30_DAYS.length})</option>
                      <option value="OpenBSD PF">OpenBSD PF</option>
                      <option value="FreeBSD IPFW">FreeBSD IPFW</option>
                      <option value="Linux eBPF/nftables">Linux eBPF / nftables</option>
                      <option value="Palo Alto PAN-OS">Palo Alto PAN-OS</option>
                      <option value="FortiGate FortiOS">FortiGate FortiOS</option>
                      <option value="Hirschmann Tofino">Hirschmann Tofino (OT)</option>
                    </select>
                  </div>

                  {/* AI Agent / Initiator Filter */}
                  <div className="flex items-center gap-1">
                    <span className="text-[10px] text-slate-500 uppercase tracking-wider">Agent / Initiator:</span>
                    <select
                      value={auditAgentFilter}
                      onChange={(e) => setAuditAgentFilter(e.target.value)}
                      className="bg-slate-950 border border-slate-800 text-purple-300 rounded-lg px-2.5 py-1 focus:outline-none focus:ring-1 focus:ring-cyan-500 text-xs font-mono max-w-[240px] truncate"
                    >
                      <option value="ALL">All Agents & Admins</option>
                      <option value="ALL_AI">🤖 All Autonomous AI (SOAR)</option>
                      <option value="PB-MITRE-T1071">AI: PB-MITRE-T1071 (APT28 C2)</option>
                      <option value="PB-XDP-DOS-KILL">AI: PB-XDP-DOS-KILL (Volt Typhoon)</option>
                      <option value="PB-IPFW-STATEFUL">AI: PB-IPFW-STATEFUL (Sandworm Modbus)</option>
                      <option value="PB-PQC-FILE-GATEWAY">AI: PB-PQC-FILE-GATEWAY (ML-KEM-768)</option>
                      <option value="PB-PF-DYNAMIC-TABLES">AI: PB-PF-DYNAMIC-TABLES (Lazarus DNP3)</option>
                      <option value="PB-NFT-RATE-LIMIT">AI: PB-NFT-RATE-LIMIT (SSH Brute Force)</option>
                      <option value="PB-IPFW-TABLE-EXPIRE">AI: PB-IPFW-TABLE-EXPIRE (FIN7 Carbanak)</option>
                      <option value="PB-XDP-SYN-COOKIE">AI: PB-XDP-SYN-COOKIE (SYN Flood Cookie)</option>
                      <option value="PB-COBALT-STRIKE-KILL">AI: PB-COBALT-STRIKE-KILL (APT29 JA3)</option>
                      <option value="PB-TOFINO-MODBUS-SANITY">AI: PB-TOFINO-MODBUS-SANITY (Siemens S7)</option>
                      <option value="PB-KIMSUKY-KERN-DEFENSE">AI: PB-KIMSUKY-KERN-DEFENSE (Kernel Exploit)</option>
                      <option value="PB-BGP-LEAK-DEFENSE">AI: PB-BGP-LEAK-DEFENSE (BGP Peer Leak)</option>
                      <option value="ALL_MANUAL">👤 All Manual SecOps Admins</option>
                      <option value="secadmin_jchen">Admin: J. Chen (SecOps Lead)</option>
                      <option value="m.kovacs">Admin: M. Kovacs (OT Engineer)</option>
                      <option value="d.alvarez">Admin: D. Alvarez (Cloud Architect)</option>
                      <option value="t.rossi">Admin: T. Rossi (Principal Network)</option>
                      <option value="audit_lead">Admin: Lead Compliance Auditor</option>
                    </select>
                  </div>

                  {/* Initiator Type Pills */}
                  <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800">
                    <button
                      type="button"
                      onClick={() => setAuditTypeFilter('ALL')}
                      className={`px-2 py-0.5 rounded text-[11px] transition-colors ${
                        auditTypeFilter === 'ALL' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      All Types
                    </button>
                    <button
                      type="button"
                      onClick={() => setAuditTypeFilter('AI')}
                      className={`px-2 py-0.5 rounded text-[11px] flex items-center gap-1 transition-colors ${
                        auditTypeFilter === 'AI' ? 'bg-purple-950 text-purple-300 font-bold border border-purple-800' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      <Bot className="w-3 h-3 text-purple-400" />
                      <span>AI Only</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setAuditTypeFilter('MANUAL')}
                      className={`px-2 py-0.5 rounded text-[11px] flex items-center gap-1 transition-colors ${
                        auditTypeFilter === 'MANUAL' ? 'bg-blue-950 text-blue-300 font-bold border border-blue-800' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      <User className="w-3 h-3 text-blue-400" />
                      <span>Manual Only</span>
                    </button>
                  </div>

                  {(auditSearchQuery || auditPlatformFilter !== 'ALL' || auditAgentFilter !== 'ALL' || auditTypeFilter !== 'ALL' || auditDeviceFilter !== 'ALL') && (
                    <button
                      type="button"
                      onClick={() => {
                        setAuditSearchQuery('');
                        setAuditPlatformFilter('ALL');
                        setAuditAgentFilter('ALL');
                        setAuditTypeFilter('ALL');
                        setAuditDeviceFilter('ALL');
                      }}
                      className="px-2 py-0.5 text-[11px] text-cyan-400 hover:text-cyan-300 underline font-mono"
                    >
                      Reset Filters
                    </button>
                  )}

                  <span className="text-[11px] text-slate-500 ml-auto">
                    Showing <strong className="text-slate-200">{filteredAuditRecords.length}</strong> of {FLEET_AUDIT_TRAIL_30_DAYS.length} modifications
                  </span>
                </div>
              </div>

              {/* VIEW MODE 1: Scrollable Vertical Lane Chart */}
              {auditViewMode === 'timeline_lanes' && (
                <div className="space-y-3 font-mono text-xs">
                  {filteredAuditRecords.length === 0 ? (
                    <div className="p-8 text-center text-slate-500 bg-slate-900 border border-slate-800 rounded-xl">
                      No firewall modifications matched the search or filter criteria.
                    </div>
                  ) : (
                    <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden shadow-xl">
                      {/* Lane Chart Header Bar */}
                      <div className="px-4 py-2.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between text-xs">
                        <div className="flex items-center gap-2">
                          <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
                          <span className="font-bold text-slate-200">
                            Scrollable Vertical Lane Timeline — {laneGrouping === 'by_platform' ? 'Multi-Platform OS Tracks' : 'AI Agent vs Manual SecOps Tracks'}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {filteredAuditRecords.length} events anchored chronologically · Click card to inspect CLI injection
                        </div>
                      </div>

                      {/* Scrollable Container */}
                      <div className="p-4 overflow-x-auto max-h-[640px] overflow-y-auto">
                        {laneGrouping === 'by_platform' ? (
                          /* Platform-based Vertical Lanes */
                          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3 min-w-[900px] xl:min-w-full">
                            {(['OpenBSD PF', 'FreeBSD IPFW', 'Linux eBPF/nftables', 'Palo Alto PAN-OS', 'FortiGate FortiOS', 'Hirschmann Tofino'] as const).map(platformName => {
                              const laneRecords = filteredAuditRecords.filter(r => r.osType === platformName);
                              if (auditPlatformFilter !== 'ALL' && auditPlatformFilter !== platformName) {
                                return null;
                              }

                              const platformColor = 
                                platformName.includes('OpenBSD') ? 'cyan' :
                                platformName.includes('FreeBSD') ? 'sky' :
                                platformName.includes('Linux') ? 'emerald' :
                                platformName.includes('Palo') ? 'amber' :
                                platformName.includes('Forti') ? 'rose' : 'purple';

                              return (
                                <div key={platformName} className="flex flex-col bg-slate-900/60 border border-slate-800/80 rounded-xl p-3 min-h-[400px]">
                                  {/* Lane Sticky Header */}
                                  <div className="pb-2.5 mb-3 border-b border-slate-800 flex items-center justify-between">
                                    <div>
                                      <span className={`text-[11px] font-bold block ${
                                        platformColor === 'cyan' ? 'text-cyan-300' :
                                        platformColor === 'sky' ? 'text-sky-300' :
                                        platformColor === 'emerald' ? 'text-emerald-300' :
                                        platformColor === 'amber' ? 'text-amber-300' :
                                        platformColor === 'rose' ? 'text-rose-300' : 'text-purple-300'
                                      }`}>
                                        {platformName}
                                      </span>
                                      <span className="text-[10px] text-slate-500">
                                        {laneRecords.length} modifications
                                      </span>
                                    </div>
                                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-950 border border-slate-800 text-slate-400">
                                      Lane
                                    </span>
                                  </div>

                                  {/* Vertical Lane Timeline Track */}
                                  <div className="relative pl-5 flex-1 space-y-4">
                                    {/* Vertical Connector Line */}
                                    <div className="absolute left-2 top-2 bottom-2 w-0.5 bg-slate-800" />

                                    {laneRecords.length === 0 ? (
                                      <div className="py-8 text-center text-slate-600 text-[11px]">
                                        No modifications for this platform in current filter.
                                      </div>
                                    ) : (
                                      laneRecords.map(record => {
                                        const isExpanded = expandedAuditId === record.id;
                                        const isAi = record.changeType.includes('AI');

                                        return (
                                          <div key={record.id} className="relative group">
                                            {/* Node Marker on vertical line */}
                                            <div className={`absolute -left-5 top-1.5 w-3.5 h-3.5 rounded-full border-2 flex items-center justify-center transition-transform group-hover:scale-125 ${
                                              isAi
                                                ? 'bg-purple-950 border-purple-500 shadow-[0_0_8px_#a855f7]'
                                                : 'bg-blue-950 border-blue-500 shadow-[0_0_8px_#3b82f6]'
                                            }`}>
                                              <span className={`w-1 h-1 rounded-full ${isAi ? 'bg-purple-300' : 'bg-blue-300'}`} />
                                            </div>

                                            {/* Timeline Event Card */}
                                            <div
                                              onClick={() => setExpandedAuditId(isExpanded ? null : record.id)}
                                              className={`p-2.5 rounded-lg border transition-all cursor-pointer ${
                                                isExpanded
                                                  ? 'bg-slate-950 border-cyan-600 shadow-md ring-1 ring-cyan-500/30'
                                                  : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                                              }`}
                                            >
                                              <div className="flex items-center justify-between gap-1 text-[10px] text-slate-400 mb-1">
                                                <span className="text-slate-300 font-bold">{record.id}</span>
                                                <span className="flex items-center gap-1 text-[9px] text-slate-400">
                                                  <Clock className="w-2.5 h-2.5 text-slate-500" />
                                                  <span>{record.relativeTime}</span>
                                                </span>
                                              </div>

                                              {/* Initiator tag */}
                                              <div className="flex items-center gap-1 mb-1">
                                                <span className={`px-1.5 py-0.2 rounded text-[9px] font-bold border flex items-center gap-0.5 ${
                                                  isAi 
                                                    ? 'bg-purple-950/80 text-purple-300 border-purple-800' 
                                                    : 'bg-blue-950/80 text-blue-300 border-blue-800'
                                                }`}>
                                                  {isAi ? <Bot className="w-2.5 h-2.5 text-purple-400" /> : <User className="w-2.5 h-2.5 text-blue-400" />}
                                                  <span className="truncate max-w-[120px]">
                                                    {isAi ? (record.operator.match(/PB-[A-Z0-9-]+/) ? record.operator.match(/PB-[A-Z0-9-]+/)![0] : 'AI SOAR') : 'SecOps'}
                                                  </span>
                                                </span>

                                                <span className="px-1 py-0.2 rounded text-[9px] bg-slate-900 border border-slate-800 text-cyan-300 ml-auto">
                                                  {record.action}
                                                </span>
                                              </div>

                                              {/* Command Preview Box */}
                                              <div className="p-1.5 rounded bg-slate-900 border border-slate-800/80 text-[10px] text-cyan-300/90 truncate mb-1">
                                                <code>{record.commandSnippet}</code>
                                              </div>

                                              <p className="text-[10px] text-slate-400 line-clamp-2 leading-tight">
                                                {record.reason}
                                              </p>

                                              <div className="flex items-center justify-between pt-1.5 mt-1.5 border-t border-slate-850 text-[9px] text-slate-500">
                                                <span className="text-emerald-400 font-semibold">✓ Exit 0 Verified</span>
                                                <span className="text-cyan-400 hover:underline">
                                                  {isExpanded ? 'Collapse ▲' : 'Inspect ▼'}
                                                </span>
                                              </div>
                                            </div>

                                            {/* Expanded Forensic Detail Drawer */}
                                            {isExpanded && (
                                              <div className="mt-2 p-3 bg-slate-950 border border-cyan-800/70 rounded-lg space-y-2 text-[10px] shadow-lg">
                                                <div>
                                                  <span className="text-slate-500 block uppercase">Authorizing Entity:</span>
                                                  <span className="text-cyan-300 font-semibold break-words">{record.operator}</span>
                                                </div>
                                                <div>
                                                  <span className="text-slate-500 block uppercase">Executed CLI Injection:</span>
                                                  <div className="relative mt-1">
                                                    <pre className="p-2 rounded bg-slate-900 border border-slate-800 text-cyan-200 text-[10px] overflow-x-auto whitespace-pre-wrap">
                                                      {record.commandSnippet}
                                                    </pre>
                                                    <button
                                                      type="button"
                                                      onClick={(e) => {
                                                        e.stopPropagation();
                                                        navigator.clipboard.writeText(record.commandSnippet);
                                                        setCopiedAuditId(record.id);
                                                        setTimeout(() => setCopiedAuditId(null), 1800);
                                                      }}
                                                      className="absolute top-1 right-1 px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[9px] flex items-center gap-1 border border-slate-700"
                                                    >
                                                      {copiedAuditId === record.id ? <Check className="w-2.5 h-2.5 text-emerald-400" /> : <Copy className="w-2.5 h-2.5" />}
                                                      <span>{copiedAuditId === record.id ? 'Copied' : 'Copy'}</span>
                                                    </button>
                                                  </div>
                                                </div>
                                                <div className="grid grid-cols-2 gap-2 text-[9px] pt-1 border-t border-slate-850">
                                                  <div>
                                                    <span className="text-slate-500 block">Snapshot:</span>
                                                    <span className="text-amber-300 font-semibold">{record.rollbackSnapshotId}</span>
                                                  </div>
                                                  <div>
                                                    <span className="text-slate-500 block">Timestamp:</span>
                                                    <span className="text-slate-300">{record.timestamp.replace('T', ' ').replace('Z', '')}</span>
                                                  </div>
                                                </div>
                                                <div className="text-[9px] text-slate-500 truncate pt-1 border-t border-slate-850">
                                                  SHA-256: <span className="font-mono text-slate-400 select-all">{record.sha256VerificationHash.slice(0, 24)}...</span>
                                                </div>
                                              </div>
                                            )}
                                          </div>
                                        );
                                      })
                                    )}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        ) : (
                          /* Initiator-based Vertical Lanes (AI SOAR vs Manual SecOps) */
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            {/* Lane A: Autonomous AI Agents */}
                            <div className="bg-slate-900/60 border border-slate-800/80 rounded-xl p-4">
                              <div className="pb-3 mb-4 border-b border-purple-900/50 flex items-center justify-between">
                                <div className="flex items-center gap-2">
                                  <div className="w-6 h-6 rounded-lg bg-purple-950 border border-purple-800 text-purple-400 flex items-center justify-center">
                                    <Bot className="w-3.5 h-3.5" />
                                  </div>
                                  <div>
                                    <span className="text-xs font-bold text-purple-300 block">
                                      Autonomous AI (SOAR Playbooks)
                                    </span>
                                    <span className="text-[10px] text-slate-400">
                                      {filteredAuditRecords.filter(r => r.changeType.includes('AI')).length} automated policy modifications
                                    </span>
                                  </div>
                                </div>
                                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-950 text-purple-300 border border-purple-800">
                                  Autonomous
                                </span>
                              </div>

                              <div className="relative pl-6 space-y-4">
                                <div className="absolute left-2.5 top-2 bottom-2 w-0.5 bg-purple-900/40" />

                                {filteredAuditRecords.filter(r => r.changeType.includes('AI')).map(record => {
                                  const isExpanded = expandedAuditId === record.id;
                                  return (
                                    <div key={record.id} className="relative group">
                                      <div className="absolute -left-6 top-2 w-3.5 h-3.5 rounded-full border-2 border-purple-500 bg-purple-950 shadow-[0_0_8px_#a855f7] flex items-center justify-center">
                                        <span className="w-1 h-1 rounded-full bg-purple-300" />
                                      </div>

                                      <div
                                        onClick={() => setExpandedAuditId(isExpanded ? null : record.id)}
                                        className={`p-3 rounded-xl border transition-all cursor-pointer ${
                                          isExpanded
                                            ? 'bg-slate-950 border-purple-600 shadow-lg ring-1 ring-purple-500/20'
                                            : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                                        }`}
                                      >
                                        <div className="flex items-center justify-between text-xs mb-1.5">
                                          <div className="flex items-center gap-2">
                                            <span className="font-bold text-slate-100">{record.id}</span>
                                            <span className="px-1.5 py-0.2 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                                              {record.osType}
                                            </span>
                                          </div>
                                          <span className="text-slate-400 text-[11px] flex items-center gap-1">
                                            <Clock className="w-3 h-3 text-slate-500" />
                                            <span>{record.relativeTime}</span>
                                          </span>
                                        </div>

                                        <div className="text-[11px] text-purple-300 font-semibold mb-1">
                                          {record.operator}
                                        </div>

                                        <div className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] text-cyan-300 overflow-x-auto mb-1.5">
                                          <code>{record.commandSnippet}</code>
                                        </div>

                                        <p className="text-[11px] text-slate-300 leading-relaxed mb-2">
                                          {record.reason}
                                        </p>

                                        <div className="flex items-center justify-between text-[10px] text-slate-400 pt-1.5 border-t border-slate-850">
                                          <span className="text-emerald-400 font-semibold">✓ Sandbox Verified (Exit 0)</span>
                                          <span className="text-slate-400">Target: {record.firewallName}</span>
                                        </div>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            </div>

                            {/* Lane B: Manual SecOps Engineers */}
                            <div className="bg-slate-900/60 border border-slate-800/80 rounded-xl p-4">
                              <div className="pb-3 mb-4 border-b border-blue-900/50 flex items-center justify-between">
                                <div className="flex items-center gap-2">
                                  <div className="w-6 h-6 rounded-lg bg-blue-950 border border-blue-800 text-blue-400 flex items-center justify-center">
                                    <User className="w-3.5 h-3.5" />
                                  </div>
                                  <div>
                                    <span className="text-xs font-bold text-blue-300 block">
                                      Manual SecOps Engineers & Admins
                                    </span>
                                    <span className="text-[10px] text-slate-400">
                                      {filteredAuditRecords.filter(r => r.changeType.includes('MANUAL')).length} change-control approved modifications
                                    </span>
                                  </div>
                                </div>
                                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-blue-950 text-blue-300 border border-blue-800">
                                  Change Control
                                </span>
                              </div>

                              <div className="relative pl-6 space-y-4">
                                <div className="absolute left-2.5 top-2 bottom-2 w-0.5 bg-blue-900/40" />

                                {filteredAuditRecords.filter(r => r.changeType.includes('MANUAL')).map(record => {
                                  const isExpanded = expandedAuditId === record.id;
                                  return (
                                    <div key={record.id} className="relative group">
                                      <div className="absolute -left-6 top-2 w-3.5 h-3.5 rounded-full border-2 border-blue-500 bg-blue-950 shadow-[0_0_8px_#3b82f6] flex items-center justify-center">
                                        <span className="w-1 h-1 rounded-full bg-blue-300" />
                                      </div>

                                      <div
                                        onClick={() => setExpandedAuditId(isExpanded ? null : record.id)}
                                        className={`p-3 rounded-xl border transition-all cursor-pointer ${
                                          isExpanded
                                            ? 'bg-slate-950 border-blue-600 shadow-lg ring-1 ring-blue-500/20'
                                            : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                                        }`}
                                      >
                                        <div className="flex items-center justify-between text-xs mb-1.5">
                                          <div className="flex items-center gap-2">
                                            <span className="font-bold text-slate-100">{record.id}</span>
                                            <span className="px-1.5 py-0.2 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                                              {record.osType}
                                            </span>
                                          </div>
                                          <span className="text-slate-400 text-[11px] flex items-center gap-1">
                                            <Clock className="w-3 h-3 text-slate-500" />
                                            <span>{record.relativeTime}</span>
                                          </span>
                                        </div>

                                        <div className="text-[11px] text-blue-300 font-semibold mb-1">
                                          {record.operator}
                                        </div>

                                        <div className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] text-cyan-300 overflow-x-auto mb-1.5">
                                          <code>{record.commandSnippet}</code>
                                        </div>

                                        <p className="text-[11px] text-slate-300 leading-relaxed mb-2">
                                          {record.reason}
                                        </p>

                                        <div className="flex items-center justify-between text-[10px] text-slate-400 pt-1.5 border-t border-slate-850">
                                          <span className="text-emerald-400 font-semibold">✓ Change Control Approved</span>
                                          <span className="text-slate-400">Target: {record.firewallName}</span>
                                        </div>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* VIEW MODE 2: Detailed Audit Records List */}
              {auditViewMode === 'detailed_list' && (
                <div className="space-y-3 font-mono text-xs">
                  {filteredAuditRecords.length === 0 ? (
                    <div className="p-8 text-center text-slate-500 bg-slate-900 border border-slate-800 rounded-xl">
                      No firewall modifications matched the search or filter criteria.
                    </div>
                  ) : (
                    filteredAuditRecords.map(record => {
                      const isExpanded = expandedAuditId === record.id;
                      const isAi = record.changeType.includes('AI');

                      return (
                        <div
                          key={record.id}
                          className={`bg-slate-900 border transition-all rounded-xl overflow-hidden ${
                            isExpanded ? 'border-cyan-700/80 shadow-md ring-1 ring-cyan-500/20' : 'border-slate-800/90 hover:border-slate-700'
                          }`}
                        >
                          {/* Summary Header Row */}
                          <div
                            onClick={() => setExpandedAuditId(isExpanded ? null : record.id)}
                            className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 cursor-pointer select-none bg-slate-900/90 hover:bg-slate-850"
                          >
                            <div className="flex items-center gap-3">
                              <button
                                type="button"
                                className="text-slate-400 hover:text-cyan-400 p-0.5"
                              >
                                {isExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                              </button>

                              {/* Initiator Badge */}
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border flex items-center gap-1 ${
                                isAi 
                                  ? 'bg-purple-950/80 text-purple-300 border-purple-800' 
                                  : 'bg-blue-950/80 text-blue-300 border-blue-800'
                              }`}>
                                {isAi ? <Bot className="w-3 h-3 text-purple-400" /> : <User className="w-3 h-3 text-blue-400" />}
                                <span>{record.changeType}</span>
                              </span>

                              <span className="font-bold text-slate-100">{record.id}</span>

                              <span className="text-slate-400 hidden md:inline text-[11px]">
                                {record.firewallName} ({record.osType})
                              </span>
                            </div>

                            <div className="flex items-center gap-3 text-slate-400 text-[11px] sm:text-right">
                              <span className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-300">
                                {record.action}
                              </span>
                              <span className="text-slate-400 flex items-center gap-1">
                                <Clock className="w-3 h-3 text-slate-500" />
                                <span>{record.relativeTime}</span>
                              </span>
                              <span className="text-emerald-400 font-semibold hidden sm:inline">
                                ✓ PASS
                              </span>
                            </div>
                          </div>

                          {/* Collapsible Detail Drawer */}
                          {isExpanded && (
                            <div className="p-4 bg-slate-950 border-t border-slate-800/80 space-y-3">
                              {/* Metadata Grid */}
                              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5 text-[11px]">
                                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                                  <span className="text-slate-500 block text-[10px]">EXECUTION TIMESTAMP</span>
                                  <span className="text-slate-200 font-semibold">{record.timestamp}</span>
                                </div>
                                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                                  <span className="text-slate-500 block text-[10px]">AUTHORIZING OPERATOR</span>
                                  <span className="text-cyan-300 font-semibold truncate block" title={record.operator}>
                                    {record.operator}
                                  </span>
                                </div>
                                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                                  <span className="text-slate-500 block text-[10px]">ROLLBACK SNAPSHOT</span>
                                  <span className="text-amber-300 font-semibold flex items-center gap-1">
                                    <Database className="w-3 h-3 text-amber-400" />
                                    <span>{record.rollbackSnapshotId}</span>
                                  </span>
                                </div>
                                <div className="bg-slate-900/80 p-2.5 rounded border border-slate-800">
                                  <span className="text-slate-500 block text-[10px]">COMPLIANCE STATUS</span>
                                  <span className="text-emerald-400 font-bold flex items-center gap-1">
                                    <CheckCircle2 className="w-3 h-3" />
                                    <span>{record.complianceStatus} (Exit 0)</span>
                                  </span>
                                </div>
                              </div>

                              {/* Justification & Incident Context */}
                              <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800 text-[11px]">
                                <span className="text-slate-400 font-semibold block mb-0.5">JUSTIFICATION / THREAT CORRELATION:</span>
                                <p className="text-slate-300">{record.reason}</p>
                              </div>

                              {/* Enforced Command Snippet */}
                              <div className="space-y-1">
                                <div className="flex items-center justify-between text-[10px] text-slate-400">
                                  <span className="font-semibold flex items-center gap-1">
                                    <Terminal className="w-3 h-3 text-cyan-400" />
                                    <span>APPLIED FIREWALL CLI / KERNEL INJECTION:</span>
                                  </span>
                                  <span>Target: {record.firewallName}</span>
                                </div>
                                <pre className="p-2.5 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[11px] overflow-x-auto leading-relaxed">
                                  {record.commandSnippet}
                                </pre>
                              </div>

                              {/* Cryptographic SHA-256 Verification Seal */}
                              <div className="flex items-center justify-between text-[10px] text-slate-500 pt-1 border-t border-slate-850">
                                <span>Cryptographic SHA-256 Audit Seal:</span>
                                <span className="text-slate-400 font-mono select-all">
                                  {record.sha256VerificationHash}
                                </span>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              )}
            </div>
          )}

          {/* TAB 3: Structured JSON Viewer */}
          {exportFormat === 'json' && (
            <div className="relative">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs font-mono text-slate-400">RFC 8259 Structured JSON Document (with 30-Day Fleet Audit Trail)</span>
                <button
                  type="button"
                  onClick={handleCopyJson}
                  className="px-2.5 py-1 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800 rounded border border-slate-700 flex items-center gap-1 font-mono"
                >
                  {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copied ? 'Copied JSON' : 'Copy JSON'}
                </button>
              </div>
              <pre className="bg-slate-900 border border-slate-800 rounded-lg p-4 text-xs font-mono text-cyan-300/90 overflow-x-auto max-h-[65vh]">
                {JSON.stringify(jsonReport, null, 2)}
              </pre>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-3.5 bg-slate-950 border-t border-slate-800 flex justify-between items-center">
          <span className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Audited against NIST SP 800-61 / SOC 2 CC7.3 / ISO 27001 A.12</span>
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors"
          >
            Close Viewer
          </button>
        </div>
      </div>
    </div>
  );
};
