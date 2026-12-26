import React, { useState, useMemo, useEffect } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  Plus,
  Copy,
  Check,
  Terminal,
  ArrowRightLeft,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Sliders,
  Trash2,
  ArrowUp,
  ArrowDown,
  ArrowUpDown,
  Search,
  X,
  Download,
  FlaskConical,
  RotateCcw,
  ShieldBan,
} from 'lucide-react';
import { FirewallNode } from '../types/security';
import { SecurityZoneFilterDropdown } from './SecurityZoneFilterDropdown';
import {
  DryRunEvaluableRule,
  FirewallDryRunSimulator,
} from './FirewallDryRunSimulator';
import { matchesSourceIpOrCidrFilter } from '../utils/ipCidrFilter';
import { FirewallPolicyRowMiniTrendD3 } from './FirewallPolicyRowMiniTrendD3';
import type { TrendWindow } from './FirewallRuleHitTrendD3';

export type SecurityZoneId =
  | 'purdue_l35_dmz'
  | 'ot_scada_l2'
  | 'corp_it_lan'
  | 'substation_fieldbus_l1'
  | 'cloud_telemetry_broker';

export type ZoneSubnetFilter = 'ALL' | 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS';

export function getZoneSubnetCategory(zoneId: SecurityZoneId): Exclude<ZoneSubnetFilter, 'ALL'> {
  if (zoneId === 'corp_it_lan') return 'IT_CAMPUS';
  if (zoneId === 'purdue_l35_dmz' || zoneId === 'cloud_telemetry_broker') return 'DMZ';
  return 'OT_SUBNETS';
}

const ZONE_SUBNET_LABELS: Record<Exclude<ZoneSubnetFilter, 'ALL'>, string> = {
  IT_CAMPUS: 'IT Campus',
  DMZ: 'DMZ',
  OT_SUBNETS: 'OT Subnets',
};

export type MicrosegRuleStatus = 'ENFORCING' | 'AUDIT_ONLY' | 'DISABLED';
export type MicrosegAction = 'DENY_LATERAL' | 'ALLOW_BROKERED_MTLS' | 'DROP_WRITE_OPCODES' | 'ISOLATE_QUARANTINE';
export type MicrosegDirection = 'IT_TO_OT' | 'OT_TO_IT' | 'BIDIRECTIONAL';

export interface ZoneMicrosegRule {
  id: string;
  zoneId: SecurityZoneId;
  name: string;
  direction: MicrosegDirection;
  sourceSubnet: string;
  destSubnet: string;
  protocolPorts: string;
  action: MicrosegAction;
  identityRequirement: string;
  status: MicrosegRuleStatus;
  mitreBlocked: string;
  blockedAttempts24h: number;
}

export interface ZoneMicrosegSummary {
  zoneId: SecurityZoneId;
  zoneLabel: string;
  enforcingCount: number;
  totalCount: number;
  isStrictLocked: boolean;
}

interface SecurityZoneMeta {
  id: SecurityZoneId;
  label: string;
  purdueTier: string;
  itSubnet: string;
  otSubnet: string;
  boundaryDesc: string;
}

export const SECURITY_ZONES: SecurityZoneMeta[] = [
  {
    id: 'purdue_l35_dmz',
    label: 'Purdue L3.5 IT/OT DMZ',
    purdueTier: 'Level 3.5 Conduit',
    itSubnet: '10.42.10.0/24',
    otSubnet: '172.20.40.0/24',
    boundaryDesc: 'Primary IEC 62443-3-3 boundary terminating all corporate IT sessions before OT SCADA.',
  },
  {
    id: 'ot_scada_l2',
    label: 'OT SCADA Supervisory (L2)',
    purdueTier: 'Level 2 HMI / Historian',
    itSubnet: '10.42.20.0/24',
    otSubnet: '172.20.42.0/24',
    boundaryDesc: 'Isolates supervisory HMI & historian clusters from IT engineering workstations.',
  },
  {
    id: 'corp_it_lan',
    label: 'Corporate IT Engineering LAN',
    purdueTier: 'Level 4 Enterprise',
    itSubnet: '10.42.0.0/16',
    otSubnet: '172.20.40.0/22',
    boundaryDesc: 'Prevents compromised IT workstations from scanning or pivoting toward adjacent OT VLANs.',
  },
  {
    id: 'substation_fieldbus_l1',
    label: 'Substation PLC / RTU Fieldbus (L1)',
    purdueTier: 'Level 1 Control Network',
    itSubnet: '10.42.35.0/24',
    otSubnet: '172.20.90.0/24',
    boundaryDesc: 'Enforces strict Modbus/DNP3/IEC-104 opcode filtering and blocks unbrokered write commands.',
  },
  {
    id: 'cloud_telemetry_broker',
    label: 'Cloud Telemetry & Historian Bridge',
    purdueTier: 'Level 3.5 → Cloud',
    itSubnet: '10.200.4.0/24',
    otSubnet: '172.20.48.0/24',
    boundaryDesc: 'Restricts OT historian replication to unidirectional SPIFFE/mTLS + ML-KEM-768 WireGuard tunnels.',
  },
];

const HIGH_VOLUME_HIT_THRESHOLD = 50_000;

const INITIAL_ZONE_MICROSEG_RULES: ZoneMicrosegRule[] = [
  {
    id: 'ZTM-01',
    zoneId: 'purdue_l35_dmz',
    name: 'Default-Deny Direct IT → OT Lateral Traversal (SMB / RDP / WinRM / SSH)',
    direction: 'IT_TO_OT',
    sourceSubnet: '10.42.10.0/24',
    destSubnet: '172.20.40.0/24',
    protocolPorts: 'TCP 445, 3389, 5985-5986, 135, 22',
    action: 'DENY_LATERAL',
    identityRequirement: 'Deny All (No Direct Bypass)',
    status: 'ENFORCING',
    mitreBlocked: 'T1021 / T0866',
    blockedAttempts24h: 72410,
  },
  {
    id: 'ZTM-02',
    zoneId: 'purdue_l35_dmz',
    name: 'OPC-UA & IEC-104 Brokered SPIFFE mTLS Conduit Only',
    direction: 'IT_TO_OT',
    sourceSubnet: '10.42.10.12/32',
    destSubnet: '172.20.40.5/32',
    protocolPorts: 'TCP 4840, 2404 (TLS 1.3 + ML-KEM-768)',
    action: 'ALLOW_BROKERED_MTLS',
    identityRequirement: 'SPIFFE SVID + TPM 2.0 Attested',
    status: 'ENFORCING',
    mitreBlocked: 'T0886',
    blockedAttempts24h: 18420,
  },
  {
    id: 'ZTM-03',
    zoneId: 'purdue_l35_dmz',
    name: 'Block Unsolicited OT → IT Reverse C2 & Exfiltration Egress',
    direction: 'OT_TO_IT',
    sourceSubnet: '172.20.40.0/24',
    destSubnet: '10.42.0.0/16',
    protocolPorts: 'ANY (TCP / UDP / ICMP)',
    action: 'DENY_LATERAL',
    identityRequirement: 'Zero Reverse Initiation',
    status: 'ENFORCING',
    mitreBlocked: 'T1041 / T0882',
    blockedAttempts24h: 37910,
  },
  {
    id: 'ZTM-04',
    zoneId: 'ot_scada_l2',
    name: 'Block IT Engineering Workstations from Direct HMI / PLC Access',
    direction: 'IT_TO_OT',
    sourceSubnet: '10.42.20.0/24',
    destSubnet: '172.20.42.0/24',
    protocolPorts: 'TCP 502, 44818, 20000, 3389',
    action: 'DENY_LATERAL',
    identityRequirement: 'Require L3.5 Bastion JIT',
    status: 'ENFORCING',
    mitreBlocked: 'T0855 / T1021',
    blockedAttempts24h: 54860,
  },
  {
    id: 'ZTM-05',
    zoneId: 'ot_scada_l2',
    name: 'Permit Attested Historian Mirror (Read-Only Pull)',
    direction: 'OT_TO_IT',
    sourceSubnet: '172.20.42.10/32',
    destSubnet: '10.42.20.8/32',
    protocolPorts: 'TCP 8443 (mTLS)',
    action: 'ALLOW_BROKERED_MTLS',
    identityRequirement: 'X.509 SVID TTL <= 15m',
    status: 'AUDIT_ONLY',
    mitreBlocked: 'T0882',
    blockedAttempts24h: 8410,
  },
  {
    id: 'ZTM-06',
    zoneId: 'corp_it_lan',
    name: 'Quarantine East-West IT Subnet Probing Toward Adjacent OT Ranges',
    direction: 'IT_TO_OT',
    sourceSubnet: '10.42.0.0/16',
    destSubnet: '172.20.40.0/22',
    protocolPorts: 'ANY (SYN Scan / ARP / NetBIOS)',
    action: 'ISOLATE_QUARANTINE',
    identityRequirement: 'Auto-Blacklist on 3 Hits / 10s',
    status: 'ENFORCING',
    mitreBlocked: 'T1046 / T0846',
    blockedAttempts24h: 84218,
  },
  {
    id: 'ZTM-07',
    zoneId: 'substation_fieldbus_l1',
    name: 'Drop Unauthorized Modbus/TCP & DNP3 Write Function Codes (FC 05/06/15/16)',
    direction: 'IT_TO_OT',
    sourceSubnet: '10.42.35.0/24',
    destSubnet: '172.20.90.0/24',
    protocolPorts: 'TCP 502, 20000 (DPI Write Guard)',
    action: 'DROP_WRITE_OPCODES',
    identityRequirement: 'Safety Interlock + Four-Eyes PAM',
    status: 'ENFORCING',
    mitreBlocked: 'T0855 / T0836',
    blockedAttempts24h: 29350,
  },
  {
    id: 'ZTM-08',
    zoneId: 'cloud_telemetry_broker',
    name: 'Restrict OT Telemetry Broker to Unidirectional PQC WireGuard Tunnel',
    direction: 'BIDIRECTIONAL',
    sourceSubnet: '172.20.48.0/24',
    destSubnet: '10.200.4.0/24',
    protocolPorts: 'UDP 51820 (ML-KEM-768) / Deny Plaintext',
    action: 'ALLOW_BROKERED_MTLS',
    identityRequirement: 'SPIFFE SVID + FIPS 203',
    status: 'ENFORCING',
    mitreBlocked: 'T1572 / T1040',
    blockedAttempts24h: 11280,
  },
  {
    id: 'ZTM-09',
    zoneId: 'corp_it_lan',
    name: 'Block IT Campus Wi-Fi & Guest VLAN Lateral SMB / WMI Movement',
    direction: 'IT_TO_OT',
    sourceSubnet: '10.42.80.0/22',
    destSubnet: '10.42.10.0/24',
    protocolPorts: 'TCP 445, 135, 139, 5985',
    action: 'DENY_LATERAL',
    identityRequirement: '802.1X EAP-TLS + Device Posture',
    status: 'ENFORCING',
    mitreBlocked: 'T1021.002 / T1047',
    blockedAttempts24h: 61474,
  },
  {
    id: 'ZTM-10',
    zoneId: 'corp_it_lan',
    name: 'Permit Attested IT Campus Workstations to Internal IAM / DNS Only',
    direction: 'BIDIRECTIONAL',
    sourceSubnet: '10.42.16.0/20',
    destSubnet: '10.42.1.0/24',
    protocolPorts: 'TCP 443, 636, 88 / UDP 53',
    action: 'ALLOW_BROKERED_MTLS',
    identityRequirement: 'SPIFFE SVID + Kerberos FAST',
    status: 'ENFORCING',
    mitreBlocked: 'T1558',
    blockedAttempts24h: 28940,
  },
];

function synthesizeFirewallMicrosegConfig(
  fw: FirewallNode,
  zone: SecurityZoneMeta,
  rules: ZoneMicrosegRule[]
): string {
  const activeRules = rules.filter((r) => r.status !== 'DISABLED');

  if (fw.type === 'openbsd_pf' || fw.type === 'opnsense') {
    const lines = [
      `# AegisCore Zero Trust IT/OT Microsegmentation Anchor — ${zone.label} (${fw.name})`,
      `it_net = "${zone.itSubnet}"`,
      `ot_net = "${zone.otSubnet}"`,
      `table <zt_lateral_violators> persist`,
      `block drop quick from <zt_lateral_violators> to any label "ZT-QUARANTINE"`,
    ];
    activeRules.forEach((r) => {
      const prefix = r.status === 'AUDIT_ONLY' ? '# [AUDIT_ONLY] ' : '';
      if (r.action === 'ALLOW_BROKERED_MTLS') {
        lines.push(
          `${prefix}pass in quick proto tcp from ${r.sourceSubnet} to ${r.destSubnet} port { 4840, 2404, 8443 } flags S/SA keep state label "${r.id}-MTLS"`
        );
      } else {
        lines.push(
          `${prefix}block drop in log quick from ${r.sourceSubnet} to ${r.destSubnet} label "${r.id}-${r.action}"`
        );
      }
    });
    lines.push(`block drop log quick from $it_net to $ot_net label "ZT-DEFAULT-DENY-IT-OT"`);
    lines.push(`block drop log quick from $ot_net to $it_net label "ZT-DEFAULT-DENY-OT-IT"`);
    return lines.join('\n');
  }

  if (fw.type === 'freebsd_ipfw') {
    const lines = [
      `# FreeBSD IPFW Zero Trust IT/OT Microsegmentation — ${zone.label} (${fw.name})`,
      `ipfw table zt_it_ot_block create type addr`,
    ];
    activeRules.forEach((r, idx) => {
      const ruleNum = 4100 + idx * 10;
      const verb = r.status === 'AUDIT_ONLY' ? 'count log' : r.action === 'ALLOW_BROKERED_MTLS' ? 'allow log' : 'deny log';
      lines.push(
        `ipfw add ${ruleNum} ${verb} ip from ${r.sourceSubnet} to ${r.destSubnet} // ${r.id}: ${r.name}`
      );
    });
    lines.push(`ipfw add 4990 deny log ip from ${zone.itSubnet} to ${zone.otSubnet} // Default-Deny IT->OT`);
    lines.push(`ipfw add 4995 deny log ip from ${zone.otSubnet} to ${zone.itSubnet} // Default-Deny OT->IT`);
    return lines.join('\n');
  }

  if (fw.type === 'linux_nftables' || fw.type === 'cilium_tetragon') {
    const lines = [
      `# Linux nftables / eBPF Zero Trust Microsegmentation — ${zone.label} (${fw.name})`,
      `table inet aegis_zt_microseg {`,
      `  chain it_ot_forward {`,
      `    type filter hook forward priority -10; policy drop;`,
    ];
    activeRules.forEach((r) => {
      const verdict =
        r.status === 'AUDIT_ONLY'
          ? 'log prefix "[ZT-AUDIT] " counter'
          : r.action === 'ALLOW_BROKERED_MTLS'
            ? 'ct state established,related,new counter accept'
            : 'log prefix "[ZT-DROP] " counter drop';
      lines.push(`    ip saddr ${r.sourceSubnet} ip daddr ${r.destSubnet} ${verdict} comment "${r.id}"`);
    });
    lines.push(`    ip saddr ${zone.itSubnet} ip daddr ${zone.otSubnet} log prefix "[ZT-DENY-IT-OT] " drop`);
    lines.push(`    ip saddr ${zone.otSubnet} ip daddr ${zone.itSubnet} log prefix "[ZT-DENY-OT-IT] " drop`);
    lines.push(`  }`);
    lines.push(`}`);
    return lines.join('\n');
  }

  // Commercial / NSX / Stormshield unified JSON/CLI snippet
  const lines = [
    `# Zero Trust IT/OT Microsegmentation Policy (${fw.type.toUpperCase()}) — ${zone.label}`,
    `set security-zone "${zone.id}" inter-zone-default-action deny-log`,
  ];
  activeRules.forEach((r) => {
    lines.push(
      `set microseg-policy "${r.id}" src "${r.sourceSubnet}" dst "${r.destSubnet}" svc "${r.protocolPorts}" action ${
        r.status === 'AUDIT_ONLY' ? 'log-audit' : r.action.toLowerCase()
      } identity "${r.identityRequirement}"`
    );
  });
  return lines.join('\n');
}

interface FirewallZoneMicrosegPanelProps {
  activeFw: FirewallNode;
  onSyncNode: (fwId: string) => void;
  onEmitCliOutput: (output: string) => void;
  onSummaryChange?: (fwId: string, summary: ZoneMicrosegSummary) => void;
  externalZoneFilter?: ZoneSubnetFilter;
  onExternalZoneFilterChange?: (zone: ZoneSubnetFilter) => void;
  onZoneCountsChange?: (counts: {
    total: number;
    IT_CAMPUS: number;
    DMZ: number;
    OT_SUBNETS: number;
  }) => void;
  externalDryRunOpen?: boolean;
  onExternalDryRunOpenChange?: (open: boolean) => void;
  quarantinedIps?: Set<string>;
  selectedTrendRuleId?: string | null;
  onSelectRuleForTrend?: (rule: { id: string; name: string; hitCount24h: number } | null) => void;
  externalSourceIpFilter?: string;
  onExternalSourceIpFilterChange?: (query: string) => void;
  trendWindow?: TrendWindow;
  showThresholdLine?: boolean;
  syncedCrosshairSlot?: number | null;
  onSyncedCrosshairSlotChange?: (slotIndex: number | null) => void;
  onQuarantineSourceIp?: (ip: string, ruleId: string, ruleName: string) => void;
  onReleaseQuarantinedIp?: (ip: string, ruleId: string) => void;
}

function resolveMatchingSourceIp(rule: ZoneMicrosegRule): string {
  let hash = 2166136261;
  const seed = `${rule.id}:${rule.sourceSubnet}`;
  for (let i = 0; i < seed.length; i += 1) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const host = (Math.abs(hash) % 210) + 24;
  const third = (Math.abs(hash >> 4) % 220) + 12;
  const clean = rule.sourceSubnet.trim().split('/')[0];
  const octets = clean.split('.');
  if (octets.length === 4 && octets.every((o) => /^\d+$/.test(o))) {
    const o2 = rule.sourceSubnet.endsWith('/16') ? String(third) : octets[2];
    return `${octets[0]}.${octets[1]}.${o2}.${host}`;
  }
  return `185.220.${100 + (Math.abs(hash) % 40)}.${host}`;
}

export const FirewallZoneMicrosegPanel: React.FC<FirewallZoneMicrosegPanelProps> = ({
  activeFw,
  onSyncNode,
  onEmitCliOutput,
  onSummaryChange,
  externalZoneFilter,
  onExternalZoneFilterChange,
  onZoneCountsChange,
  externalDryRunOpen,
  onExternalDryRunOpenChange,
  quarantinedIps,
  selectedTrendRuleId,
  onSelectRuleForTrend,
  externalSourceIpFilter = '',
  onExternalSourceIpFilterChange,
  trendWindow = '24h',
  showThresholdLine = true,
  syncedCrosshairSlot = null,
  onSyncedCrosshairSlotChange,
  onQuarantineSourceIp,
  onReleaseQuarantinedIp,
}) => {
  const [selectedZoneId, setSelectedZoneId] = useState<SecurityZoneId>('corp_it_lan');
  const [rules, setRules] = useState<ZoneMicrosegRule[]>(INITIAL_ZONE_MICROSEG_RULES);
  const [showAddForm, setShowAddForm] = useState(false);
  const [localDryRunOpen, setLocalDryRunOpen] = useState(false);
  const [dryRunMatchedRuleId, setDryRunMatchedRuleId] = useState<string | null>(null);
  const [targetedDryRunRule, setTargetedDryRunRule] = useState<DryRunEvaluableRule | null>(null);
  const [targetedDryRunTick, setTargetedDryRunTick] = useState(0);
  const showDryRunSim = externalDryRunOpen ?? localDryRunOpen;
  const setShowDryRunSim = (next: boolean) => {
    setLocalDryRunOpen(next);
    onExternalDryRunOpenChange?.(next);
    if (!next) {
      setDryRunMatchedRuleId(null);
      setTargetedDryRunRule(null);
    }
  };
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [lastEnforcedNotice, setLastEnforcedNotice] = useState<string | null>(null);
  const [localQuarantinedIps, setLocalQuarantinedIps] = useState<Set<string>>(() => new Set());
  const [releasedIps, setReleasedIps] = useState<Set<string>>(() => new Set());
  const [quarantineNotice, setQuarantineNotice] = useState<{
    ip: string;
    ruleId: string;
    action: 'quarantined' | 'released';
  } | null>(null);

  const effectiveQuarantinedIps = useMemo(() => {
    const merged = new Set<string>(localQuarantinedIps);
    quarantinedIps?.forEach((ip) => merged.add(ip));
    releasedIps.forEach((ip) => merged.delete(ip));
    return merged;
  }, [localQuarantinedIps, quarantinedIps, releasedIps]);

  const handleQuickQuarantineIp = (rule: ZoneMicrosegRule) => {
    const sourceIp = resolveMatchingSourceIp(rule);
    setReleasedIps((prev) => {
      if (!prev.has(sourceIp)) return prev;
      const next = new Set(prev);
      next.delete(sourceIp);
      return next;
    });
    setLocalQuarantinedIps((prev) => {
      const next = new Set(prev);
      next.add(sourceIp);
      return next;
    });
    setQuarantineNotice({ ip: sourceIp, ruleId: rule.id, action: 'quarantined' });
    if (onQuarantineSourceIp) {
      onQuarantineSourceIp(sourceIp, rule.id, rule.name);
    } else {
      onEmitCliOutput?.(
        `# Immediate Source IP Quarantine -> Global Deny List (${activeFw.name})\n` +
          `aegiscore-cli deny-list add --ip ${sourceIp} --rule ${rule.id} --scope global\n` +
          `[OK] ${sourceIp} quarantined globally from policy ${rule.id} (${rule.name})`
      );
      onSyncNode(activeFw.id);
    }
  };

  const handleReleaseQuarantineIp = (rule: ZoneMicrosegRule) => {
    const sourceIp = resolveMatchingSourceIp(rule);
    setLocalQuarantinedIps((prev) => {
      if (!prev.has(sourceIp)) return prev;
      const next = new Set(prev);
      next.delete(sourceIp);
      return next;
    });
    setReleasedIps((prev) => {
      const next = new Set(prev);
      next.add(sourceIp);
      return next;
    });
    setQuarantineNotice({ ip: sourceIp, ruleId: rule.id, action: 'released' });
    if (onReleaseQuarantinedIp) {
      onReleaseQuarantinedIp(sourceIp, rule.id);
    } else {
      onEmitCliOutput?.(
        `# Release Source IP from Global Deny List (${activeFw.name})\n` +
          `aegiscore-cli deny-list remove --ip ${sourceIp} --rule ${rule.id}\n` +
          `[OK] ${sourceIp} released from perimeter quarantine table`
      );
      onSyncNode(activeFw.id);
    }
  };

  // Add-rule form state
  const [newName, setNewName] = useState('');
  const [newDirection, setNewDirection] = useState<MicrosegDirection>('IT_TO_OT');
  const [newPorts, setNewPorts] = useState('TCP 445, 3389, 502');
  const [newAction, setNewAction] = useState<MicrosegAction>('DENY_LATERAL');

  // Sortable columns, Security Zone filter dropdown, & real-time Rule ID / Protocol filter
  type ZonePolicySortColumn = 'id' | 'action' | 'protocol' | 'hitCount';
  const [sortColumn, setSortColumn] = useState<ZonePolicySortColumn>('hitCount');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');
  const [policySearchQuery, setPolicySearchQuery] = useState('');
  const [localZoneSubnetFilter, setLocalZoneSubnetFilter] =
    useState<ZoneSubnetFilter>('IT_CAMPUS');
  const zoneSubnetFilter: ZoneSubnetFilter = externalZoneFilter ?? localZoneSubnetFilter;
  const setZoneSubnetFilter = (next: ZoneSubnetFilter) => {
    setLocalZoneSubnetFilter(next);
    onExternalZoneFilterChange?.(next);
  };
  const [exportedCsv, setExportedCsv] = useState(false);

  useEffect(() => {
    if (!externalZoneFilter || externalZoneFilter === 'ALL') return;
    if (externalZoneFilter === 'IT_CAMPUS') setSelectedZoneId('corp_it_lan');
    else if (externalZoneFilter === 'DMZ') setSelectedZoneId('purdue_l35_dmz');
    else if (externalZoneFilter === 'OT_SUBNETS') setSelectedZoneId('ot_scada_l2');
  }, [externalZoneFilter]);

  const handleSortColumn = (column: ZonePolicySortColumn) => {
    if (sortColumn === column) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortColumn(column);
      setSortDirection(column === 'hitCount' ? 'desc' : 'asc');
    }
  };

  const activeZone = useMemo(
    () => SECURITY_ZONES.find((z) => z.id === selectedZoneId) ?? SECURITY_ZONES[0],
    [selectedZoneId]
  );

  const zoneRules = useMemo(
    () => rules.filter((r) => r.zoneId === selectedZoneId),
    [rules, selectedZoneId]
  );

  const scopeFilteredRules = useMemo(() => {
    if (zoneSubnetFilter === 'ALL') return rules;
    return rules.filter((r) => getZoneSubnetCategory(r.zoneId) === zoneSubnetFilter);
  }, [rules, zoneSubnetFilter]);

  const sortedZoneRules = useMemo(() => {
    const query = policySearchQuery.trim().toLowerCase();
    const srcIpFilter = externalSourceIpFilter.trim();

    const filtered = scopeFilteredRules.filter((r) => {
      if (srcIpFilter) {
        const matchedIp = resolveMatchingSourceIp(r);
        if (!matchesSourceIpOrCidrFilter(srcIpFilter, matchedIp, r.sourceSubnet)) {
          return false;
        }
      }
      if (!query) return true;
      return (
        r.id.toLowerCase().includes(query) ||
        r.protocolPorts.toLowerCase().includes(query) ||
        r.name.toLowerCase().includes(query) ||
        r.sourceSubnet.toLowerCase().includes(query) ||
        resolveMatchingSourceIp(r).toLowerCase().includes(query)
      );
    });

    const mult = sortDirection === 'asc' ? 1 : -1;
    return [...filtered].sort((a, b) => {
      switch (sortColumn) {
        case 'id':
          return a.id.localeCompare(b.id, undefined, { numeric: true }) * mult;
        case 'action':
          return a.action.localeCompare(b.action) * mult;
        case 'protocol':
          return a.protocolPorts.localeCompare(b.protocolPorts) * mult;
        case 'hitCount':
        default:
          return (a.blockedAttempts24h - b.blockedAttempts24h) * mult;
      }
    });
  }, [scopeFilteredRules, policySearchQuery, externalSourceIpFilter, sortColumn, sortDirection]);

  const zoneBucketCounts = useMemo(() => {
    const counts = { IT_CAMPUS: 0, DMZ: 0, OT_SUBNETS: 0 };
    rules.forEach((r) => {
      counts[getZoneSubnetCategory(r.zoneId)] += 1;
    });
    return counts;
  }, [rules]);

  useEffect(() => {
    onZoneCountsChange?.({
      total: rules.length,
      IT_CAMPUS: zoneBucketCounts.IT_CAMPUS,
      DMZ: zoneBucketCounts.DMZ,
      OT_SUBNETS: zoneBucketCounts.OT_SUBNETS,
    });
  }, [rules.length, zoneBucketCounts, onZoneCountsChange]);

  const maxVisibleHits = useMemo(
    () => Math.max(1, ...sortedZoneRules.map((r) => r.blockedAttempts24h)),
    [sortedZoneRules]
  );

  const dryRunEvaluableRules = useMemo<DryRunEvaluableRule[]>(
    () =>
      rules.map((r) => ({
        id: r.id,
        name: r.name,
        sourceSubnet: r.sourceSubnet,
        destSubnet: r.destSubnet,
        protocolPorts: r.protocolPorts,
        action: r.action,
        status: r.status,
        identityRequirement: r.identityRequirement,
        mitreBlocked: r.mitreBlocked,
        zoneLabel: ZONE_SUBNET_LABELS[getZoneSubnetCategory(r.zoneId)],
      })),
    [rules]
  );

  const handleExportPoliciesCsv = () => {
    const escapeCsvCell = (val: string | number): string => {
      const raw = String(val);
      const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return /[",\n\r]/.test(neutralized)
        ? `"${neutralized.replace(/"/g, '""')}"`
        : neutralized;
    };

    const headers = [
      'Rule ID',
      'Policy Name',
      'Firewall Node',
      'Security Zone',
      'Source Subnet',
      'Destination Subnet',
      'Action',
      'Protocol',
      'Hit Count (24h)',
      'Policy State',
      'Identity Requirement',
      'MITRE Blocked',
    ];

    const rows = sortedZoneRules.map((rule) => {
      const ruleZoneMeta = SECURITY_ZONES.find((z) => z.id === rule.zoneId);
      const zoneBucket = ZONE_SUBNET_LABELS[getZoneSubnetCategory(rule.zoneId)];
      return [
        rule.id,
        rule.name,
        activeFw.name,
        `${zoneBucket} (${ruleZoneMeta?.label ?? rule.zoneId})`,
        rule.sourceSubnet,
        rule.destSubnet,
        rule.action,
        rule.protocolPorts,
        rule.blockedAttempts24h,
        rule.status,
        rule.identityRequirement,
        rule.mitreBlocked,
      ];
    });

    const csvContent = [
      headers.map(escapeCsvCell).join(','),
      ...rows.map((row) => row.map(escapeCsvCell).join(',')),
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const safeNode = activeFw.name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    link.href = url;
    link.download = `firewall-active-policies-${safeNode}-${zoneSubnetFilter.toLowerCase()}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportedCsv(true);
    setTimeout(() => setExportedCsv(false), 2000);
  };

  const enforcingCount = useMemo(
    () => zoneRules.filter((r) => r.status === 'ENFORCING').length,
    [zoneRules]
  );

  const isStrictLocked = zoneRules.length > 0 && enforcingCount === zoneRules.length;

  const synthesizedConfig = useMemo(
    () => synthesizeFirewallMicrosegConfig(activeFw, activeZone, zoneRules),
    [activeFw, activeZone, zoneRules]
  );

  const emitSummary = (nextRules: ZoneMicrosegRule[], zoneId: SecurityZoneId) => {
    const zMeta = SECURITY_ZONES.find((z) => z.id === zoneId) ?? SECURITY_ZONES[0];
    const zRules = nextRules.filter((r) => r.zoneId === zoneId);
    const enf = zRules.filter((r) => r.status === 'ENFORCING').length;
    onSummaryChange?.(activeFw.id, {
      zoneId,
      zoneLabel: zMeta.label,
      enforcingCount: enf,
      totalCount: zRules.length,
      isStrictLocked: zRules.length > 0 && enf === zRules.length,
    });
  };

  const handleCycleRuleStatus = (ruleId: string) => {
    const order: MicrosegRuleStatus[] = ['ENFORCING', 'AUDIT_ONLY', 'DISABLED'];
    const next = rules.map((r) => {
      if (r.id !== ruleId) return r;
      const nextStatus = order[(order.indexOf(r.status) + 1) % order.length];
      return { ...r, status: nextStatus };
    });
    setRules(next);
    emitSummary(next, selectedZoneId);
    onSyncNode(activeFw.id);
  };

  const handleDeleteRule = (ruleId: string) => {
    const next = rules.filter((r) => r.id !== ruleId);
    setRules(next);
    emitSummary(next, selectedZoneId);
    onSyncNode(activeFw.id);
  };

  const handleEnforceZoneLockdown = () => {
    const utcStamp = new Date().toISOString().slice(11, 19) + 'Z';
    const next = rules.map((r) =>
      r.zoneId === selectedZoneId ? { ...r, status: 'ENFORCING' as MicrosegRuleStatus } : r
    );
    setRules(next);
    emitSummary(next, selectedZoneId);
    onSyncNode(activeFw.id);
    setLastEnforcedNotice(
      `Locked ${activeZone.label}: ${zoneRules.length} Zero Trust IT↔OT rules pushed to ${activeFw.name} at ${utcStamp}`
    );
    onEmitCliOutput(
      `[ZERO TRUST IT/OT MICROSEGMENTATION COMMIT · ${utcStamp}]\n` +
        `Node: ${activeFw.name} (${activeFw.ip} · ${activeFw.type})\n` +
        `Zone: ${activeZone.label} (${activeZone.itSubnet} <-> ${activeZone.otSubnet})\n` +
        `Status: STRICT DEFAULT-DENY ENFORCING (${zoneRules.length}/${zoneRules.length} rules active)\n\n` +
        synthesizedConfig
    );
  };

  const handleAddRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    const src = newDirection === 'OT_TO_IT' ? activeZone.otSubnet : activeZone.itSubnet;
    const dst = newDirection === 'OT_TO_IT' ? activeZone.itSubnet : activeZone.otSubnet;
    const maxNum = rules.reduce((max, r) => {
      const m = /^ZTM-(\d+)$/.exec(r.id);
      return m ? Math.max(max, Number(m[1])) : max;
    }, 0);
    const created: ZoneMicrosegRule = {
      id: `ZTM-${String(maxNum + 1).padStart(2, '0')}`,
      zoneId: selectedZoneId,
      name: newName.trim(),
      direction: newDirection,
      sourceSubnet: src,
      destSubnet: dst,
      protocolPorts: newPorts.trim() || 'ANY',
      action: newAction,
      identityRequirement:
        newAction === 'ALLOW_BROKERED_MTLS'
          ? 'SPIFFE SVID + TPM 2.0 Attested'
          : 'Zero Trust Default-Deny',
      status: 'ENFORCING',
      mitreBlocked: 'T1021 / T0886',
      blockedAttempts24h: 0,
    };
    const next = [created, ...rules];
    setRules(next);
    emitSummary(next, selectedZoneId);
    const createdBucket = getZoneSubnetCategory(selectedZoneId);
    if (zoneSubnetFilter !== 'ALL' && zoneSubnetFilter !== createdBucket) {
      setZoneSubnetFilter(createdBucket);
    }
    setNewName('');
    setShowAddForm(false);
    onSyncNode(activeFw.id);
  };

  const handleCopySnippet = () => {
    navigator.clipboard?.writeText(synthesizedConfig).catch(() => {});
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 1800);
  };

  return (
    <div
      id="fw-microseg-policy-table"
      className="bg-slate-950/75 border border-cyan-500/35 rounded-xl p-4 space-y-4 scroll-mt-6"
    >
      {/* Header + Zone Status Indicator */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            <h3 className="text-xs font-bold uppercase tracking-wide text-slate-100">
              Zero Trust IT ↔ OT Microsegmentation Rules
            </h3>
            <span
              key={`zone-status-${selectedZoneId}-${isStrictLocked ? 'locked' : 'partial'}`}
              className={`fw-policy-status-indicator inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold whitespace-nowrap ${
                isStrictLocked
                  ? 'fw-policy-status-locked bg-cyan-950/80 text-cyan-200 border-cyan-500/60'
                  : 'fw-policy-status-drift bg-amber-950/70 text-amber-200 border-amber-500/60'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full fw-policy-status-dot ${
                  isStrictLocked ? 'bg-cyan-300' : 'bg-amber-300'
                }`}
              />
              <span>
                {isStrictLocked
                  ? `IT/OT LOCKED (${enforcingCount}/${zoneRules.length})`
                  : `PARTIAL GUARD (${enforcingCount}/${zoneRules.length})`}
              </span>
            </span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            Restrict east-west lateral movement between adjacent IT and OT subnets for the selected security zone on{' '}
            <span className="font-mono text-slate-200">{activeFw.name}</span>.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <button
            type="button"
            onClick={() => setShowDryRunSim(!showDryRunSim)}
            className={`px-2.5 py-1.5 text-[11px] font-mono font-semibold rounded-lg border inline-flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
              showDryRunSim
                ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/80 shadow-sm'
                : 'bg-slate-900 hover:bg-slate-800 text-cyan-300 border-cyan-700/70 hover:border-cyan-400/80'
            }`}
            title="Test policy rule evaluation against sample packet payloads before production commit"
          >
            <FlaskConical className="w-3.5 h-3.5 text-cyan-400" />
            <span>{showDryRunSim ? 'Hide Dry-Run' : 'Pre-Flight Dry-Run'}</span>
          </button>
          <button
            type="button"
            onClick={() => setShowAddForm((prev) => !prev)}
            className="px-2.5 py-1.5 text-[11px] font-semibold text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Add Zone Rule</span>
          </button>
          <button
            type="button"
            onClick={handleEnforceZoneLockdown}
            className="px-3 py-1.5 text-[11px] font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Enforce IT/OT Lockdown</span>
          </button>
        </div>
      </div>

      {/* Security Zone Selector + Adjacent IT/OT Subnet Boundary */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-stretch">
        <div className="md:col-span-5 space-y-1">
          <label
            htmlFor={`zone-select-${activeFw.id}`}
            className="text-[10px] font-mono font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5"
          >
            <Sliders className="w-3 h-3 text-cyan-400" />
            Selected Security Zone
          </label>
          <select
            id={`zone-select-${activeFw.id}`}
            value={selectedZoneId}
            onChange={(e) => {
              const nextZone = e.target.value as SecurityZoneId;
              setSelectedZoneId(nextZone);
              setZoneSubnetFilter(getZoneSubnetCategory(nextZone));
              emitSummary(rules, nextZone);
            }}
            className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
          >
            {SECURITY_ZONES.map((z) => (
              <option key={z.id} value={z.id}>
                {z.label} ({z.purdueTier})
              </option>
            ))}
          </select>
        </div>

        <div className="md:col-span-7 bg-slate-900/90 border border-slate-800 rounded-lg p-2.5 flex flex-col justify-between gap-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] uppercase text-sky-300 font-bold">IT Subnet</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-950 border border-sky-800/70 text-sky-200 tabular-nums">
                {activeZone.itSubnet}
              </span>
            </div>
            <ArrowRightLeft className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            <div className="flex items-center gap-1.5">
              <span className="text-[10px] uppercase text-amber-300 font-bold">OT Subnet</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-950 border border-amber-800/70 text-amber-200 tabular-nums">
                {activeZone.otSubnet}
              </span>
            </div>
          </div>
          <div className="text-[11px] text-slate-400">{activeZone.boundaryDesc}</div>
        </div>
      </div>

      {lastEnforcedNotice && (
        <div className="px-3 py-2 rounded-lg bg-emerald-950/60 border border-emerald-700/70 text-[11px] font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            {lastEnforcedNotice}
          </span>
          <button
            type="button"
            onClick={() => setLastEnforcedNotice(null)}
            className="text-emerald-300 hover:text-emerald-100 text-[10px] underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Inline Add Microsegmentation Rule Form */}
      {showAddForm && (
        <form
          onSubmit={handleAddRule}
          className="bg-slate-900 border border-cyan-800/70 rounded-lg p-3 space-y-3 text-xs"
        >
          <div className="font-semibold text-cyan-200 flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <span>New Zero Trust Rule for {activeZone.label}</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <input
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Rule description (e.g. Block IT->OT SSH & S7comm)"
              className="sm:col-span-2 bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
            />
            <select
              value={newDirection}
              onChange={(e) => setNewDirection(e.target.value as MicrosegDirection)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-400"
            >
              <option value="IT_TO_OT">Direction: IT → OT ({activeZone.itSubnet} → {activeZone.otSubnet})</option>
              <option value="OT_TO_IT">Direction: OT → IT ({activeZone.otSubnet} → {activeZone.itSubnet})</option>
              <option value="BIDIRECTIONAL">Direction: Bidirectional IT ↔ OT</option>
            </select>
            <select
              value={newAction}
              onChange={(e) => setNewAction(e.target.value as MicrosegAction)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-400"
            >
              <option value="DENY_LATERAL">Action: DENY_LATERAL (Default-Deny Drop)</option>
              <option value="DROP_WRITE_OPCODES">Action: DROP_WRITE_OPCODES (ICS DPI Guard)</option>
              <option value="ALLOW_BROKERED_MTLS">Action: ALLOW_BROKERED_MTLS (SPIFFE/PQC)</option>
              <option value="ISOLATE_QUARANTINE">Action: ISOLATE_QUARANTINE (Auto-Blacklist)</option>
            </select>
            <input
              type="text"
              value={newPorts}
              onChange={(e) => setNewPorts(e.target.value)}
              placeholder="Protocol & ports (e.g. TCP 102, 502, 445)"
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
            />
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="px-2.5 py-1.5 text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold text-xs cursor-pointer"
              >
                Add &amp; Enforce
              </button>
            </div>
          </div>
        </form>
      )}

      {/* Interactive Pre-Flight Dry-Run Policy Simulator */}
      {showDryRunSim && (
        <FirewallDryRunSimulator
          activeFw={activeFw}
          rules={dryRunEvaluableRules}
          targetedRule={targetedDryRunRule}
          targetedRuleTick={targetedDryRunTick}
          onClose={() => setShowDryRunSim(false)}
          onMatchedRuleChange={(matchedId) => {
            setDryRunMatchedRuleId(matchedId);
            if (matchedId && zoneSubnetFilter !== 'ALL') {
              const matchedRule = rules.find((r) => r.id === matchedId);
              if (matchedRule && getZoneSubnetCategory(matchedRule.zoneId) !== zoneSubnetFilter) {
                setZoneSubnetFilter('ALL');
              }
            }
          }}
          onEmitCliOutput={onEmitCliOutput}
          onReadyToCommit={handleEnforceZoneLockdown}
          commitButtonLabel="Commit IT/OT Lockdown"
        />
      )}

      {/* Real-Time Rule ID / Protocol Filter, Security Zone Dropdown & CSV Export Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
        <div className="flex flex-col sm:flex-row sm:items-center gap-2 flex-1 min-w-0">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={policySearchQuery}
              onChange={(e) => setPolicySearchQuery(e.target.value)}
              aria-label="Filter active firewall policies by Rule ID or Protocol"
              placeholder="Filter policies by Rule ID or Protocol (e.g. ZTM-01, TCP, 502)..."
              className="w-full bg-slate-900 border border-slate-700/90 rounded-lg pl-8 pr-8 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-400 focus:outline-none focus:border-cyan-400 transition-colors"
            />
            {policySearchQuery && (
              <button
                type="button"
                onClick={() => setPolicySearchQuery('')}
                aria-label="Clear policy filter"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-100 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <SecurityZoneFilterDropdown
            id={`fw-microseg-zone-filter-${activeFw.id}`}
            value={zoneSubnetFilter}
            onChange={(nextFilter) => {
              setZoneSubnetFilter(nextFilter);
              if (nextFilter === 'IT_CAMPUS') setSelectedZoneId('corp_it_lan');
              else if (nextFilter === 'DMZ') setSelectedZoneId('purdue_l35_dmz');
              else if (nextFilter === 'OT_SUBNETS') setSelectedZoneId('ot_scada_l2');
            }}
            counts={{
              total: rules.length,
              IT_CAMPUS: zoneBucketCounts.IT_CAMPUS,
              DMZ: zoneBucketCounts.DMZ,
              OT_SUBNETS: zoneBucketCounts.OT_SUBNETS,
            }}
            align="left"
          />
        </div>

        <div className="flex items-center justify-between md:justify-end gap-2 shrink-0">
          <span className="text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap">
            {sortedZoneRules.length}/{rules.length} policies
          </span>
          <span
            className="px-2 py-1.5 rounded-lg bg-rose-950/60 border border-rose-500/60 text-[11px] font-mono font-semibold text-rose-200 inline-flex items-center gap-1.5 whitespace-nowrap tabular-nums"
            title="Active IP indicators enforced in the Global Deny List"
          >
            <ShieldBan className="w-3.5 h-3.5 text-rose-400" />
            <span>Deny List: {effectiveQuarantinedIps.size}</span>
          </span>
          <button
            type="button"
            onClick={handleExportPoliciesCsv}
            disabled={sortedZoneRules.length === 0}
            className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-50 border border-slate-700 hover:border-cyan-500/70 text-[11px] font-mono font-semibold text-cyan-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
            title="Export active firewall policy table rows to CSV"
          >
            {exportedCsv ? (
              <Check className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Download className="w-3.5 h-3.5 text-cyan-400" />
            )}
            <span>{exportedCsv ? 'Exported CSV' : 'Export CSV'}</span>
          </button>
        </div>
      </div>

      {/* Immediate Global Deny List Quarantine Confirmation Banner */}
      {quarantineNotice && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg border text-[11px] font-mono ${
            quarantineNotice.action === 'released'
              ? 'bg-emerald-950/55 border-emerald-500/70 text-emerald-100'
              : 'bg-rose-950/60 border-rose-500/70 text-rose-100'
          }`}
        >
          <div className="flex items-center gap-2">
            {quarantineNotice.action === 'released' ? (
              <RotateCcw className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            ) : (
              <ShieldBan className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            )}
            <span>
              {quarantineNotice.action === 'released' ? (
                <>
                  Released <strong className="text-white">{quarantineNotice.ip}</strong> from policy{' '}
                  <strong className="text-emerald-200">{quarantineNotice.ruleId}</strong> quarantine &amp; synced perimeter tables.
                </>
              ) : (
                <>
                  Quarantined <strong className="text-white">{quarantineNotice.ip}</strong> from active policy{' '}
                  <strong className="text-rose-200">{quarantineNotice.ruleId}</strong> into the{' '}
                  <strong className="text-emerald-300">Global Deny List</strong> &amp; synced perimeter tables.
                </>
              )}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setQuarantineNotice(null)}
            className="text-slate-200 hover:text-white p-0.5 rounded cursor-pointer"
            aria-label="Dismiss quarantine confirmation"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Sortable Active Policy Table (Rule ID, Action, Protocol, Hit Count) */}
      <div className="overflow-x-auto rounded-lg bg-slate-900/95 border border-slate-800 px-2 py-1.5">
        <table className="fw-policy-table-elevated w-full text-left text-xs font-mono">
          <thead>
            <tr className="border-b border-slate-800 text-[10.5px] uppercase tracking-wider text-slate-300">
              <th
                scope="col"
                aria-sort={
                  sortColumn === 'id'
                    ? sortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleSortColumn('id')}
                  className={`inline-flex items-center gap-1 font-semibold uppercase tracking-wider cursor-pointer transition-colors ${
                    sortColumn === 'id' ? 'text-cyan-300' : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Rule ID</span>
                  {sortColumn === 'id' ? (
                    sortDirection === 'asc' ? (
                      <ArrowUp className="w-3 h-3 text-cyan-400" />
                    ) : (
                      <ArrowDown className="w-3 h-3 text-cyan-400" />
                    )
                  ) : (
                    <ArrowUpDown className="w-3 h-3 text-slate-500" />
                  )}
                </button>
              </th>
              <th
                scope="col"
                aria-sort={
                  sortColumn === 'action'
                    ? sortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleSortColumn('action')}
                  className={`inline-flex items-center gap-1 font-semibold uppercase tracking-wider cursor-pointer transition-colors ${
                    sortColumn === 'action' ? 'text-cyan-300' : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Action</span>
                  {sortColumn === 'action' ? (
                    sortDirection === 'asc' ? (
                      <ArrowUp className="w-3 h-3 text-cyan-400" />
                    ) : (
                      <ArrowDown className="w-3 h-3 text-cyan-400" />
                    )
                  ) : (
                    <ArrowUpDown className="w-3 h-3 text-slate-500" />
                  )}
                </button>
              </th>
              <th
                scope="col"
                aria-sort={
                  sortColumn === 'protocol'
                    ? sortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleSortColumn('protocol')}
                  className={`inline-flex items-center gap-1 font-semibold uppercase tracking-wider cursor-pointer transition-colors ${
                    sortColumn === 'protocol' ? 'text-cyan-300' : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Protocol</span>
                  {sortColumn === 'protocol' ? (
                    sortDirection === 'asc' ? (
                      <ArrowUp className="w-3 h-3 text-cyan-400" />
                    ) : (
                      <ArrowDown className="w-3 h-3 text-cyan-400" />
                    )
                  ) : (
                    <ArrowUpDown className="w-3 h-3 text-slate-500" />
                  )}
                </button>
              </th>
              <th
                scope="col"
                aria-sort={
                  sortColumn === 'hitCount'
                    ? sortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 text-right whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleSortColumn('hitCount')}
                  className={`inline-flex items-center justify-end gap-1 font-semibold uppercase tracking-wider cursor-pointer transition-colors ml-auto ${
                    sortColumn === 'hitCount' ? 'text-cyan-300' : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Hit Count</span>
                  {sortColumn === 'hitCount' ? (
                    sortDirection === 'asc' ? (
                      <ArrowUp className="w-3 h-3 text-cyan-400" />
                    ) : (
                      <ArrowDown className="w-3 h-3 text-cyan-400" />
                    )
                  ) : (
                    <ArrowUpDown className="w-3 h-3 text-slate-500" />
                  )}
                </button>
              </th>
              <th
                scope="col"
                className="py-2.5 px-3 text-right whitespace-nowrap sticky right-0 z-10 bg-slate-950/95 border-l border-slate-800/90"
              >
                Quick Quarantine &amp; State
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {sortedZoneRules.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-6 px-4 text-center text-xs text-slate-400 font-sans">
                  <span>
                    No active policies match your current security zone
                    {externalSourceIpFilter.trim()
                      ? `, source IP/CIDR (${externalSourceIpFilter.trim()})`
                      : ''}
                    , or Rule ID / Protocol filter.
                  </span>{' '}
                  <button
                    type="button"
                    onClick={() => {
                      setPolicySearchQuery('');
                      setZoneSubnetFilter('ALL');
                      onExternalSourceIpFilterChange?.('');
                    }}
                    className="text-cyan-300 hover:text-cyan-200 font-semibold underline cursor-pointer ml-1"
                  >
                    Reset filters
                  </button>
                </td>
              </tr>
            ) : (
              sortedZoneRules.map((rule) => {
                const zoneCat = getZoneSubnetCategory(rule.zoneId);
                const hitRatio = rule.blockedAttempts24h / maxVisibleHits;
                const hitPct = Math.max(8, Math.min(100, Math.round(hitRatio * 100)));
                const isSurgeOver50k = rule.blockedAttempts24h > HIGH_VOLUME_HIT_THRESHOLD;
                const isHeavyMatch =
                  isSurgeOver50k || (hitRatio >= 0.65 && rule.blockedAttempts24h > 0);
                const isWarmMatch = !isHeavyMatch && hitRatio >= 0.3 && rule.blockedAttempts24h > 0;

                const isDryRunMatch = dryRunMatchedRuleId === rule.id;
                const isTrendFocused = selectedTrendRuleId === rule.id;
                const matchedSourceIp = resolveMatchingSourceIp(rule);
                const isIpQuarantined = effectiveQuarantinedIps.has(matchedSourceIp);

                return (
                <tr
                  key={rule.id}
                  onClick={() => {
                    if (rule.status !== 'DISABLED' && onSelectRuleForTrend) {
                      onSelectRuleForTrend(
                        isTrendFocused
                          ? null
                          : {
                              id: rule.id,
                              name: rule.name,
                              hitCount24h: rule.blockedAttempts24h,
                            }
                      );
                    }
                  }}
                  className={`${
                    rule.status === 'DISABLED'
                      ? 'opacity-60 hover:bg-slate-950/60 transition-colors'
                      : `fw-policy-row-interactive ${onSelectRuleForTrend ? 'cursor-pointer' : ''} ${
                          rule.action === 'ALLOW_BROKERED_MTLS'
                            ? 'fw-policy-row-allow'
                            : rule.status === 'AUDIT_ONLY'
                              ? 'fw-policy-row-audit'
                              : ''
                        } ${
                          isDryRunMatch
                            ? 'fw-policy-row-dryrun-match'
                            : isTrendFocused
                              ? 'bg-cyan-950/35 ring-1 ring-inset ring-cyan-400/60'
                              : isSurgeOver50k
                                ? 'fw-rule-row-surge'
                                : rule.status === 'AUDIT_ONLY'
                                  ? 'bg-amber-950/10'
                                  : ''
                        }`
                  }`}
                >
                  <td className="py-2.5 px-3 align-top">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="fw-policy-row-id font-bold text-cyan-300 whitespace-nowrap">
                        {rule.id}
                      </span>
                      {isDryRunMatch && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-cyan-400/80 bg-cyan-950/90 text-cyan-200 text-[9px] font-bold uppercase whitespace-nowrap">
                          <FlaskConical className="w-2.5 h-2.5 text-cyan-300" />
                          <span>Dry-Run Match</span>
                        </span>
                      )}
                      <span
                        className={`px-1.5 py-0.5 rounded border text-[9.5px] font-bold uppercase whitespace-nowrap ${
                          zoneCat === 'IT_CAMPUS'
                            ? 'bg-sky-950/70 text-sky-200 border-sky-700/70'
                            : zoneCat === 'DMZ'
                              ? 'bg-purple-950/70 text-purple-200 border-purple-700/70'
                              : 'bg-amber-950/70 text-amber-200 border-amber-700/70'
                        }`}
                      >
                        {ZONE_SUBNET_LABELS[zoneCat]}
                      </span>
                      {isSurgeOver50k && (
                        <span
                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-rose-500/80 bg-rose-950/85 text-rose-200 text-[9px] font-bold uppercase whitespace-nowrap"
                          title="High-volume rule exceeding 50,000 matches in 24h"
                        >
                          <span className="w-1.5 h-1.5 rounded-full bg-rose-400 fw-surge-dot-pulse" />
                          <span>&gt;50K Surge</span>
                        </span>
                      )}
                      <span className="text-[10px] text-slate-400 whitespace-nowrap">
                        {rule.sourceSubnet} → {rule.destSubnet}
                      </span>
                    </div>
                    <div className="font-sans text-[11px] font-medium text-slate-100 mt-0.5 leading-snug">
                      {rule.name}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                      <span className="text-slate-400">Matched Src IP:</span>
                      <span
                        className={`px-1.5 py-0.5 rounded border font-semibold tabular-nums ${
                          isIpQuarantined
                            ? 'bg-emerald-950/80 border-emerald-500/75 text-emerald-200'
                            : 'bg-slate-950 border-slate-700/90 text-amber-300'
                        }`}
                      >
                        {matchedSourceIp}
                      </span>
                      {rule.status !== 'DISABLED' &&
                        (isIpQuarantined ? (
                          <span className="inline-flex items-center gap-1.5">
                            <span
                              data-testid={`fw-zone-inline-quarantined-${rule.id}`}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-950/90 border border-emerald-500/80 text-emerald-200 text-[10px] font-bold uppercase whitespace-nowrap"
                            >
                              <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                              <span>Banned · Global Deny List</span>
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleReleaseQuarantineIp(rule);
                              }}
                              title={`Release banned source IP ${matchedSourceIp} from Global Deny List`}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-600 hover:border-amber-400/70 text-[9.5px] font-semibold text-slate-300 hover:text-amber-200 transition-colors cursor-pointer"
                            >
                              <RotateCcw className="w-2.5 h-2.5" />
                              <span>Unban</span>
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            data-testid={`fw-zone-inline-quarantine-${rule.id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleQuickQuarantineIp(rule);
                            }}
                            aria-label={`Quarantine and immediately ban matching source IP ${matchedSourceIp} from policy ${rule.id}`}
                            title={`Immediately ban matching traffic from ${matchedSourceIp} and add to Global Deny List`}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-rose-600 hover:bg-rose-500 border border-rose-400 text-white text-[10px] font-bold shadow-[0_0_12px_rgba(244,63,94,0.42)] transition-all whitespace-nowrap cursor-pointer"
                          >
                            <ShieldBan className="w-3 h-3 shrink-0" />
                            <span>Quarantine &amp; Ban {matchedSourceIp}</span>
                          </button>
                        ))}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 align-top whitespace-nowrap">
                    <span
                      className={`font-semibold text-[11px] ${
                        rule.action === 'ALLOW_BROKERED_MTLS'
                          ? 'text-emerald-300'
                          : rule.action === 'DROP_WRITE_OPCODES'
                            ? 'text-amber-300'
                            : 'text-rose-300'
                      }`}
                    >
                      {rule.action.replace(/_/g, ' ')}
                    </span>
                    <div className="text-[10px] text-slate-400 font-sans mt-0.5">
                      {rule.identityRequirement}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 align-top">
                    <span className="text-sky-300 font-semibold text-[11px]">
                      {rule.protocolPorts}
                    </span>
                    <div className="text-[10px] text-slate-400 mt-0.5">
                      MITRE {rule.mitreBlocked}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 align-top text-right whitespace-nowrap tabular-nums">
                    <div
                      className={`fw-hit-meter inline-block text-right ${
                        isSurgeOver50k
                          ? 'fw-hit-meter-surge'
                          : isHeavyMatch
                            ? 'fw-hit-meter-hot'
                            : isWarmMatch
                              ? 'fw-hit-meter-warm'
                              : ''
                      }`}
                      title={
                        isSurgeOver50k
                          ? `Exceeds 50,000 matches (${rule.blockedAttempts24h.toLocaleString()} hits · ${hitPct}% of peak)`
                          : `Relative match intensity: ${hitPct}% of peak zone rule`
                      }
                    >
                      <div
                        className={`fw-hit-bar-fill fw-hit-bar-shimmer ${
                          isSurgeOver50k
                            ? 'fw-hit-bar-surge'
                            : isHeavyMatch
                              ? 'fw-hit-bar-hot'
                              : isWarmMatch
                                ? 'fw-hit-bar-warm'
                                : 'fw-hit-bar-cool'
                        }`}
                        style={{ width: `${hitPct}%` }}
                        aria-hidden="true"
                      />
                      <div className="relative z-10 flex items-baseline justify-between gap-2">
                        <span
                          className={`text-[9.5px] font-bold uppercase inline-flex items-center gap-1 ${
                            isSurgeOver50k
                              ? 'text-amber-200'
                              : isHeavyMatch
                                ? 'text-rose-200'
                                : isWarmMatch
                                  ? 'text-amber-200'
                                  : 'text-cyan-300'
                          }`}
                        >
                          {isSurgeOver50k && (
                            <span className="w-1.5 h-1.5 rounded-full bg-amber-300 fw-surge-dot-pulse" />
                          )}
                          <span>{isSurgeOver50k ? '>50K' : `${hitPct}%`}</span>
                        </span>
                        <span
                          className={`font-bold text-xs ${
                            isSurgeOver50k
                              ? 'text-amber-50'
                              : isHeavyMatch
                                ? 'text-rose-50'
                                : 'text-slate-100'
                          }`}
                        >
                          {rule.blockedAttempts24h.toLocaleString()}
                        </span>
                      </div>
                      <div className="relative z-10 text-[9.5px] text-slate-300 text-right">
                        {isSurgeOver50k ? '>50k surge · ' : isHeavyMatch ? 'heavy match · ' : ''}hits / 24h
                      </div>
                      <div className="fw-hit-progress-track" aria-hidden="true">
                        <div
                          className={`fw-hit-progress-bar ${
                            isSurgeOver50k
                              ? 'fw-hit-progress-bar-surge'
                              : isHeavyMatch
                                ? 'fw-hit-progress-bar-hot'
                                : isWarmMatch
                                  ? 'fw-hit-progress-bar-warm'
                                  : 'fw-hit-progress-bar-cool'
                          }`}
                          style={{ width: `${hitPct}%` }}
                        />
                      </div>
                    </div>
                    {rule.status !== 'DISABLED' && (
                      <div className="mt-1.5 flex justify-end">
                        <FirewallPolicyRowMiniTrendD3
                          seedKey={`${activeFw.id}:${rule.id}`}
                          totalHits24h={Math.max(1200, rule.blockedAttempts24h)}
                          ruleId={rule.id}
                          windowMode={trendWindow}
                          showThresholdLine={showThresholdLine}
                          syncedSlotIndex={syncedCrosshairSlot}
                          onSyncSlotChange={onSyncedCrosshairSlotChange}
                          isSelected={isTrendFocused}
                          onFocusTrend={
                            onSelectRuleForTrend
                              ? () =>
                                  onSelectRuleForTrend({
                                    id: rule.id,
                                    name: rule.name,
                                    hitCount24h: rule.blockedAttempts24h,
                                  })
                              : undefined
                          }
                        />
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-3 align-top text-right whitespace-nowrap sticky right-0 z-10 bg-slate-950/95 backdrop-blur-sm border-l border-slate-800/80">
                    <div className="flex flex-col items-end gap-1.5">
                      {rule.status !== 'DISABLED' ? (
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            data-action="quarantine-source-ip"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleQuickQuarantineIp(rule);
                            }}
                            disabled={isIpQuarantined}
                            aria-label={
                              isIpQuarantined
                                ? `Source IP ${matchedSourceIp} quarantined in Global Deny List for policy ${rule.id}`
                                : `Quarantine source IP ${matchedSourceIp} into Global Deny List for policy ${rule.id}`
                            }
                            title={
                              isIpQuarantined
                                ? `${matchedSourceIp} is quarantined in the Global Deny List`
                                : `Immediately quarantine matching source IP ${matchedSourceIp} into the Global Deny List`
                            }
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[10.5px] font-mono font-bold whitespace-nowrap transition-all ${
                              isIpQuarantined
                                ? 'bg-emerald-950/90 border-emerald-500/80 text-emerald-200 cursor-default'
                                : 'bg-rose-600 hover:bg-rose-500 border-rose-400 text-white shadow-[0_0_14px_rgba(244,63,94,0.45)] cursor-pointer'
                            }`}
                          >
                            {isIpQuarantined ? (
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <ShieldBan className="w-3.5 h-3.5" />
                            )}
                            <span>
                              {isIpQuarantined
                                ? `Deny List · ${matchedSourceIp}`
                                : `Quarantine ${matchedSourceIp} → Deny List`}
                            </span>
                          </button>
                          {isIpQuarantined && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleReleaseQuarantineIp(rule);
                              }}
                              title={`Release ${matchedSourceIp} from Global Deny List`}
                              aria-label={`Release quarantined source IP ${matchedSourceIp}`}
                              className="inline-flex items-center gap-1 px-1.5 py-1 rounded-md border border-slate-600 bg-slate-900 hover:bg-slate-800 hover:border-amber-400/70 text-[10px] font-mono font-semibold text-slate-200 hover:text-amber-200 transition-colors cursor-pointer"
                            >
                              <RotateCcw className="w-3 h-3" />
                              <span>Release</span>
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="text-[10px] font-mono text-slate-500">
                          Inactive Policy
                        </span>
                      )}
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {rule.status !== 'DISABLED' && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              const target =
                                dryRunEvaluableRules.find((r) => r.id === rule.id) ?? null;
                              setTargetedDryRunRule(target);
                              setTargetedDryRunTick((t) => t + 1);
                              setShowDryRunSim(true);
                            }}
                            title={`Run pre-flight dry-run packet simulation targeting ${rule.id}`}
                            className="fw-row-dryrun-trigger inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-700/80 bg-slate-950/75 text-[10px] font-mono font-semibold text-cyan-200 hover:text-cyan-100 whitespace-nowrap cursor-pointer"
                          >
                            <FlaskConical className="w-3 h-3 text-cyan-400" />
                            <span>Dry-Run</span>
                          </button>
                        )}
                        <button
                          key={`${rule.id}-status-${rule.status}`}
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCycleRuleStatus(rule.id);
                          }}
                          title="Click to cycle policy state (ENFORCING -> AUDIT_ONLY -> DISABLED)"
                          className={`fw-policy-status-indicator inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold whitespace-nowrap cursor-pointer ${
                            rule.status === 'ENFORCING'
                              ? 'fw-policy-status-enforcing bg-emerald-950/75 text-emerald-200 border-emerald-600/70'
                              : rule.status === 'AUDIT_ONLY'
                                ? 'fw-policy-status-drift bg-amber-950/70 text-amber-200 border-amber-600/70'
                                : 'bg-slate-900 text-slate-400 border-slate-700'
                          }`}
                        >
                          {rule.status === 'ENFORCING' ? (
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 fw-policy-status-dot" />
                          ) : rule.status === 'AUDIT_ONLY' ? (
                            <AlertTriangle className="w-3 h-3 text-amber-400" />
                          ) : (
                            <ShieldAlert className="w-3 h-3 text-slate-500" />
                          )}
                          <span>{rule.status.replace('_', ' ')}</span>
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleDeleteRule(rule.id);
                          }}
                          title="Remove microsegmentation rule"
                          className="p-1 text-slate-400 hover:text-rose-400 rounded border border-slate-800 hover:border-rose-700/60 transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    </div>
                  </td>
                </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Live Multi-OS Kernel Policy Preview */}
      <div className="space-y-1.5 pt-1">
        <div className="flex items-center justify-between text-[11px]">
          <span className="font-semibold text-slate-300 flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            Synthesized Kernel Rules ({activeFw.type.replace(/_/g, ' ').toUpperCase()})
          </span>
          <button
            type="button"
            onClick={handleCopySnippet}
            className="text-slate-300 hover:text-cyan-200 inline-flex items-center gap-1 font-mono cursor-pointer"
          >
            {copiedSnippet ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedSnippet ? 'Copied' : 'Copy Rules'}</span>
          </button>
        </div>
        <pre className="bg-black/85 border border-slate-800 rounded-lg p-2.5 text-[11px] font-mono text-cyan-300/95 overflow-x-auto leading-relaxed max-h-44">
          {synthesizedConfig}
        </pre>
      </div>
    </div>
  );
};
