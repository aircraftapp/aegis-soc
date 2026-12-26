import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
} from 'recharts';
import {
  BarChart3,
  Filter,
  Activity,
  CheckCircle2,
  RefreshCw,
  AlertTriangle,
  ArrowUp,
  ArrowDown,
  ArrowUpDown,
  Search,
  X,
  Download,
  Check,
  FlaskConical,
  RotateCcw,
  ShieldBan,
  FileCheck2,
  BellRing,
  Radio,
  Network,
} from 'lucide-react';
import { FirewallNode, FirewallType } from '../types/security';
import { SecurityZoneFilterDropdown } from './SecurityZoneFilterDropdown';
import {
  DryRunEvaluableRule,
  FirewallDryRunSimulator,
} from './FirewallDryRunSimulator';
import { FirewallRuleHitMiniBarD3 } from './FirewallRuleHitMiniBarD3';
import { FirewallPolicyRowMiniTrendD3 } from './FirewallPolicyRowMiniTrendD3';
import {
  FirewallRuleHitTrendD3,
  SocVolumetricAlertPayload,
  TrendWindow,
} from './FirewallRuleHitTrendD3';
import {
  exportSignedFirewallPolicyAuditJson,
  SignedFirewallAuditReceipt,
} from '../utils/firewallPolicyAuditExport';
import {
  isValidIpv4Address,
  isValidIpv4Cidr,
  matchesSourceIpOrCidrFilter,
} from '../utils/ipCidrFilter';

export type RuleSyncStatus = 'synced' | 'syncing' | 'drift';

interface FirewallRuleUsageChartProps {
  firewalls: FirewallNode[];
  activeFw: FirewallNode;
  nodeSyncStates: Record<
    string,
    {
      state: RuleSyncStatus;
      lastSyncedAt: string;
      latencyMs: number;
    }
  >;
  onSyncNode: (fwId: string) => void;
  externalZoneFilter?: ZoneFilterValue;
  onExternalZoneFilterChange?: (zone: ZoneFilterValue) => void;
  externalSourceIpFilter?: string;
  onExternalSourceIpFilterChange?: (query: string) => void;
  quarantinedIps?: Set<string>;
  onQuarantineSourceIp?: (ip: string, ruleId: string, ruleName: string, nodeId: string) => void;
  onReleaseQuarantinedIp?: (ip: string, ruleId: string, nodeId: string) => void;
  onTriggerSocVolumetricAlert?: (payload: SocVolumetricAlertPayload) => void;
}

type RuleActionCategory = 'BLOCK' | 'ALLOW' | 'RATE_LIMIT' | 'PQC_ENCLAVE';
type RuleSecurityZone = 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS';
type ZoneFilterValue = 'ALL' | RuleSecurityZone;
type ChartScope = 'active' | 'fleet';
type ActionFilter = 'ALL' | RuleActionCategory;
type SortMetric = 'hitCount24h' | 'hitsPerMin';

const HIGH_VOLUME_HIT_THRESHOLD = 50_000;

const SECURITY_ZONE_LABELS: Record<RuleSecurityZone, string> = {
  IT_CAMPUS: 'IT Campus',
  DMZ: 'DMZ',
  OT_SUBNETS: 'OT Subnets',
};

interface RuleUsageEntry {
  ruleId: string;
  shortLabel: string;
  ruleName: string;
  nodeId: string;
  nodeName: string;
  platform: FirewallType;
  securityZone: RuleSecurityZone;
  action: RuleActionCategory;
  protocol: string;
  hitCount24h: number;
  hitsPerMin: number;
  sharePct: number;
  lastHitUtc: string;
  syncStatus: RuleSyncStatus;
  ruleSnippet: string;
}

const ACTION_COLORS: Record<RuleActionCategory, string> = {
  BLOCK: '#f43f5e',
  ALLOW: '#22d3ee',
  RATE_LIMIT: '#f59e0b',
  PQC_ENCLAVE: '#10b981',
};

const ACTION_LABELS: Record<RuleActionCategory, string> = {
  BLOCK: 'Block / Drop',
  ALLOW: 'Allow / Pass',
  RATE_LIMIT: 'Rate-Limit',
  PQC_ENCLAVE: 'PQC Enclave',
};

function deterministicHash(seed: string): number {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function resolveEntrySourceIp(entry: RuleUsageEntry): string {
  const h = deterministicHash(`${entry.nodeId}:${entry.ruleId}:${entry.securityZone}`);
  const host = (h % 210) + 22;
  if (entry.action === 'BLOCK' || entry.action === 'RATE_LIMIT') {
    const prefix = h % 2 === 0 ? `185.220.${100 + (h % 40)}` : `91.240.${112 + (h % 32)}`;
    return `${prefix}.${host}`;
  }
  if (entry.securityZone === 'OT_SUBNETS') {
    return `172.20.${40 + (h % 8)}.${host}`;
  }
  if (entry.securityZone === 'DMZ') {
    return `172.20.40.${host}`;
  }
  return `10.42.${10 + (h % 24)}.${host}`;
}

interface PlatformRuleTemplate {
  code: string;
  name: string;
  action: RuleActionCategory;
  protocol: string;
  weight: number;
  snippet: string;
  securityZone?: RuleSecurityZone;
}

function inferRuleSecurityZone(tpl: PlatformRuleTemplate): RuleSecurityZone {
  if (tpl.securityZone) return tpl.securityZone;
  const hay = `${tpl.name} ${tpl.protocol} ${tpl.snippet}`.toLowerCase();
  if (
    hay.includes('modbus') ||
    hay.includes('502') ||
    hay.includes('pqc') ||
    hay.includes('wireguard') ||
    hay.includes('kyber') ||
    hay.includes('scada') ||
    hay.includes('core-db')
  ) {
    return 'OT_SUBNETS';
  }
  if (
    hay.includes('smb') ||
    hay.includes('rdp') ||
    hay.includes('445') ||
    hay.includes('3389') ||
    hay.includes('container') ||
    hay.includes('app-id') ||
    hay.includes('east-west') ||
    hay.includes('established') ||
    hay.includes('antispoof')
  ) {
    return 'IT_CAMPUS';
  }
  return 'DMZ';
}

function getRuleTemplatesForPlatform(type: FirewallType): PlatformRuleTemplate[] {
  switch (type) {
    case 'openbsd_pf':
      return [
        {
          code: 'PF-101',
          name: 'Drop <bruteforce> Dynamic Table',
          action: 'BLOCK',
          protocol: 'IP / ANY',
          weight: 0.34,
          snippet: 'block in quick on egress from <bruteforce> to any',
        },
        {
          code: 'PF-108',
          name: 'IT Campus East-West SMB / RDP Lateral Drop',
          action: 'BLOCK',
          protocol: 'TCP / 445,3389',
          weight: 0.28,
          snippet: 'block in quick on vlan42 proto tcp to port { 445 3389 }',
          securityZone: 'IT_CAMPUS',
        },
        {
          code: 'PF-104',
          name: 'Drop Threat-Intel C2 Egress',
          action: 'BLOCK',
          protocol: 'TCP / 443,8443',
          weight: 0.21,
          snippet: 'block out quick on egress to <c2_blacklist>',
        },
        {
          code: 'PF-112',
          name: 'Allow TLS 1.3 Gateway Ingress',
          action: 'ALLOW',
          protocol: 'TCP / 443',
          weight: 0.19,
          snippet: 'pass in quick proto tcp to (egress) port 443 keep state',
        },
        {
          code: 'PF-115',
          name: 'IT Campus Wi-Fi 802.1X Workstations HTTPS Allow',
          action: 'ALLOW',
          protocol: 'TCP / 443,636',
          weight: 0.24,
          snippet: 'pass in quick on vlan42 from 10.42.0.0/16 to any port { 443 636 } keep state',
          securityZone: 'IT_CAMPUS',
        },
        {
          code: 'PF-118',
          name: 'SYN Flood State Rate-Limit',
          action: 'RATE_LIMIT',
          protocol: 'TCP / SYN',
          weight: 0.12,
          snippet: 'pass in proto tcp flags S/SA keep state (max-src-conn-rate 40/10)',
        },
        {
          code: 'PF-124',
          name: 'WireGuard PQC ML-KEM Tunnel',
          action: 'PQC_ENCLAVE',
          protocol: 'UDP / 51820',
          weight: 0.09,
          snippet: 'pass in quick on wg0 proto udp port 51820',
        },
        {
          code: 'PF-130',
          name: 'Antispoof & Bogon Drop (IT Campus VLANs)',
          action: 'BLOCK',
          protocol: 'IP / L3',
          weight: 0.11,
          snippet: 'antispoof quick for { em0 em1 vlan42 }',
          securityZone: 'IT_CAMPUS',
        },
      ];
    case 'freebsd_ipfw':
      return [
        {
          code: 'IPFW-050',
          name: 'Deny table(1) Perimeter Block',
          action: 'BLOCK',
          protocol: 'IP / ANY',
          weight: 0.32,
          snippet: 'ipfw add 50 deny ip from table(1) to any in',
        },
        {
          code: 'IPFW-100',
          name: 'Dummynet Pipe 1 Quarantine Throttle',
          action: 'RATE_LIMIT',
          protocol: 'IP / ANY',
          weight: 0.22,
          snippet: 'ipfw add 100 pipe 1 ip from table(2) to any in',
        },
        {
          code: 'IPFW-200',
          name: 'Allow HTTPS Stateful Ingress',
          action: 'ALLOW',
          protocol: 'TCP / 443',
          weight: 0.21,
          snippet: 'ipfw add 200 allow tcp from any to 10.10.10.0/24 443 setup keep-state',
        },
        {
          code: 'IPFW-240',
          name: 'Drop Lateral SMB/RDP Probes',
          action: 'BLOCK',
          protocol: 'TCP / 445,3389',
          weight: 0.14,
          snippet: 'ipfw add 240 deny tcp from any to any 445,3389 in',
        },
        {
          code: 'IPFW-310',
          name: 'PQC Backbone IPSec Tunnel',
          action: 'PQC_ENCLAVE',
          protocol: 'ESP / IPsec',
          weight: 0.11,
          snippet: 'ipfw add 310 allow esp from 10.0.0.0/8 to 10.0.0.0/8',
        },
      ];
    case 'linux_nftables':
      return [
        {
          code: 'XDP-001',
          name: 'eBPF XDP @c2_blacklist Drop',
          action: 'BLOCK',
          protocol: 'IP / XDP',
          weight: 0.36,
          snippet: 'ip saddr @c2_blacklist counter drop',
        },
        {
          code: 'NFT-014',
          name: 'SYN Meter Burst Throttle',
          action: 'RATE_LIMIT',
          protocol: 'TCP / SYN',
          weight: 0.19,
          snippet: 'tcp flags syn limit rate over 120/second drop',
        },
        {
          code: 'NFT-022',
          name: 'Accept Established Flows',
          action: 'ALLOW',
          protocol: 'TCP+UDP / CT',
          weight: 0.22,
          snippet: 'ct state established,related counter accept',
        },
        {
          code: 'NFT-038',
          name: 'Drop Unsigned Container Egress',
          action: 'BLOCK',
          protocol: 'TCP / Egress',
          weight: 0.13,
          snippet: 'meta cgroupv2 "untrusted.slice" counter drop',
        },
        {
          code: 'NFT-045',
          name: 'WireGuard Kyber-1024 Mesh',
          action: 'PQC_ENCLAVE',
          protocol: 'UDP / 51820',
          weight: 0.10,
          snippet: 'udp dport 51820 counter accept',
        },
      ];
    case 'vmware_nsxt':
    case 'vmware_nsx_advanced':
      return [
        {
          code: 'DFW-1001',
          name: 'Emergency Quarantine Tag Drop',
          action: 'BLOCK',
          protocol: 'IP / ANY',
          weight: 0.33,
          snippet: 'DFW Rule 1001 SRC: AegisCore_Quarantine_Tags ACTION: DROP',
        },
        {
          code: 'WAF-4010',
          name: 'OWASP CRS 4.0 SQLi / GraphQL Block',
          action: 'BLOCK',
          protocol: 'HTTPS / L7',
          weight: 0.24,
          snippet: 'Avi WAF Policy OWASP-CRS-4.0-Positive ACTION: DENY',
        },
        {
          code: 'DFW-1042',
          name: 'App-Tier to Core-DB Microseg Allow',
          action: 'ALLOW',
          protocol: 'TCP / 5432',
          weight: 0.20,
          snippet: 'DFW Rule 1042 SRC: App-K8s DST: Core-DB:5432 ACTION: ALLOW',
        },
        {
          code: 'ATP-2090',
          name: 'East-West Beacon Rate Limiter',
          action: 'RATE_LIMIT',
          protocol: 'TCP / 443',
          weight: 0.13,
          snippet: 'NSX ATP IDS-Profile Rate-Cap 250req/min',
        },
        {
          code: 'NSX-PQC9',
          name: 'Tier-0 Edge PQC IPSec Transit',
          action: 'PQC_ENCLAVE',
          protocol: 'ESP / IKEv2',
          weight: 0.10,
          snippet: 'Tier-0 GW-Prod-ECMP Profile: ML-KEM-1024-GCM',
        },
      ];
    case 'stormshield_sns':
    case 'opnsense':
    case 'cilium_tetragon':
      return [
        {
          code: 'EU-010',
          name: 'CERT-FR / ANSSI IOC Blacklist Drop',
          action: 'BLOCK',
          protocol: 'IP / ANY',
          weight: 0.35,
          snippet: 'action=block log=all srctarget="Aegis_IOC_Blacklist"',
        },
        {
          code: 'EU-024',
          name: 'OT Modbus Write Interlock Drop',
          action: 'BLOCK',
          protocol: 'TCP / 502',
          weight: 0.18,
          snippet: 'CONFIG PROTOCOL MODBUS ReadOnly=1 MaxCoilWrite=0',
        },
        {
          code: 'EU-035',
          name: 'Sovereign API Gateway Pass',
          action: 'ALLOW',
          protocol: 'TCP / 443',
          weight: 0.22,
          snippet: 'action=pass proto=tcp dstport=443 inspection=tls-strict',
        },
        {
          code: 'EU-048',
          name: 'IT Campus Lateral Surge Token Bucket Limit',
          action: 'RATE_LIMIT',
          protocol: 'TCP+UDP / L4',
          weight: 0.14,
          snippet: 'qos_queue=ratelimit_it_campus max_pps=1500',
          securityZone: 'IT_CAMPUS',
        },
        {
          code: 'EU-060',
          name: 'eBPF PQC Sovereign Tunnel',
          action: 'PQC_ENCLAVE',
          protocol: 'UDP / 51820',
          weight: 0.11,
          snippet: 'CiliumClusterwideNetworkPolicy wireguard-pqc-enclave',
        },
      ];
    default:
      return [
        {
          code: 'SEC-101',
          name: 'Block-Malicious-AI-DAG Drop',
          action: 'BLOCK',
          protocol: 'IP / ANY',
          weight: 0.35,
          snippet: 'security-policy "Block-Malicious-AI-DAG" action deny',
        },
        {
          code: 'SEC-114',
          name: 'Strict Threat-Inspection IPS Block',
          action: 'BLOCK',
          protocol: 'TCP / L7-IPS',
          weight: 0.20,
          snippet: 'profile-setting Strict-Threat-Inspection action reset-both',
        },
        {
          code: 'SEC-128',
          name: 'Enterprise App-ID TLS Allow',
          action: 'ALLOW',
          protocol: 'TCP / 443',
          weight: 0.22,
          snippet: 'application ssl,web-browsing action allow log-end yes',
        },
        {
          code: 'SEC-140',
          name: 'Zone Protection Flood Rate-Limit',
          action: 'RATE_LIMIT',
          protocol: 'TCP / SYN',
          weight: 0.13,
          snippet: 'zone-protection syn-cookie activate-rate 2000',
        },
        {
          code: 'SEC-155',
          name: 'Kyber-1024 Site-to-Site Enclave',
          action: 'PQC_ENCLAVE',
          protocol: 'UDP / 500,4500',
          weight: 0.10,
          snippet: 'ike-crypto-profile Kyber1024-Strict action allow',
        },
      ];
  }
}

function buildRulesForNode(
  fw: FirewallNode,
  syncStatus: RuleSyncStatus
): RuleUsageEntry[] {
  const templates = getRuleTemplatesForPlatform(fw.type);
  const dynamicEntryBoost = fw.activeDynamicTables.reduce(
    (sum, t) => sum + t.entryCount,
    0
  );
  const baseVolume = Math.max(
    185_000,
    Math.round(fw.blockedToday * 4.8 + dynamicEntryBoost * 42)
  );
  const seed = deterministicHash(fw.id + fw.name);

  const rawEntries = templates.map((tpl, idx) => {
    const jitter = 0.88 + (((seed + idx * 37) % 25) / 100);
    const hits = Math.max(120, Math.round(baseVolume * tpl.weight * jitter));
    // Usage frequency in hits per minute with slight burst variance
    const burstFactor = 0.92 + (((seed + idx * 19) % 32) / 100);
    const hitsPerMin = Number(((hits / 1440) * burstFactor * 1.35).toFixed(1));
    const secAgo = ((seed + idx * 13) % 52) + 2;

    return {
      ruleId: `${tpl.code}`,
      shortLabel: tpl.code,
      ruleName: tpl.name,
      nodeId: fw.id,
      nodeName: fw.name,
      platform: fw.type,
      securityZone: inferRuleSecurityZone(tpl),
      action: tpl.action,
      protocol: tpl.protocol,
      hitCount24h: hits,
      hitsPerMin,
      sharePct: 0,
      lastHitUtc: `${secAgo}s ago`,
      syncStatus,
      ruleSnippet: tpl.snippet,
    };
  });

  const totalHits = rawEntries.reduce((s, r) => s + r.hitCount24h, 0) || 1;
  return rawEntries.map((r) => ({
    ...r,
    sharePct: Number(((r.hitCount24h / totalHits) * 100).toFixed(1)),
  }));
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload: RuleUsageEntry;
  }>;
}

const RuleUsageTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload || payload.length === 0) return null;
  const item = payload[0].payload;

  return (
    <div className="bg-slate-950 border border-slate-700 rounded-lg p-3 shadow-xl text-xs font-mono space-y-1.5 max-w-xs">
      <div className="flex items-center justify-between gap-3 border-b border-slate-800 pb-1.5">
        <span className="font-bold text-slate-100">{item.ruleId}</span>
        <span
          className="font-semibold"
          style={{ color: ACTION_COLORS[item.action] }}
        >
          {ACTION_LABELS[item.action]}
        </span>
      </div>
      <div className="font-sans text-slate-200 font-medium">{item.ruleName}</div>
      <div className="text-[11px] text-slate-400">
        {item.nodeName} · {item.platform.replace(/_/g, ' ')}
      </div>
      <div className="grid grid-cols-2 gap-x-4 gap-y-1 pt-1 border-t border-slate-800/80 tabular-nums">
        <span className="text-slate-400">24h Hit Count</span>
        <span className="text-right font-bold text-slate-100">
          {item.hitCount24h.toLocaleString()}
        </span>
        <span className="text-slate-400">Usage Freq</span>
        <span className="text-right font-bold text-sky-300">
          {item.hitsPerMin.toFixed(1)} hits/min
        </span>
        <span className="text-slate-400">Traffic Share</span>
        <span className="text-right text-slate-200">{item.sharePct}%</span>
        <span className="text-slate-400">Last Matched</span>
        <span className="text-right text-emerald-400">{item.lastHitUtc}</span>
      </div>
    </div>
  );
};

export const FirewallRuleUsageChart: React.FC<FirewallRuleUsageChartProps> = ({
  firewalls,
  activeFw,
  nodeSyncStates = {},
  onSyncNode,
  externalZoneFilter,
  onExternalZoneFilterChange,
  externalSourceIpFilter,
  onExternalSourceIpFilterChange,
  quarantinedIps,
  onQuarantineSourceIp,
  onReleaseQuarantinedIp,
  onTriggerSocVolumetricAlert,
}) => {
  const [scope, setScope] = useState<ChartScope>('active');
  const [actionFilter, setActionFilter] = useState<ActionFilter>('ALL');
  const [localZoneFilter, setLocalZoneFilter] = useState<ZoneFilterValue>('IT_CAMPUS');
  const [localSourceIpFilter, setLocalSourceIpFilter] = useState<string>('');
  const zoneFilter: ZoneFilterValue = externalZoneFilter ?? localZoneFilter;
  const setZoneFilter = (next: ZoneFilterValue) => {
    setLocalZoneFilter(next);
    onExternalZoneFilterChange?.(next);
  };
  const sourceIpFilter: string = externalSourceIpFilter ?? localSourceIpFilter;
  const setSourceIpFilter = (next: string) => {
    setLocalSourceIpFilter(next);
    onExternalSourceIpFilterChange?.(next);
  };
  const [sortMetric, setSortMetric] = useState<SortMetric>('hitCount24h');
  const [selectedRuleKey, setSelectedRuleKey] = useState<string | null>(null);
  const [tableSortColumn, setTableSortColumn] = useState<
    'ruleId' | 'action' | 'protocol' | 'hitCount24h'
  >('hitCount24h');
  const [tableSortDirection, setTableSortDirection] = useState<'asc' | 'desc'>('desc');
  const [tableSearchQuery, setTableSearchQuery] = useState('');
  const [exportedCsv, setExportedCsv] = useState(false);
  const [localQuarantinedIps, setLocalQuarantinedIps] = useState<Set<string>>(() => new Set());
  const [releasedIps, setReleasedIps] = useState<Set<string>>(() => new Set());
  const [quarantineBanner, setQuarantineBanner] = useState<{
    ip: string;
    ruleId: string;
    action?: 'quarantined' | 'released';
  } | null>(null);

  const effectiveQuarantinedIps = useMemo(() => {
    const merged = new Set<string>(localQuarantinedIps);
    quarantinedIps?.forEach((ip) => merged.add(ip));
    releasedIps.forEach((ip) => merged.delete(ip));
    return merged;
  }, [localQuarantinedIps, quarantinedIps, releasedIps]);

  const handleQuarantineIp = (
    ip: string,
    ruleId: string,
    ruleName: string,
    nodeId: string
  ) => {
    setReleasedIps((prev) => {
      if (!prev.has(ip)) return prev;
      const next = new Set(prev);
      next.delete(ip);
      return next;
    });
    setLocalQuarantinedIps((prev) => {
      const next = new Set(prev);
      next.add(ip);
      return next;
    });
    setQuarantineBanner({ ip, ruleId, action: 'quarantined' });
    onQuarantineSourceIp?.(ip, ruleId, ruleName, nodeId);
  };

  const handleReleaseIp = (ip: string, ruleId: string, nodeId: string) => {
    setLocalQuarantinedIps((prev) => {
      if (!prev.has(ip)) return prev;
      const next = new Set(prev);
      next.delete(ip);
      return next;
    });
    setReleasedIps((prev) => {
      const next = new Set(prev);
      next.add(ip);
      return next;
    });
    setQuarantineBanner({ ip, ruleId, action: 'released' });
    onReleaseQuarantinedIp?.(ip, ruleId, nodeId);
  };

  const handleTableSort = (
    column: 'ruleId' | 'action' | 'protocol' | 'hitCount24h'
  ) => {
    if (tableSortColumn === column) {
      setTableSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setTableSortColumn(column);
      setTableSortDirection(column === 'hitCount24h' ? 'desc' : 'asc');
    }
  };

  const allEntries = useMemo(() => {
    if (scope === 'active') {
      const targetFw = activeFw ?? firewalls[0];
      if (!targetFw) return [];
      const syncState = nodeSyncStates?.[targetFw.id]?.state ?? 'synced';
      return buildRulesForNode(targetFw, syncState);
    }

    // Fleet-wide: gather top rules across all firewalls
    const combined: RuleUsageEntry[] = [];
    firewalls.forEach((fw) => {
      const syncState = nodeSyncStates?.[fw.id]?.state ?? 'synced';
      const nodeRules = buildRulesForNode(fw, syncState);
      // Take top 2 highest-hit rules per node for a clean fleet comparison
      const topTwo = [...nodeRules]
        .sort((a, b) => b.hitCount24h - a.hitCount24h)
        .slice(0, 2);
      combined.push(...topTwo);
    });

    const fleetTotal = combined.reduce((s, r) => s + r.hitCount24h, 0) || 1;
    return combined
      .map((r) => ({
        ...r,
        shortLabel: `${r.ruleId} (${r.nodeName.split('-')[0]})`,
        sharePct: Number(((r.hitCount24h / fleetTotal) * 100).toFixed(1)),
      }))
      .sort((a, b) => b.hitCount24h - a.hitCount24h)
      .slice(0, 10);
  }, [scope, activeFw, firewalls, nodeSyncStates]);

  const filteredEntries = useMemo(() => {
    const base = allEntries.filter((e) => {
      if (actionFilter !== 'ALL' && e.action !== actionFilter) return false;
      if (zoneFilter !== 'ALL' && e.securityZone !== zoneFilter) return false;
      return true;
    });

    return [...base].sort((a, b) =>
      sortMetric === 'hitCount24h'
        ? b.hitCount24h - a.hitCount24h
        : b.hitsPerMin - a.hitsPerMin
    );
  }, [allEntries, actionFilter, zoneFilter, sortMetric]);

  const sortedTableEntries = useMemo(() => {
    const query = tableSearchQuery.trim().toLowerCase();
    const srcIpQuery = sourceIpFilter.trim();
    const matched = filteredEntries.filter((entry) => {
      const entrySourceIp = resolveEntrySourceIp(entry);
      const entrySourceCidr =
        entry.securityZone === 'IT_CAMPUS'
          ? '10.42.0.0/16'
          : entry.securityZone === 'DMZ'
            ? '10.42.10.0/24'
            : '10.42.35.0/24';
      if (srcIpQuery && !matchesSourceIpOrCidrFilter(srcIpQuery, entrySourceIp, entrySourceCidr)) {
        return false;
      }
      if (!query) return true;
      return (
        entry.ruleId.toLowerCase().includes(query) ||
        entry.protocol.toLowerCase().includes(query) ||
        entrySourceIp.toLowerCase().includes(query)
      );
    });

    const mult = tableSortDirection === 'asc' ? 1 : -1;
    return [...matched].sort((a, b) => {
      switch (tableSortColumn) {
        case 'ruleId':
          return a.ruleId.localeCompare(b.ruleId, undefined, { numeric: true }) * mult;
        case 'action':
          return ACTION_LABELS[a.action].localeCompare(ACTION_LABELS[b.action]) * mult;
        case 'protocol':
          return a.protocol.localeCompare(b.protocol) * mult;
        case 'hitCount24h':
        default:
          return (a.hitCount24h - b.hitCount24h) * mult;
      }
    });
  }, [filteredEntries, tableSearchQuery, sourceIpFilter, tableSortColumn, tableSortDirection]);

  const zoneEntryCounts = useMemo(() => {
    const counts = { IT_CAMPUS: 0, DMZ: 0, OT_SUBNETS: 0 };
    allEntries.forEach((e) => {
      counts[e.securityZone] += 1;
    });
    return counts;
  }, [allEntries]);

  const maxTableHitCount = useMemo(
    () => Math.max(1, ...sortedTableEntries.map((e) => e.hitCount24h)),
    [sortedTableEntries]
  );

  const handleExportTableCsv = () => {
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
      'Security Zone',
      'Firewall Node',
      'Platform',
      'Action',
      'Protocol',
      'Hit Count (24h)',
      'Freq (hits/min)',
      'Share (%)',
      'Sync Status',
      'Rule Snippet',
    ];

    const rows = sortedTableEntries.map((entry) => [
      entry.ruleId,
      entry.ruleName,
      SECURITY_ZONE_LABELS[entry.securityZone],
      entry.nodeName,
      entry.platform,
      ACTION_LABELS[entry.action],
      entry.protocol,
      entry.hitCount24h,
      entry.hitsPerMin,
      entry.sharePct,
      entry.syncStatus,
      entry.ruleSnippet,
    ]);

    const csvContent = [
      headers.map(escapeCsvCell).join(','),
      ...rows.map((row) => row.map(escapeCsvCell).join(',')),
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const safeScope =
      scope === 'active'
        ? activeFw.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')
        : 'fleet-top10';
    link.href = url;
    link.download = `firewall-policy-telemetry-${safeScope}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportedCsv(true);
    setTimeout(() => setExportedCsv(false), 2000);
  };

  const actionBreakdown = useMemo(() => {
    const totals: Record<RuleActionCategory, number> = {
      BLOCK: 0,
      ALLOW: 0,
      RATE_LIMIT: 0,
      PQC_ENCLAVE: 0,
    };
    allEntries.forEach((entry) => {
      totals[entry.action] += entry.hitCount24h;
    });
    const grandTotal =
      Object.values(totals).reduce((sum, v) => sum + v, 0) || 1;

    return (Object.keys(totals) as RuleActionCategory[])
      .map((action) => ({
        action,
        label: ACTION_LABELS[action],
        hits: totals[action],
        pct: Number(((totals[action] / grandTotal) * 100).toFixed(1)),
        color: ACTION_COLORS[action],
      }))
      .filter((slice) => slice.hits > 0);
  }, [allEntries]);

  const summaryStats = useMemo(() => {
    const totalHits = filteredEntries.reduce((s, r) => s + r.hitCount24h, 0);
    const blockedHits = filteredEntries
      .filter((r) => r.action === 'BLOCK')
      .reduce((s, r) => s + r.hitCount24h, 0);
    const blockedSharePct =
      totalHits > 0 ? Number(((blockedHits / totalHits) * 100).toFixed(1)) : 0;
    const peakFreq = filteredEntries.reduce(
      (max, r) => Math.max(max, r.hitsPerMin),
      0
    );
    const totalFreq = filteredEntries.reduce((s, r) => s + r.hitsPerMin, 0);
    const driftRuleCount = filteredEntries.filter(
      (r) => r.syncStatus === 'drift'
    ).length;

    return {
      totalHits,
      blockedHits,
      blockedSharePct,
      peakFreq: Number(peakFreq.toFixed(1)),
      totalFreq: Number(totalFreq.toFixed(1)),
      driftRuleCount,
    };
  }, [filteredEntries]);

  const inspectedRule = useMemo(() => {
    if (!selectedRuleKey) return filteredEntries[0] || null;
    return (
      filteredEntries.find(
        (r) => `${r.nodeId}:${r.ruleId}` === selectedRuleKey
      ) ||
      filteredEntries[0] ||
      null
    );
  }, [selectedRuleKey, filteredEntries]);

  const [showDryRunSim, setShowDryRunSim] = useState(false);
  const [dryRunMatchedRuleId, setDryRunMatchedRuleId] = useState<string | null>(null);
  const [targetedDryRunRule, setTargetedDryRunRule] = useState<DryRunEvaluableRule | null>(null);
  const [targetedDryRunTick, setTargetedDryRunTick] = useState(0);
  const [isExportingAudit, setIsExportingAudit] = useState(false);
  const [lastAuditReceipt, setLastAuditReceipt] = useState<SignedFirewallAuditReceipt | null>(null);
  const [usageCardSocAutoAlertArmed, setUsageCardSocAutoAlertArmed] = useState(false);
  const [usageTrendWindow, setUsageTrendWindow] = useState<TrendWindow>('24h');
  const [usageShowThresholdLine, setUsageShowThresholdLine] = useState(true);
  const [usageSyncedCrosshairSlot, setUsageSyncedCrosshairSlot] = useState<number | null>(null);

  const dryRunEvaluableRules = useMemo<DryRunEvaluableRule[]>(
    () =>
      filteredEntries.map((entry) => ({
        id: entry.ruleId,
        name: entry.ruleName,
        sourceSubnet:
          entry.securityZone === 'IT_CAMPUS'
            ? '10.42.0.0/16'
            : entry.securityZone === 'DMZ'
              ? '10.42.10.0/24'
              : '10.42.35.0/24',
        destSubnet:
          entry.securityZone === 'OT_SUBNETS'
            ? '172.20.40.0/20'
            : entry.securityZone === 'DMZ'
              ? '172.20.40.0/24'
              : 'any',
        protocolPorts: entry.protocol,
        action: entry.action,
        status: 'ENFORCING',
        identityRequirement:
          entry.action === 'PQC_ENCLAVE' ? 'SPIFFE SVID + ML-KEM-768' : undefined,
        zoneLabel: SECURITY_ZONE_LABELS[entry.securityZone],
      })),
    [filteredEntries]
  );

  return (
    <section
      aria-label="Firewall Rule Usage Frequency and Hit-Count Breakdown"
      className="firewall-card-container bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Interactive Scope / Metric Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              Firewall Rule Usage Frequency &amp; Hit-Count Breakdown
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Real-time rule hit counters (24h volume) paired with per-minute matching frequency across{' '}
            <span className="font-mono text-slate-200">
              {scope === 'active'
                ? `${activeFw.name} (${activeFw.activeRulesCount} active rules)`
                : `${firewalls.length} managed perimeter & microsegmentation nodes`}
            </span>
            .
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {/* Scope Switcher */}
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="group"
            aria-label="Rule breakdown scope"
          >
            <button
              type="button"
              onClick={() => setScope('active')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                scope === 'active'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Active Node
            </button>
            <button
              type="button"
              onClick={() => setScope('fleet')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                scope === 'fleet'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Fleet Top 10
            </button>
          </div>

          {/* Sort Metric Selector */}
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="group"
            aria-label="Sort rules by metric"
          >
            <button
              type="button"
              onClick={() => setSortMetric('hitCount24h')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                sortMetric === 'hitCount24h'
                  ? 'bg-slate-800 text-slate-100 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              By Hit Count
            </button>
            <button
              type="button"
              onClick={() => setSortMetric('hitsPerMin')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                sortMetric === 'hitsPerMin'
                  ? 'bg-slate-800 text-sky-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              By Freq (hits/min)
            </button>
          </div>

          {/* Interactive Security Zone Filter Dropdown (IT Campus / DMZ / OT Subnets) */}
          <SecurityZoneFilterDropdown
            id="fw-usage-card-zone-filter"
            value={zoneFilter}
            onChange={setZoneFilter}
            counts={{
              total: allEntries.length,
              IT_CAMPUS: zoneEntryCounts.IT_CAMPUS,
              DMZ: zoneEntryCounts.DMZ,
              OT_SUBNETS: zoneEntryCounts.OT_SUBNETS,
            }}
          />

          {/* Action Category Filter */}
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-300">
            <Filter className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <select
              aria-label="Filter by rule action"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value as ActionFilter)}
              className="bg-transparent text-xs text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="ALL" className="bg-slate-950">
                All Actions
              </option>
              <option value="BLOCK" className="bg-slate-950">
                Block / Drop
              </option>
              <option value="ALLOW" className="bg-slate-950">
                Allow / Pass
              </option>
              <option value="RATE_LIMIT" className="bg-slate-950">
                Rate-Limit
              </option>
              <option value="PQC_ENCLAVE" className="bg-slate-950">
                PQC Enclave
              </option>
            </select>
          </div>

          {/* Automated SOC Volumetric Alerting Trigger Button */}
          <button
            type="button"
            aria-pressed={usageCardSocAutoAlertArmed}
            onClick={() => {
              const next = !usageCardSocAutoAlertArmed;
              setUsageCardSocAutoAlertArmed(next);
              if (next) {
                window.setTimeout(() => {
                  document
                    .getElementById('fw-usage-volumetric-trend-card')
                    ?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                }, 50);
              }
            }}
            className={`px-2.5 py-1.5 rounded-lg border font-mono text-xs font-bold inline-flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
              usageCardSocAutoAlertArmed
                ? 'bg-amber-500/25 hover:bg-amber-500/35 text-amber-100 border-amber-400 shadow-[0_0_12px_rgba(245,158,11,0.35)]'
                : 'bg-rose-600 hover:bg-rose-500 text-white border-rose-400 shadow-[0_0_12px_rgba(244,63,94,0.38)]'
            }`}
            title="Arm automated alerting trigger to immediately notify the SOC team when volumetric traffic exceeds the 24-hour reference threshold"
          >
            {usageCardSocAutoAlertArmed ? (
              <Radio className="w-3.5 h-3.5 text-amber-300 animate-pulse" />
            ) : (
              <BellRing className="w-3.5 h-3.5" />
            )}
            <span>
              {usageCardSocAutoAlertArmed ? 'SOC Alert Armed' : 'Auto-Alert SOC'}
            </span>
          </button>

          {/* Pre-Flight Dry-Run Policy Simulation Trigger */}
          <button
            type="button"
            onClick={() => {
              setShowDryRunSim((prev) => {
                if (prev) setDryRunMatchedRuleId(null);
                return !prev;
              });
            }}
            className={`px-2.5 py-1.5 rounded-lg border font-mono text-xs font-semibold inline-flex items-center gap-1.5 transition-all whitespace-nowrap cursor-pointer ${
              showDryRunSim
                ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/80'
                : 'bg-slate-950 hover:bg-slate-800 text-cyan-300 border-cyan-700/70 hover:border-cyan-400/80'
            }`}
            title="Test rule evaluation against sample packet payloads before production commit"
          >
            <FlaskConical className="w-3.5 h-3.5 text-cyan-400" />
            <span>{showDryRunSim ? 'Hide Dry-Run' : 'Pre-Flight Dry-Run'}</span>
          </button>

          {/* Signed JSON Audit Package Export Button (Active Ruleset + Volumetric Logs) */}
          <button
            type="button"
            data-testid="fw-usage-export-signed-audit"
            disabled={isExportingAudit}
            onClick={async () => {
              setIsExportingAudit(true);
              try {
                const receipt = await exportSignedFirewallPolicyAuditJson({
                  node: activeFw,
                  securityZoneFilter: zoneFilter,
                  syncState: nodeSyncStates?.[activeFw.id]?.state ?? 'synced',
                  quarantinedIps: quarantinedIps ? Array.from(quarantinedIps) : [],
                  evaluatedRules: filteredEntries.map((r) => ({
                    ruleId: r.ruleId,
                    name: r.ruleName,
                    action: r.action,
                    zone: SECURITY_ZONE_LABELS[r.securityZone],
                    protocol: r.protocol,
                    hitCount24h: r.hitCount24h,
                    hitsPerMin: r.hitsPerMin,
                    ruleSnippet: r.ruleSnippet,
                  })),
                  volumetricContext: {
                    seedKey: `${activeFw.id}:${scope}:${zoneFilter}:${inspectedRule?.ruleId ?? 'ALL'}`,
                    totalHits24h: inspectedRule ? inspectedRule.hitCount24h : summaryStats.totalHits,
                    dominantRuleCode: inspectedRule?.ruleId ?? filteredEntries[0]?.ruleId ?? 'R-101',
                    sigmaTolerance: 2.0,
                    windowMode: usageTrendWindow,
                  },
                });
                setLastAuditReceipt(receipt);
              } finally {
                setIsExportingAudit(false);
              }
            }}
            className="px-2.5 py-1.5 rounded-lg border border-emerald-400 bg-emerald-600/30 hover:bg-emerald-500/40 text-emerald-50 font-mono text-xs font-bold inline-flex items-center gap-1.5 shadow-[0_0_14px_rgba(16,185,129,0.28)] transition-all whitespace-nowrap cursor-pointer disabled:opacity-60"
            title="Download active ruleset and volumetric logs as a cryptographically signed (SHA-256 + ECDSA-P256) JSON audit package"
          >
            {lastAuditReceipt && lastAuditReceipt.nodeName === activeFw.name ? (
              <FileCheck2 className="w-3.5 h-3.5 text-emerald-300" />
            ) : (
              <Download className="w-3.5 h-3.5 text-emerald-300" />
            )}
            <span>{isExportingAudit ? 'Signing Audit…' : 'Export Signed Audit JSON'}</span>
          </button>
        </div>
      </div>

      {/* Interactive Card Header Quick-Filter by Source IP or CIDR Range */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 px-3 py-2 rounded-xl bg-slate-950/90 border border-cyan-500/35 font-mono text-xs">
        <div className="relative flex-1 min-w-[220px] flex items-center">
          <Network className="w-3.5 h-3.5 text-cyan-400 absolute left-2.5 pointer-events-none" />
          <input
            type="text"
            data-testid="fw-usage-header-source-ip-filter"
            value={sourceIpFilter}
            onChange={(e) => setSourceIpFilter(e.target.value)}
            aria-label="Filter active policy rows by source IP or CIDR range"
            placeholder="Quick-filter active policies by Source IP or CIDR (e.g. 10.42.0.0/16, 185.220.0.0/16)..."
            className="w-full bg-slate-900/90 border border-slate-700/90 rounded-lg pl-8 pr-20 py-1.5 text-[11.5px] text-slate-100 placeholder-slate-400 focus:outline-none focus:border-cyan-400 transition-colors"
          />
          {sourceIpFilter.trim() && (
            <div className="absolute right-2 flex items-center gap-1">
              {isValidIpv4Cidr(sourceIpFilter) && (
                <span className="px-1.5 py-0.5 rounded bg-emerald-950/90 border border-emerald-500/70 text-[9px] font-bold uppercase text-emerald-300">
                  CIDR
                </span>
              )}
              {!isValidIpv4Cidr(sourceIpFilter) && isValidIpv4Address(sourceIpFilter) && (
                <span className="px-1.5 py-0.5 rounded bg-cyan-950/90 border border-cyan-500/70 text-[9px] font-bold uppercase text-cyan-200">
                  IPv4
                </span>
              )}
              <button
                type="button"
                onClick={() => setSourceIpFilter('')}
                aria-label="Clear source IP or CIDR filter"
                className="p-0.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5 shrink-0 text-[10px]">
          {(['10.42.0.0/16', '10.42.10.0/24', '185.220.0.0/16'] as const).map((presetCidr) => {
            const isActivePreset = sourceIpFilter.trim() === presetCidr;
            return (
              <button
                key={presetCidr}
                type="button"
                onClick={() => setSourceIpFilter(isActivePreset ? '' : presetCidr)}
                className={`px-2 py-0.5 rounded border transition-colors cursor-pointer tabular-nums ${
                  isActivePreset
                    ? 'bg-cyan-500/25 border-cyan-400 text-cyan-100 font-bold'
                    : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-cyan-500/60 hover:text-cyan-200'
                }`}
              >
                {presetCidr}
              </button>
            );
          })}
          <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-200 font-bold tabular-nums">
            {sortedTableEntries.length}/{filteredEntries.length} rows
          </span>
        </div>
      </div>

      {lastAuditReceipt && (
        <div
          role="status"
          className="rounded-lg border border-emerald-500/60 bg-emerald-950/45 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-emerald-100"
        >
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500 text-slate-950 text-[9.5px] font-extrabold uppercase">
              <FileCheck2 className="w-3 h-3" />
              <span>SIGNED AUDIT PACKAGE</span>
            </span>
            <span className="font-bold text-white truncate">{lastAuditReceipt.filename}</span>
            <span className="text-cyan-200 tabular-nums">
              {lastAuditReceipt.activeRulesExported} rules ·{' '}
              {lastAuditReceipt.volumetricLogEntries}h logs ·{' '}
              {lastAuditReceipt.volumetricAnomalyCount} anomalies
            </span>
            <span className="text-emerald-200 tabular-nums">
              {lastAuditReceipt.signatureAlgorithm} · Sig:{' '}
              <strong className="text-white">{lastAuditReceipt.signatureFingerprint}</strong>
            </span>
            <span className="text-emerald-300/85 tabular-nums">
              SHA-256: {lastAuditReceipt.payloadSha256.slice(0, 14)}…
            </span>
          </div>
          <button
            type="button"
            onClick={() => setLastAuditReceipt(null)}
            aria-label="Dismiss signed audit package banner"
            className="text-emerald-300 hover:text-white cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Compact Tabular KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Rendered 24h Rule Hits</div>
          <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
            {summaryStats.totalHits.toLocaleString()}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            Across {filteredEntries.length} evaluated rules
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Block / Drop Enforcement</div>
          <div className="text-lg font-bold text-rose-400 tabular-nums mt-0.5">
            {summaryStats.blockedHits.toLocaleString()}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            {summaryStats.blockedSharePct}% of matched traffic
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Peak Rule Frequency</div>
          <div className="text-lg font-bold text-sky-300 tabular-nums mt-0.5">
            {summaryStats.peakFreq.toFixed(1)} /min
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            Combined {summaryStats.totalFreq.toFixed(1)} hits/min
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[11px] text-slate-400">Policy Sync Health</div>
          <div
            className={`text-lg font-bold tabular-nums mt-0.5 ${
              summaryStats.driftRuleCount > 0
                ? 'text-amber-400'
                : 'text-emerald-400'
            }`}
          >
            {summaryStats.driftRuleCount > 0
              ? `${summaryStats.driftRuleCount} Drift`
              : '100% Synced'}
          </div>
          <div className="text-[11px] text-slate-500">
            {summaryStats.driftRuleCount > 0
              ? 'Re-sync recommended below'
              : 'Zero rule shadowing detected'}
          </div>
        </div>
      </div>

      {/* Interactive D3.js Mini-Analytics Strip: Rule Hit Distribution + 24h Historical Spike & Volumetric Anomaly Trend */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <FirewallRuleHitMiniBarD3
          title="Interactive D3.js Rule Hit-Count Distribution (Top Active Rules)"
          subtitle="Hover bars to inspect exact 24h hit volume & frequency · Click a bar to focus rule telemetry"
          rules={filteredEntries.map((entry) => ({
            id: `${entry.nodeId}:${entry.ruleId}`,
            ruleCode: entry.ruleId,
            label: entry.ruleName,
            action: entry.action,
            hitCount24h: entry.hitCount24h,
            hitsPerMin: entry.hitsPerMin,
            zone: SECURITY_ZONE_LABELS[entry.securityZone],
          }))}
          selectedRuleId={selectedRuleKey}
          onSelectRule={(ruleKey) => setSelectedRuleKey(ruleKey)}
          defaultMetric={sortMetric}
        />

        <div id="fw-usage-volumetric-trend-card">
          <FirewallRuleHitTrendD3
            title={`${usageTrendWindow} Hit Spikes & Volumetric Anomalies (${inspectedRule ? inspectedRule.ruleId : activeFw.name})`}
            subtitle="Interactive D3.js trajectory with 1h/6h/12h/24h window filter & toggleable 24h anomaly threshold · Click spikes to quarantine origin IP"
            nodeName={inspectedRule?.nodeName ?? activeFw.name}
            seedKey={`${activeFw.id}:${scope}:${zoneFilter}:${inspectedRule?.ruleId ?? 'ALL'}`}
            totalHits24h={inspectedRule ? inspectedRule.hitCount24h : summaryStats.totalHits}
            dominantRuleCode={inspectedRule?.ruleId ?? filteredEntries[0]?.ruleId ?? 'R-101'}
            quarantinedIps={effectiveQuarantinedIps}
            externalWindowMode={usageTrendWindow}
            onExternalWindowModeChange={(win) => {
              setUsageTrendWindow(win);
              setUsageSyncedCrosshairSlot(null);
            }}
            externalShowThresholdLine={usageShowThresholdLine}
            onExternalShowThresholdLineChange={setUsageShowThresholdLine}
            externalSyncedSlotIndex={usageSyncedCrosshairSlot}
            onExternalSyncedSlotChange={setUsageSyncedCrosshairSlot}
            externalSocAutoAlertArmed={usageCardSocAutoAlertArmed}
            onExternalSocAutoAlertArmedChange={setUsageCardSocAutoAlertArmed}
            onTriggerSocVolumetricAlert={onTriggerSocVolumetricAlert}
            onQuickQuarantineSpikeIp={(ip, reason) =>
              handleQuarantineIp(
                ip,
                inspectedRule?.ruleId ?? filteredEntries[0]?.ruleId ?? 'SPIKE-GUARD',
                reason,
                inspectedRule?.nodeId ?? activeFw.id
              )
            }
          />
        </div>
      </div>

      {quarantineBanner && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg border text-[11px] font-mono ${
            quarantineBanner.action === 'released'
              ? 'bg-emerald-950/55 border-emerald-500/70 text-emerald-100'
              : 'bg-rose-950/60 border-rose-500/70 text-rose-100'
          }`}
        >
          <div className="flex items-center gap-2">
            {quarantineBanner.action === 'released' ? (
              <RotateCcw className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            ) : (
              <ShieldBan className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            )}
            <span>
              {quarantineBanner.action === 'released' ? (
                <>
                  Released <strong className="text-white">{quarantineBanner.ip}</strong> (policy{' '}
                  <strong className="text-emerald-200">{quarantineBanner.ruleId}</strong>) from local perimeter quarantine.
                </>
              ) : (
                <>
                  Immediately quarantined <strong className="text-white">{quarantineBanner.ip}</strong> (matched by{' '}
                  <strong className="text-rose-200">{quarantineBanner.ruleId}</strong>) into the{' '}
                  <strong className="text-emerald-300">Global Deny List</strong>.
                </>
              )}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setQuarantineBanner(null)}
            className="text-slate-200 hover:text-white p-0.5 rounded cursor-pointer"
            aria-label="Dismiss quarantine banner"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Main Recharts Visualization Split: Composed Bar+Line Chart (8 cols) + Action Share Donut (4 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left 8 cols: Recharts ComposedChart (24h Hit Count Bars + Usage Frequency Line) */}
        <div className="lg:col-span-8 rounded-lg bg-slate-950 border border-slate-800 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-rose-500 inline-block" />
                Block / Drop
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400 inline-block" />
                Allow / Pass
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-amber-500 inline-block" />
                Rate-Limit
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500 inline-block" />
                PQC Enclave
              </span>
            </div>
            <span className="inline-flex items-center gap-1.5 text-[11px] text-sky-300">
              <Activity className="w-3.5 h-3.5" />
              Line Overlay = Usage Frequency (hits/min)
            </span>
          </div>

          <div className="h-72 w-full">
            {filteredEntries.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs font-mono text-slate-500">
                No firewall rules match the selected action filter.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart
                  data={filteredEntries}
                  margin={{ top: 10, right: 16, left: 0, bottom: 8 }}
                  onClick={(state) => {
                    const idx =
                      typeof state?.activeTooltipIndex === 'number'
                        ? state.activeTooltipIndex
                        : -1;
                    if (idx >= 0 && filteredEntries[idx]) {
                      const entry = filteredEntries[idx];
                      setSelectedRuleKey(`${entry.nodeId}:${entry.ruleId}`);
                    }
                  }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="shortLabel"
                    stroke="#64748b"
                    tick={{ fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    interval={0}
                    angle={scope === 'fleet' ? -18 : 0}
                    textAnchor={scope === 'fleet' ? 'end' : 'middle'}
                    height={scope === 'fleet' ? 46 : 28}
                  />
                  <YAxis
                    yAxisId="hits"
                    stroke="#64748b"
                    tick={{ fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    tickFormatter={(v: number) =>
                      v >= 1000 ? `${(v / 1000).toFixed(0)}k` : String(v)
                    }
                  />
                  <YAxis
                    yAxisId="freq"
                    orientation="right"
                    stroke="#38bdf8"
                    tick={{ fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    tickFormatter={(v: number) => `${v}/m`}
                  />
                  <Tooltip content={<RuleUsageTooltip />} />
                  <Bar
                    yAxisId="hits"
                    dataKey="hitCount24h"
                    name="24h Hit Count"
                    radius={[4, 4, 0, 0]}
                    maxBarSize={42}
                    cursor="pointer"
                  >
                    {filteredEntries.map((entry) => (
                      <Cell
                        key={`${entry.nodeId}-${entry.ruleId}`}
                        fill={ACTION_COLORS[entry.action]}
                        fillOpacity={
                          inspectedRule &&
                          inspectedRule.ruleId === entry.ruleId &&
                          inspectedRule.nodeId === entry.nodeId
                            ? 1
                            : 0.78
                        }
                      />
                    ))}
                  </Bar>
                  <Line
                    yAxisId="freq"
                    type="monotone"
                    dataKey="hitsPerMin"
                    name="Usage Frequency (hits/min)"
                    stroke="#38bdf8"
                    strokeWidth={2.2}
                    dot={{ r: 3.5, fill: '#020617', stroke: '#38bdf8', strokeWidth: 2 }}
                    activeDot={{ r: 5.5, fill: '#38bdf8' }}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Right 4 cols: Recharts Donut Action Breakdown + Selected Rule Signature */}
        <div className="lg:col-span-4 rounded-lg bg-slate-950 border border-slate-800 p-4 flex flex-col justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-200">
                Hit-Count Share by Action
              </span>
              <span className="text-[11px] font-mono text-slate-500">
                24h distribution
              </span>
            </div>

            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={actionBreakdown}
                    dataKey="hits"
                    nameKey="label"
                    cx="50%"
                    cy="50%"
                    innerRadius={44}
                    outerRadius={68}
                    paddingAngle={3}
                    stroke="#020617"
                    strokeWidth={2}
                  >
                    {actionBreakdown.map((slice) => (
                      <Cell key={slice.action} fill={slice.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'ui-monospace, monospace',
                    }}
                    formatter={(value: unknown, name: unknown) => [
                      `${Number(value).toLocaleString()} hits`,
                      String(name),
                    ]}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>

            <div className="space-y-1.5 font-mono text-xs">
              {actionBreakdown.map((slice) => (
                <div
                  key={slice.action}
                  className="flex items-center justify-between text-[11px]"
                >
                  <span className="inline-flex items-center gap-2 text-slate-300">
                    <span
                      className="w-2 h-2 rounded-sm shrink-0"
                      style={{ backgroundColor: slice.color }}
                    />
                    {slice.label}
                  </span>
                  <span className="text-slate-400 tabular-nums">
                    {slice.hits.toLocaleString()}{' '}
                    <span className="text-slate-200 font-semibold">
                      ({slice.pct}%)
                    </span>
                  </span>
                </div>
              ))}
            </div>
          </div>

          {inspectedRule && (
            <div className="pt-3 border-t border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400">Inspected Rule</span>
                <span className="text-cyan-300 font-semibold">
                  {inspectedRule.ruleId} · {inspectedRule.nodeName}
                </span>
              </div>
              <pre className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono text-cyan-300/90 overflow-x-auto leading-snug">
                {inspectedRule.ruleSnippet}
              </pre>
            </div>
          )}
        </div>
      </div>

      {/* Real-Time Rule ID / Protocol Filter, Security Zone Filter Dropdown & CSV Export Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div className="flex flex-col sm:flex-row sm:items-center gap-2 flex-1">
          <div className="relative flex-1 max-w-md">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={tableSearchQuery}
              onChange={(e) => setTableSearchQuery(e.target.value)}
              aria-label="Filter active policy telemetry table by Rule ID or Protocol"
              placeholder="Filter policies by Rule ID or Protocol (e.g. PF-101, TCP, UDP, ESP)..."
              className="w-full bg-slate-950 border border-slate-700/90 rounded-lg pl-8 pr-8 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-400 focus:outline-none focus:border-cyan-400 transition-colors"
            />
            {tableSearchQuery && (
              <button
                type="button"
                onClick={() => setTableSearchQuery('')}
                aria-label="Clear telemetry policy filter"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-100 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <SecurityZoneFilterDropdown
            id="fw-usage-table-zone-filter"
            value={zoneFilter}
            onChange={setZoneFilter}
            counts={{
              total: allEntries.length,
              IT_CAMPUS: zoneEntryCounts.IT_CAMPUS,
              DMZ: zoneEntryCounts.DMZ,
              OT_SUBNETS: zoneEntryCounts.OT_SUBNETS,
            }}
            align="left"
          />
        </div>

        <div className="flex items-center justify-between md:justify-end gap-2.5 shrink-0">
          <span className="text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap">
            {sortedTableEntries.length}/{allEntries.length} rows
          </span>
          <button
            type="button"
            onClick={handleExportTableCsv}
            disabled={sortedTableEntries.length === 0}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 disabled:opacity-50 border border-slate-700 hover:border-cyan-500/70 text-xs font-mono font-semibold text-cyan-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer"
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

      {/* Interactive Pre-Flight Dry-Run Policy Simulator */}
      {showDryRunSim && (
        <FirewallDryRunSimulator
          activeFw={activeFw}
          rules={dryRunEvaluableRules}
          targetedRule={targetedDryRunRule}
          targetedRuleTick={targetedDryRunTick}
          onClose={() => {
            setShowDryRunSim(false);
            setDryRunMatchedRuleId(null);
            setTargetedDryRunRule(null);
          }}
          onMatchedRuleChange={(matchedId) => setDryRunMatchedRuleId(matchedId)}
          onReadyToCommit={() => onSyncNode(activeFw.id)}
          commitButtonLabel="Sync Validated Policy"
        />
      )}

      {/* Compact Active Policy Table with Sortable Columns (Rule ID, Action, Protocol, Hit Count) */}
      <div className="overflow-x-auto rounded-lg bg-slate-950 border border-slate-800 px-2 py-1.5">
        <table className="fw-policy-table-elevated w-full text-left text-xs font-mono">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] text-slate-400">
              <th
                scope="col"
                aria-sort={
                  tableSortColumn === 'ruleId'
                    ? tableSortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleTableSort('ruleId')}
                  className={`inline-flex items-center gap-1 font-semibold cursor-pointer transition-colors ${
                    tableSortColumn === 'ruleId'
                      ? 'text-cyan-300'
                      : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Rule ID</span>
                  {tableSortColumn === 'ruleId' ? (
                    tableSortDirection === 'asc' ? (
                      <ArrowUp className="w-3 h-3 text-cyan-400" />
                    ) : (
                      <ArrowDown className="w-3 h-3 text-cyan-400" />
                    )
                  ) : (
                    <ArrowUpDown className="w-3 h-3 text-slate-500" />
                  )}
                </button>
              </th>
              <th scope="col" className="py-2.5 px-3 whitespace-nowrap">
                Firewall Node
              </th>
              <th
                scope="col"
                aria-sort={
                  tableSortColumn === 'action'
                    ? tableSortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleTableSort('action')}
                  className={`inline-flex items-center gap-1 font-semibold cursor-pointer transition-colors ${
                    tableSortColumn === 'action'
                      ? 'text-cyan-300'
                      : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Action</span>
                  {tableSortColumn === 'action' ? (
                    tableSortDirection === 'asc' ? (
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
                  tableSortColumn === 'protocol'
                    ? tableSortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleTableSort('protocol')}
                  className={`inline-flex items-center gap-1 font-semibold cursor-pointer transition-colors ${
                    tableSortColumn === 'protocol'
                      ? 'text-cyan-300'
                      : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Protocol</span>
                  {tableSortColumn === 'protocol' ? (
                    tableSortDirection === 'asc' ? (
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
                  tableSortColumn === 'hitCount24h'
                    ? tableSortDirection === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                }
                className="py-2.5 px-3 text-right whitespace-nowrap"
              >
                <button
                  type="button"
                  onClick={() => handleTableSort('hitCount24h')}
                  className={`inline-flex items-center justify-end gap-1 font-semibold cursor-pointer transition-colors ml-auto ${
                    tableSortColumn === 'hitCount24h'
                      ? 'text-cyan-300'
                      : 'text-slate-300 hover:text-cyan-200'
                  }`}
                >
                  <span>Hit Count</span>
                  {tableSortColumn === 'hitCount24h' ? (
                    tableSortDirection === 'asc' ? (
                      <ArrowUp className="w-3 h-3 text-cyan-400" />
                    ) : (
                      <ArrowDown className="w-3 h-3 text-cyan-400" />
                    )
                  ) : (
                    <ArrowUpDown className="w-3 h-3 text-slate-500" />
                  )}
                </button>
              </th>
              <th scope="col" className="py-2.5 px-3 text-right whitespace-nowrap">
                Freq (hits/min)
              </th>
              <th scope="col" className="py-2.5 px-3 text-right whitespace-nowrap">
                Share
              </th>
              <th
                scope="col"
                className="py-2.5 px-3 text-right whitespace-nowrap sticky right-0 z-10 bg-slate-950/95 border-l border-slate-800/90"
              >
                Quick Quarantine &amp; Sync
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {sortedTableEntries.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-6 px-4 text-center text-xs text-slate-400 font-sans">
                  <span>
                    No active firewall policies match the current security zone
                    {sourceIpFilter.trim() ? `, source IP/CIDR (${sourceIpFilter.trim()})` : ''}
                    , or Rule ID / Protocol filter.
                  </span>{' '}
                  <button
                    type="button"
                    onClick={() => {
                      setTableSearchQuery('');
                      setSourceIpFilter('');
                      setZoneFilter('ALL');
                      setActionFilter('ALL');
                    }}
                    className="text-cyan-300 hover:text-cyan-200 font-semibold underline cursor-pointer ml-1"
                  >
                    Reset filters
                  </button>
                </td>
              </tr>
            ) : (
              sortedTableEntries.map((entry) => {
                const rowKey = `${entry.nodeId}:${entry.ruleId}`;
                const isSelected =
                  inspectedRule?.nodeId === entry.nodeId &&
                  inspectedRule?.ruleId === entry.ruleId;
                const hitRatio = entry.hitCount24h / maxTableHitCount;
                const hitPct = Math.max(10, Math.min(100, Math.round(hitRatio * 100)));
                const isSurgeOver50k = entry.hitCount24h > HIGH_VOLUME_HIT_THRESHOLD;
                const isHeavyMatch = isSurgeOver50k || hitRatio >= 0.68;
                const isWarmMatch = !isHeavyMatch && hitRatio >= 0.35;

                const isDryRunMatch = dryRunMatchedRuleId === entry.ruleId;
                const matchedSourceIp = resolveEntrySourceIp(entry);
                const isIpQuarantined = effectiveQuarantinedIps.has(matchedSourceIp);

                return (
                  <tr
                    key={rowKey}
                    onClick={() => setSelectedRuleKey(rowKey)}
                    className={`fw-policy-row-interactive cursor-pointer ${
                      entry.action === 'ALLOW' || entry.action === 'PQC_ENCLAVE'
                        ? 'fw-policy-row-allow'
                        : entry.action === 'RATE_LIMIT'
                          ? 'fw-policy-row-audit'
                          : ''
                    } ${
                      isDryRunMatch
                        ? 'fw-policy-row-dryrun-match'
                        : isSurgeOver50k
                          ? 'fw-rule-row-surge'
                          : isSelected
                            ? 'bg-slate-900/90'
                            : ''
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="fw-policy-row-id font-semibold text-slate-100">
                          {entry.ruleId}
                        </span>
                        {isDryRunMatch && (
                          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-cyan-400/80 bg-cyan-950/90 text-cyan-200 text-[9px] font-bold uppercase whitespace-nowrap">
                            <FlaskConical className="w-2.5 h-2.5 text-cyan-300" />
                            <span>Dry-Run Match</span>
                          </span>
                        )}
                        <span
                          className={`px-1.5 py-0.5 rounded border text-[9.5px] font-bold uppercase whitespace-nowrap ${
                            entry.securityZone === 'IT_CAMPUS'
                              ? 'bg-sky-950/70 text-sky-200 border-sky-700/70'
                              : entry.securityZone === 'DMZ'
                                ? 'bg-purple-950/70 text-purple-200 border-purple-700/70'
                                : 'bg-amber-950/70 text-amber-200 border-amber-700/70'
                          }`}
                        >
                          {SECURITY_ZONE_LABELS[entry.securityZone]}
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
                      </div>
                      <div className="text-[11px] font-sans text-slate-300">
                        {entry.ruleName}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                        <span className="text-slate-400">Matched Src:</span>
                        <span
                          className={`px-1.5 py-0.5 rounded border font-semibold tabular-nums ${
                            isIpQuarantined
                              ? 'bg-emerald-950/80 border-emerald-500/75 text-emerald-200'
                              : 'bg-slate-950 border-slate-700/90 text-amber-300'
                          }`}
                        >
                          {matchedSourceIp}
                        </span>
                        {isIpQuarantined ? (
                          <span className="inline-flex items-center gap-1.5">
                            <span
                              data-testid={`fw-usage-inline-quarantined-${entry.ruleId}`}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-950/90 border border-emerald-500/80 text-emerald-200 text-[10px] font-bold uppercase whitespace-nowrap"
                            >
                              <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                              <span>Banned · Global Deny List</span>
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleReleaseIp(matchedSourceIp, entry.ruleId, entry.nodeId);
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
                            data-testid={`fw-usage-inline-quarantine-${entry.ruleId}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleQuarantineIp(
                                matchedSourceIp,
                                entry.ruleId,
                                entry.ruleName,
                                entry.nodeId
                              );
                            }}
                            aria-label={`Quarantine and immediately ban matching source IP ${matchedSourceIp} from policy ${entry.ruleId}`}
                            title={`Immediately ban matching traffic from ${matchedSourceIp} and add to Global Deny List`}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-rose-600 hover:bg-rose-500 border border-rose-400 text-white text-[10px] font-bold shadow-[0_0_12px_rgba(244,63,94,0.42)] transition-all whitespace-nowrap cursor-pointer"
                          >
                            <ShieldBan className="w-3 h-3 shrink-0" />
                            <span>Quarantine &amp; Ban {matchedSourceIp}</span>
                          </button>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                      {entry.nodeName}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className="font-semibold"
                        style={{ color: ACTION_COLORS[entry.action] }}
                      >
                        {ACTION_LABELS[entry.action]}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap text-sky-300 font-semibold">
                      {entry.protocol}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums whitespace-nowrap">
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
                            ? `Exceeds 50,000 matches (${entry.hitCount24h.toLocaleString()} hits · ${hitPct}% of peak)`
                            : `Relative match intensity: ${hitPct}% of highest matched rule`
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
                            {entry.hitCount24h.toLocaleString()}
                          </span>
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
                      <div className="mt-1.5 flex justify-end">
                        <FirewallPolicyRowMiniTrendD3
                          seedKey={`${entry.nodeId}:${entry.ruleId}`}
                          totalHits24h={Math.max(1200, entry.hitCount24h)}
                          ruleId={entry.ruleId}
                          windowMode={usageTrendWindow}
                          showThresholdLine={usageShowThresholdLine}
                          syncedSlotIndex={usageSyncedCrosshairSlot}
                          onSyncSlotChange={setUsageSyncedCrosshairSlot}
                          isSelected={isSelected}
                          onFocusTrend={() => {
                            setSelectedRuleKey(rowKey);
                            window.setTimeout(() => {
                              document
                                .getElementById('fw-usage-volumetric-trend-card')
                                ?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                            }, 40);
                          }}
                        />
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-right text-sky-300 tabular-nums">
                      {entry.hitsPerMin.toFixed(1)}/m
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-400 tabular-nums">
                      {entry.sharePct}%
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap sticky right-0 z-10 bg-slate-950/95 backdrop-blur-sm border-l border-slate-800/80">
                      <div className="flex flex-col items-end gap-1.5">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            data-action="quarantine-source-ip"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleQuarantineIp(
                                matchedSourceIp,
                                entry.ruleId,
                                entry.ruleName,
                                entry.nodeId
                              );
                            }}
                            disabled={isIpQuarantined}
                            aria-label={
                              isIpQuarantined
                                ? `Source IP ${matchedSourceIp} quarantined for policy ${entry.ruleId}`
                                : `Quarantine source IP ${matchedSourceIp} for policy ${entry.ruleId}`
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
                                handleReleaseIp(matchedSourceIp, entry.ruleId, entry.nodeId);
                              }}
                              title={`Release ${matchedSourceIp} from quarantine`}
                              aria-label={`Release quarantined source IP ${matchedSourceIp}`}
                              className="inline-flex items-center gap-1 px-1.5 py-1 rounded-md border border-slate-600 bg-slate-900 hover:bg-slate-800 hover:border-amber-400/70 text-[10px] font-mono font-semibold text-slate-200 hover:text-amber-200 transition-colors cursor-pointer"
                            >
                              <RotateCcw className="w-3 h-3" />
                              <span>Release</span>
                            </button>
                          )}
                        </div>
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              const target =
                                dryRunEvaluableRules.find((r) => r.id === entry.ruleId) ?? null;
                              setTargetedDryRunRule(target);
                              setTargetedDryRunTick((t) => t + 1);
                              setShowDryRunSim(true);
                            }}
                            title={`Run pre-flight dry-run packet simulation targeting ${entry.ruleId}`}
                            className="fw-row-dryrun-trigger inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-700/80 bg-slate-950/75 text-[10px] font-mono font-semibold text-cyan-200 hover:text-cyan-100 whitespace-nowrap cursor-pointer"
                          >
                            <FlaskConical className="w-3 h-3 text-cyan-400" />
                            <span>Dry-Run</span>
                          </button>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onSyncNode(entry.nodeId);
                            }}
                            title="Click to re-synchronize rules on this node"
                            className={`fw-sync-badge fw-policy-status-indicator inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-semibold cursor-pointer ${
                              entry.syncStatus === 'syncing'
                                ? 'fw-sync-badge-syncing bg-cyan-950/70 text-cyan-300 border-cyan-700'
                                : entry.syncStatus === 'drift'
                                  ? 'fw-sync-badge-drift fw-policy-status-drift bg-amber-950/60 text-amber-300 border-amber-700'
                                  : 'fw-sync-badge-synced bg-emerald-950/60 text-emerald-300 border-emerald-800'
                            }`}
                            key={`${rowKey}-${entry.syncStatus}`}
                          >
                            {entry.syncStatus === 'syncing' ? (
                              <RefreshCw className="w-3 h-3 animate-spin" />
                            ) : entry.syncStatus === 'drift' ? (
                              <AlertTriangle className="w-3 h-3" />
                            ) : (
                              <CheckCircle2 className="w-3 h-3" />
                            )}
                            <span>
                              {entry.syncStatus === 'syncing'
                                ? 'Syncing'
                                : entry.syncStatus === 'drift'
                                  ? 'Policy Drift'
                                  : 'Synced'}
                            </span>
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
    </section>
  );
};
