import React, { useMemo, useState } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  FileDown,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Workflow,
  Zap,
} from 'lucide-react';
import { FirewallNode } from '../types/security';
import { useI18n } from '../i18n/translations';
import {
  AdvancedAsnAutoBlockConfig,
  AutoBlockActionMode,
  AutoBlockMatchScope,
  AutoBlockQuarantineTtl,
  AutoBlockRiskThreshold,
  DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG,
  HighRiskAsnCatalogEntry,
  INITIAL_HIGH_RISK_EE_SEA_ASNS,
} from '../data/asnGeofencingCatalog';
import { exportTopologyAndRpkiVectorPdf } from '../utils/exportTopologyVectorPdf';

interface AsnGeofenceRule {
  id: string;
  name: string;
  regions: Array<'EASTERN_EUROPE' | 'SOUTHEAST_ASIA' | 'GLOBAL_BULLETPROOF'>;
  asns: string[];
  action: 'DROP' | 'BGP_RTBH' | 'TARPIT' | 'RATE_LIMIT';
  direction: 'INGRESS' | 'EGRESS' | 'BOTH';
  siemForwarding: boolean;
  n8nTrigger: boolean;
  enabled: boolean;
  createdAt: string;
}

interface AutoBlockAuditRecord {
  id: string;
  timestampUtc: string;
  asn: string;
  country: string;
  region: 'EASTERN_EUROPE' | 'SOUTHEAST_ASIA';
  prefix: string;
  riskLevel: 'CRITICAL' | 'HIGH';
  verdict: 'AUTO_BLOCKED' | 'PASSED_THRESHOLD';
  matchReason: string;
  enforcementTarget: string;
  latencyMs: number;
}

interface AsnGeofencingPolicyPanelProps {
  firewalls: FirewallNode[];
  onInjectIpToTable: (fwId: string, tableName: string, ip: string) => void;
  onSyncFleet: () => void;
}

const INITIAL_GEOFENCE_RULES: AsnGeofenceRule[] = [
  {
    id: 'GEO-ASN-EE-SEA-AUTO-01',
    name: 'Automated Block: High-Risk Eastern Europe & Southeast Asia Autonomous Systems',
    regions: ['EASTERN_EUROPE', 'SOUTHEAST_ASIA'],
    asns: INITIAL_HIGH_RISK_EE_SEA_ASNS.map((a) => a.asn),
    action: 'BGP_RTBH',
    direction: 'BOTH',
    siemForwarding: true,
    n8nTrigger: true,
    enabled: true,
    createdAt: 'Automated Core Policy',
  },
];

const INITIAL_AUTOBLOCK_AUDIT_LOG: AutoBlockAuditRecord[] = [
  {
    id: 'AB-EE-901',
    timestampUtc: new Date(Date.now() - 42_000).toISOString(),
    asn: 'AS49505',
    country: 'RU',
    region: 'EASTERN_EUROPE',
    prefix: '185.220.101.0/24',
    riskLevel: 'CRITICAL',
    verdict: 'AUTO_BLOCKED',
    matchReason: 'Origin + Transit AS_PATH Match · Abuse Score 96',
    enforcementTarget: 'OpenBSD PF <geo_asn_ee_sea_block> + BGP RTBH 65535:666',
    latencyMs: 0.42,
  },
  {
    id: 'AB-SEA-902',
    timestampUtc: new Date(Date.now() - 19_000).toISOString(),
    asn: 'AS131445',
    country: 'KH',
    region: 'SOUTHEAST_ASIA',
    prefix: '103.112.16.0/24',
    riskLevel: 'CRITICAL',
    verdict: 'AUTO_BLOCKED',
    matchReason: 'Origin ASN Match · Phishing & C2 Corridor (Score 95)',
    enforcementTarget: 'Linux nftables/XDP + Splunk HEC mTLS + n8n SOAR',
    latencyMs: 0.37,
  },
];

type SynthesisTarget = 'openbsd_pf' | 'linux_nftables' | 'bgp_rtbh' | 'paloalto_fortinet';

export const AsnGeofencingPolicyPanel: React.FC<AsnGeofencingPolicyPanelProps> = ({
  firewalls,
  onInjectIpToTable,
  onSyncFleet,
}) => {
  const { t } = useI18n();
  const ag = t.asnGeofencing;

  const [asnEntries, setAsnEntries] = useState<HighRiskAsnCatalogEntry[]>(
    INITIAL_HIGH_RISK_EE_SEA_ASNS
  );
  const [rules, setRules] = useState<AsnGeofenceRule[]>(INITIAL_GEOFENCE_RULES);
  const [autoBlockConfig, setAutoBlockConfig] = useState<AdvancedAsnAutoBlockConfig>(
    DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG
  );
  const [autoBlockLog, setAutoBlockLog] = useState<AutoBlockAuditRecord[]>(
    INITIAL_AUTOBLOCK_AUDIT_LOG
  );
  const [regionFilter, setRegionFilter] = useState<'ALL' | 'EASTERN_EUROPE' | 'SOUTHEAST_ASIA'>(
    'ALL'
  );
  const [synthesisTab, setSynthesisTab] = useState<SynthesisTarget>('openbsd_pf');
  const [copiedPolicy, setCopiedPolicy] = useState(false);

  // Add custom ASN geofence rule state
  const [showAddForm, setShowAddForm] = useState(false);
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleRegion, setNewRuleRegion] = useState<'EASTERN_EUROPE' | 'SOUTHEAST_ASIA' | 'BOTH'>(
    'BOTH'
  );
  const [newRuleAsns, setNewRuleAsns] = useState('AS209588, AS141039');
  const [newRuleAction, setNewRuleAction] = useState<AsnGeofenceRule['action']>('DROP');
  const [newRuleDirection, setNewRuleDirection] = useState<AsnGeofenceRule['direction']>('BOTH');

  // Fleet sync, n8n dispatch & PDF export states
  const [isSyncingFleet, setIsSyncingFleet] = useState(false);
  const [isDispatchingN8n, setIsDispatchingN8n] = useState(false);
  const [isExportingPolicyPdf, setIsExportingPolicyPdf] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [lastSyncReceipt, setLastSyncReceipt] = useState<{
    policyRevision: string;
    policySha256: string;
    asnCount: number;
    enforcedFirewalls: number;
    syncedAtUtc: string;
  } | null>(null);
  const [lastN8nNotice, setLastN8nNotice] = useState<string | null>(null);

  const filteredAsns = useMemo(() => {
    if (regionFilter === 'ALL') return asnEntries;
    return asnEntries.filter((entry) => entry.region === regionFilter);
  }, [asnEntries, regionFilter]);

  const effectiveCatalogAsns = useMemo(() => {
    return asnEntries.filter((a) => {
      if (!a.enabled) return false;
      if (autoBlockConfig.riskThreshold === 'CRITICAL_ONLY' && a.riskLevel !== 'CRITICAL') {
        return false;
      }
      return true;
    });
  }, [asnEntries, autoBlockConfig.riskThreshold]);

  const activeBlockedAsns = useMemo(() => {
    const enabledFromCatalog = effectiveCatalogAsns.map((a) => a.asn);
    const enabledFromCustom = rules
      .filter((r) => r.enabled && r.id !== 'GEO-ASN-EE-SEA-AUTO-01')
      .flatMap((r) => r.asns);
    return Array.from(new Set([...enabledFromCatalog, ...enabledFromCustom]));
  }, [effectiveCatalogAsns, rules]);

  const activePrefixes = useMemo(
    () => effectiveCatalogAsns.flatMap((a) => a.samplePrefixes),
    [effectiveCatalogAsns]
  );

  const activeRuleCount = useMemo(() => rules.filter((r) => r.enabled).length, [rules]);

  const toggleAsnEntry = (asn: string) => {
    setAsnEntries((prev) =>
      prev.map((item) => (item.asn === asn ? { ...item, enabled: !item.enabled } : item))
    );
  };

  const toggleRule = (id: string) => {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  };

  const deleteRule = (id: string) => {
    if (id === 'GEO-ASN-EE-SEA-AUTO-01') return;
    setRules((prev) => prev.filter((r) => r.id !== id));
  };

  const handleAddRule = (e: React.FormEvent) => {
    e.preventDefault();
    const parsedAsns = newRuleAsns
      .split(/[\s,;]+/)
      .map((item) => item.trim().toUpperCase())
      .filter((item) => /^AS\d{1,10}$/.test(item));

    if (!newRuleName.trim() || parsedAsns.length === 0) {
      setSyncError('Enter a rule name and at least one valid ASN (e.g. AS49505, AS131445).');
      return;
    }

    setSyncError(null);
    const ruleRegions: AsnGeofenceRule['regions'] =
      newRuleRegion === 'BOTH' ? ['EASTERN_EUROPE', 'SOUTHEAST_ASIA'] : [newRuleRegion];

    const created: AsnGeofenceRule = {
      id: `GEO-ASN-${String(rules.length + 1).padStart(2, '0')}`,
      name: newRuleName.trim(),
      regions: ruleRegions,
      asns: Array.from(new Set(parsedAsns)),
      action: newRuleAction,
      direction: newRuleDirection,
      siemForwarding: true,
      n8nTrigger: true,
      enabled: true,
      createdAt: new Date().toISOString().slice(11, 19) + 'Z',
    };

    setRules((prev) => [created, ...prev]);
    setNewRuleName('');
    setShowAddForm(false);
  };

  const handleRunAutoBlockProbe = () => {
    const sampleCandidates = [
      asnEntries.find((a) => a.asn === 'AS44477'),
      asnEntries.find((a) => a.asn === 'AS45899'),
      asnEntries.find((a) => a.asn === 'AS51167'),
      asnEntries.find((a) => a.asn === 'AS138997'),
    ].filter((x): x is HighRiskAsnCatalogEntry => Boolean(x));

    const now = Date.now();
    const newRecords: AutoBlockAuditRecord[] = sampleCandidates.map((entry, idx) => {
      const meetsRisk =
        autoBlockConfig.riskThreshold === 'HIGH_AND_CRITICAL' || entry.riskLevel === 'CRITICAL';
      const shouldBlock = autoBlockConfig.autoBlockEnabled && entry.enabled && meetsRisk;
      const prefix = entry.samplePrefixes[0] || '185.220.101.0/24';

      if (shouldBlock && autoBlockConfig.autoInjectFirewallTables && firewalls.length > 0) {
        const fw = firewalls[idx % firewalls.length];
        const tableName = fw.activeDynamicTables[0]?.tableName || '<bruteforce>';
        onInjectIpToTable(fw.id, tableName, prefix);
      }

      const targetSummary = [
        autoBlockConfig.actionMode === 'DROP_AND_BGP_RTBH'
          ? 'BGP RTBH 65535:666'
          : autoBlockConfig.actionMode === 'DROP_XDP'
            ? 'Linux eBPF/XDP DROP'
            : 'TARPIT + Rate Limit',
        autoBlockConfig.autoForwardSplunkMtls ? 'Splunk mTLS' : null,
        autoBlockConfig.autoForwardQradarTls ? 'QRadar TLS' : null,
        autoBlockConfig.autoDispatchN8n ? 'n8n SOAR' : null,
      ]
        .filter(Boolean)
        .join(' + ');

      return {
        id: `AB-PROBE-${(now + idx).toString(36).toUpperCase().slice(-5)}`,
        timestampUtc: new Date(now - idx * 350).toISOString(),
        asn: entry.asn,
        country: entry.country,
        region: entry.region,
        prefix,
        riskLevel: entry.riskLevel,
        verdict: shouldBlock ? 'AUTO_BLOCKED' : 'PASSED_THRESHOLD',
        matchReason: shouldBlock
          ? `${autoBlockConfig.matchScope.replace(/_/g, ' ')} · Abuse ${entry.abuseScore} · TTL ${autoBlockConfig.quarantineTtl}`
          : autoBlockConfig.autoBlockEnabled
            ? `Below CRITICAL_ONLY threshold (${entry.riskLevel})`
            : 'Auto-Block Engine paused',
        enforcementTarget: shouldBlock ? targetSummary : 'Monitor Only',
        latencyMs: Number((0.28 + idx * 0.09).toFixed(2)),
      };
    });

    setAutoBlockLog((prev) => [...newRecords, ...prev].slice(0, 14));
  };

  const synthesizedPolicy = useMemo(() => {
    const asNumbers = activeBlockedAsns.map((a) => a.replace(/^AS/, ''));
    const prefixList = activePrefixes.slice(0, 12);
    const ttlComment =
      autoBlockConfig.quarantineTtl === 'PERMANENT'
        ? 'permanent'
        : autoBlockConfig.quarantineTtl.toLowerCase();

    if (synthesisTab === 'openbsd_pf') {
      return `# OpenBSD PF — Automated Regional ASN Geofencing (Eastern Europe & Southeast Asia)
# Rule ID: ${autoBlockConfig.ruleId} · Auto-Block: ${autoBlockConfig.autoBlockEnabled ? 'ENABLED' : 'MANUAL'} · Threshold: ${autoBlockConfig.riskThreshold} · TTL: ${ttlComment}
# Scope: ${autoBlockConfig.matchScope} · Blocked ASNs: ${activeBlockedAsns.length}
table <geo_asn_ee_sea_block> persist { \\
  ${prefixList.join(', ')} \\
}
block drop in quick on egress from <geo_asn_ee_sea_block> to any label "GEO-ASN-EE-SEA-AUTO-DROP"
block drop out quick on egress from any to <geo_asn_ee_sea_block> label "GEO-ASN-EE-SEA-AUTO-EGRESS"
# Auto-expire dynamic entries via pfctl -t geo_asn_ee_sea_block -T expire ${autoBlockConfig.quarantineTtl === '4H' ? '14400' : autoBlockConfig.quarantineTtl === '24H' ? '86400' : '0'}
# Forward alerts via pflog0 -> rsyslog RFC 5425 TLS 1.3 mTLS (QRadar & Splunk HEC + n8n)`;
    }

    if (synthesisTab === 'linux_nftables') {
      return `# Linux nftables + eBPF/XDP — Automated Eastern Europe & Southeast Asia ASN Drop
# Rule: ${autoBlockConfig.ruleId} · Threshold: ${autoBlockConfig.riskThreshold} · TTL: ${ttlComment}
table inet aegiscore_geofence {
  set geo_asn_ee_sea {
    type ipv4_addr
    flags interval${autoBlockConfig.quarantineTtl !== 'PERMANENT' ? ', timeout' : ''}
    ${autoBlockConfig.quarantineTtl !== 'PERMANENT' ? `timeout ${autoBlockConfig.quarantineTtl === '4H' ? '4h' : '24h'}` : '# persistent quarantine'}
    elements = { ${prefixList.join(', ')} }
  }
  chain prerouting_xdp {
    type filter hook prerouting priority raw; policy accept;
    ip saddr @geo_asn_ee_sea log prefix "AEGIS_ASN_AUTO_DROP: " flags all counter drop
    ip daddr @geo_asn_ee_sea log prefix "AEGIS_ASN_AUTO_EGRESS: " flags all counter drop
  }
}`;
    }

    if (synthesisTab === 'bgp_rtbh') {
      const regexPattern =
        autoBlockConfig.matchScope === 'ORIGIN_ONLY'
          ? `_(${asNumbers.join('|')})$`
          : `_(${asNumbers.join('|')})_`;
      return `! FRRouting / Cisco IOS-XR — Automated BGP AS-Path Geofencing & RTBH Blackhole
! Rule: ${autoBlockConfig.ruleId} · Scope: ${autoBlockConfig.matchScope} · Threshold: ${autoBlockConfig.riskThreshold}
bgp as-path access-list GEO_EE_SEA_AUTO_BLOCK deny ${regexPattern}
bgp as-path access-list GEO_EE_SEA_AUTO_BLOCK permit .*

route-map RM_EDGE_ASN_GEOFENCE_IN deny 10
 match as-path GEO_EE_SEA_AUTO_BLOCK
${autoBlockConfig.matchScope === 'RPKI_INVALID_AND_REGION' ? ' match rpki invalid\n' : ''} set community 65535:666 additive ! RFC 7999 Automated BLACKHOLE
!
route-map RM_EDGE_ASN_GEOFENCE_IN permit 100`;
    }

    return `# Palo Alto PAN-OS & FortiGate — Automated External Dynamic List (EDL) & Geo-ASN Policy
# Rule: ${autoBlockConfig.ruleId} · Auto-Block: ${autoBlockConfig.autoBlockEnabled ? 'ENABLED' : 'PAUSED'} · Threshold: ${autoBlockConfig.riskThreshold}
set shared objects external-list EDL-ASN-EE-SEA-AUTO type ip url https://aegiscore.soc.internal/feeds/geo-asn-ee-sea.txt recurring five-minute
set rulebase security rules AutoBlock-EE-SEA-ASN from untrust source EDL-ASN-EE-SEA-AUTO to any action drop log-end yes

# FortiGate CLI Equivalent:
config firewall policy
  edit 9401
    set name "${autoBlockConfig.ruleId}"
    set srcintf "wan1"
    set dstintf "any"
    set srcaddr "EDL_GEO_ASN_EE_SEA_AUTO"
    set action deny
    set logtraffic all
  next
end`;
  }, [activeBlockedAsns, activePrefixes, synthesisTab, autoBlockConfig]);

  const handlePushToFleet = async () => {
    setIsSyncingFleet(true);
    setSyncError(null);
    try {
      const res = await fetch('/api/firewall/asn-geofencing/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ruleId: autoBlockConfig.ruleId,
          ruleName: autoBlockConfig.ruleName,
          regions: ['EASTERN_EUROPE', 'SOUTHEAST_ASIA'],
          asns: activeBlockedAsns,
          action: autoBlockConfig.actionMode,
          direction: 'BOTH',
          targetFirewalls: firewalls.length,
          autoBlockEnabled: autoBlockConfig.autoBlockEnabled,
          riskThreshold: autoBlockConfig.riskThreshold,
          matchScope: autoBlockConfig.matchScope,
          quarantineTtl: autoBlockConfig.quarantineTtl,
          siemAutoForward:
            autoBlockConfig.autoForwardSplunkMtls || autoBlockConfig.autoForwardQradarTls,
          n8nAutoTrigger: autoBlockConfig.autoDispatchN8n,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        policyRevision?: string;
        policySha256?: string;
        asnCount?: number;
        enforcedFirewalls?: number;
        syncedAtUtc?: string;
      };
      if (!res.ok || !data.policyRevision) {
        setSyncError(data.error || 'Failed to synchronize ASN geofencing policy.');
        return;
      }

      const sampleIps = activePrefixes.slice(0, 4);
      firewalls.slice(0, 4).forEach((fw, idx) => {
        const targetTable = fw.activeDynamicTables[0]?.tableName || '<bruteforce>';
        if (sampleIps[idx % sampleIps.length]) {
          onInjectIpToTable(fw.id, targetTable, sampleIps[idx % sampleIps.length]);
        }
      });
      onSyncFleet();

      setLastSyncReceipt({
        policyRevision: data.policyRevision,
        policySha256: data.policySha256 || '',
        asnCount: data.asnCount ?? activeBlockedAsns.length,
        enforcedFirewalls: data.enforcedFirewalls ?? firewalls.length,
        syncedAtUtc: data.syncedAtUtc || new Date().toISOString(),
      });
    } catch {
      setSyncError('Network error while pushing ASN geofencing policy to server.');
    } finally {
      setIsSyncingFleet(false);
    }
  };

  const handleTriggerN8nAlert = async () => {
    setIsDispatchingN8n(true);
    setLastN8nNotice(null);
    try {
      const res = await fetch('/api/siem/n8n/dispatch-workflow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          webhookUrl: 'https://n8n.soc.example.com/webhook/aegiscore-siem-mtls',
          workflowName: 'AegisCore-ASN-Geofence-EE-SEA-AutoBlock',
          triggerMode: 'ASN_GEOFENCE_BLOCK',
          targetNodes: ['splunk_hec_mtls', 'qradar_syslog_tls', 'firewall_asn_block'],
          mtlsEnabled: true,
          hmacEnabled: true,
          clientCertCn: 'aegiscore-n8n-webhook.soc.internal',
          geofenceContext: {
            ruleId: autoBlockConfig.ruleId,
            regions: ['EASTERN_EUROPE', 'SOUTHEAST_ASIA'],
            riskThreshold: autoBlockConfig.riskThreshold,
            matchScope: autoBlockConfig.matchScope,
            quarantineTtl: autoBlockConfig.quarantineTtl,
            blockedAsnCount: activeBlockedAsns.length,
            asns: activeBlockedAsns,
          },
          events: activePrefixes.slice(0, 4).map((prefix, idx) => ({
            id: `ASN-GEO-AUTO-${idx + 1}`,
            platform: 'OpenBSD PF / BGP RTBH',
            severity: 'critical',
            action: autoBlockConfig.actionMode,
            srcIp: prefix,
            dstIp: '0.0.0.0/0',
            message: `Auto-blocked high-risk regional ASN traffic (${activeBlockedAsns[idx] || 'AS49505'})`,
          })),
        }),
      });
      const data = (await res.json()) as {
        executionId?: string;
        receipt?: { sha256Digest: string };
        error?: string;
      };
      if (!res.ok || !data.executionId) {
        setLastN8nNotice(data.error || 'n8n workflow trigger failed.');
        return;
      }
      setLastN8nNotice(
        `n8n workflow ${data.executionId} dispatched to Splunk HEC (mTLS), QRadar (RFC 5425), and Firewall Fleet · SHA-256 ${data.receipt?.sha256Digest || ''}`
      );
    } catch {
      setLastN8nNotice('Unable to contact n8n workflow dispatch endpoint.');
    } finally {
      setIsDispatchingN8n(false);
    }
  };

  const handleExportPolicyBriefingPdf = async () => {
    setIsExportingPolicyPdf(true);
    try {
      const result = await exportTopologyAndRpkiVectorPdf({
        briefingTitle: 'Executive Regional ASN Geofencing Auto-Block Briefing',
        activeTopologyLabel: `${autoBlockConfig.ruleId} · Eastern Europe & Southeast Asia`,
        firewallFleetCount: firewalls.length,
        autoBlockConfig,
        blockedAsns: effectiveCatalogAsns,
        theme: 'executive_dark',
      });
      setLastN8nNotice(
        `Exported executive vector PDF ${result.filename} (${result.pageCount} pages · SHA-256 ${result.digest})`
      );
    } finally {
      setIsExportingPolicyPdf(false);
    }
  };

  const handleCopyPolicy = () => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(synthesizedPolicy);
    }
    setCopiedPolicy(true);
    setTimeout(() => setCopiedPolicy(false), 2000);
  };

  const autoBlockedEventCount = useMemo(
    () => autoBlockLog.filter((item) => item.verdict === 'AUTO_BLOCKED').length,
    [autoBlockLog]
  );

  return (
    <div className="space-y-6">
      {/* Header & KPI Summary */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-rose-400 font-semibold">{ag.kicker}</span>
              <span aria-hidden="true">·</span>
              <span className={autoBlockConfig.autoBlockEnabled ? 'text-emerald-400' : 'text-amber-300'}>
                {autoBlockConfig.ruleId}{' '}
                {autoBlockConfig.autoBlockEnabled ? ag.statusEnforcing : ag.statusPaused}
              </span>
            </div>
            <h2 className="text-lg sm:text-xl font-bold text-slate-100 flex items-center gap-2">
              <Globe className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>{ag.title}</span>
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 max-w-3xl leading-relaxed">
              {ag.subtitle}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleExportPolicyBriefingPdf()}
              disabled={isExportingPolicyPdf}
              className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
            >
              {isExportingPolicyPdf ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <FileDown className="w-3.5 h-3.5" />
              )}
              <span>{ag.exportBriefingPdf}</span>
            </button>

            <button
              type="button"
              onClick={() => setShowAddForm((prev) => !prev)}
              className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              <span>{ag.addRuleButton}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleTriggerN8nAlert()}
              disabled={isDispatchingN8n}
              className="px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-orange-700/70 text-orange-300 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <Workflow className="w-3.5 h-3.5 text-orange-400" />
              <span>{isDispatchingN8n ? 'Triggering...' : ag.triggerN8nAlert}</span>
            </button>

            <button
              type="button"
              onClick={() => void handlePushToFleet()}
              disabled={isSyncingFleet}
              className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isSyncingFleet ? 'animate-spin' : ''}`} />
              <span>{isSyncingFleet ? ag.pushing : ag.pushToFleet}</span>
            </button>
          </div>
        </div>

        {/* 4-Column Tabular KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 font-mono tabular-nums">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{ag.activeRulesMetric}</div>
            <div className="text-xl font-bold text-emerald-400 mt-1">
              {activeRuleCount} / {rules.length}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {ag.regionEasternEurope} · {ag.regionSoutheastAsia}
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{ag.blockedAsnsMetric}</div>
            <div className="text-xl font-bold text-rose-400 mt-1">
              {activeBlockedAsns.length} ASNs
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {autoBlockConfig.riskThreshold === 'CRITICAL_ONLY'
                ? 'Critical-only threshold'
                : '6 EE · 6 SEA baseline'}
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{ag.coveredPrefixesMetric}</div>
            <div className="text-xl font-bold text-cyan-300 mt-1">
              {activePrefixes.length} CIDRs
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              Auto-blocked flows: {autoBlockedEventCount}
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{ag.enforcementTargetMetric}</div>
            <div className="text-xl font-bold text-slate-100 mt-1">
              {firewalls.length} nodes
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              PF · nftables · BGP · Splunk · QRadar
            </div>
          </div>
        </div>

        {/* Advanced Automated ASN Geofencing Engine Controls */}
        <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div className="space-y-0.5">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                <span className="text-cyan-400 font-semibold">{ag.autoBlockEngineTitle}</span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span
                  className={
                    autoBlockConfig.autoBlockEnabled
                      ? 'text-emerald-400 font-semibold'
                      : 'text-amber-300 font-semibold'
                  }
                >
                  {autoBlockConfig.autoBlockEnabled ? 'AUTO-BLOCK ACTIVE' : 'MANUAL REVIEW ONLY'}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Automatically intercepts ingress &amp; transit traffic from high-risk Eastern Europe and Southeast Asia autonomous systems in sub-millisecond hardware/BGP paths.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleRunAutoBlockProbe}
                className="px-3 py-1.5 rounded-lg bg-rose-950/70 hover:bg-rose-900/70 border border-rose-800 text-rose-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Zap className="w-3.5 h-3.5 text-rose-400" />
                <span>{ag.runAutoBlockProbe}</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    autoBlockEnabled: !prev.autoBlockEnabled,
                  }))
                }
                className={`px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold whitespace-nowrap cursor-pointer transition-colors ${
                  autoBlockConfig.autoBlockEnabled
                    ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                {autoBlockConfig.autoBlockEnabled ? 'Disable Auto-Block' : 'Enable Auto-Block'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 text-xs font-mono">
            <label className="space-y-1">
              <span className="text-[11px] text-slate-400 block">Risk Threshold</span>
              <select
                value={autoBlockConfig.riskThreshold}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    riskThreshold: e.target.value as AutoBlockRiskThreshold,
                  }))
                }
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 cursor-pointer"
              >
                <option value="HIGH_AND_CRITICAL">HIGH &amp; CRITICAL (All EE/SEA)</option>
                <option value="CRITICAL_ONLY">CRITICAL ONLY (Abuse &ge; 93)</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-[11px] text-slate-400 block">AS_PATH Inspection Scope</span>
              <select
                value={autoBlockConfig.matchScope}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    matchScope: e.target.value as AutoBlockMatchScope,
                  }))
                }
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 cursor-pointer"
              >
                <option value="ORIGIN_AND_TRANSIT">Origin + Transit AS_PATH</option>
                <option value="ORIGIN_ONLY">Origin ASN Only</option>
                <option value="RPKI_INVALID_AND_REGION">RPKI Invalid + High-Risk Region</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-[11px] text-slate-400 block">Automated Action</span>
              <select
                value={autoBlockConfig.actionMode}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    actionMode: e.target.value as AutoBlockActionMode,
                  }))
                }
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-rose-300 cursor-pointer"
              >
                <option value="DROP_AND_BGP_RTBH">DROP + BGP RTBH (65535:666)</option>
                <option value="DROP_XDP">DROP + Linux eBPF/XDP</option>
                <option value="TARPIT_RATE_LIMIT">TARPIT + Rate Limit</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-[11px] text-slate-400 block">Quarantine TTL</span>
              <select
                value={autoBlockConfig.quarantineTtl}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    quarantineTtl: e.target.value as AutoBlockQuarantineTtl,
                  }))
                }
                className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-cyan-300 cursor-pointer"
              >
                <option value="24H">24 Hours (Auto-Rotate)</option>
                <option value="4H">4 Hours (Short Quarantine)</option>
                <option value="PERMANENT">Permanent Deny Table</option>
              </select>
            </label>
          </div>

          {/* Pipeline Fan-Out Toggles */}
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-300">
            <span className="text-slate-500">Auto-Enforcement Fan-Out:</span>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoBlockConfig.autoInjectFirewallTables}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    autoInjectFirewallTables: e.target.checked,
                  }))
                }
                className="accent-cyan-400 cursor-pointer"
              />
              <span>Dynamic Firewall Tables</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoBlockConfig.autoForwardSplunkMtls}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    autoForwardSplunkMtls: e.target.checked,
                  }))
                }
                className="accent-cyan-400 cursor-pointer"
              />
              <span>Splunk HEC (TLS 1.3 mTLS)</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoBlockConfig.autoForwardQradarTls}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    autoForwardQradarTls: e.target.checked,
                  }))
                }
                className="accent-cyan-400 cursor-pointer"
              />
              <span>IBM QRadar (RFC 5425)</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={autoBlockConfig.autoDispatchN8n}
                onChange={(e) =>
                  setAutoBlockConfig((prev) => ({
                    ...prev,
                    autoDispatchN8n: e.target.checked,
                  }))
                }
                className="accent-cyan-400 cursor-pointer"
              />
              <span>n8n SOAR Webhook</span>
            </label>
          </div>
        </div>

        {/* Add Custom Rule Inline Form */}
        {showAddForm && (
          <form
            onSubmit={handleAddRule}
            className="rounded-lg bg-slate-950 border border-slate-800 p-4 space-y-3 text-xs font-mono"
          >
            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <div className="md:col-span-4 space-y-1">
                <label className="text-slate-400 block">Rule Name</label>
                <input
                  type="text"
                  value={newRuleName}
                  onChange={(e) => setNewRuleName(e.target.value)}
                  placeholder={ag.ruleNamePlaceholder}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div className="md:col-span-4 space-y-1">
                <label className="text-slate-400 block">Target ASNs</label>
                <input
                  type="text"
                  value={newRuleAsns}
                  onChange={(e) => setNewRuleAsns(e.target.value)}
                  placeholder={ag.asnInputPlaceholder}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-cyan-300 focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div className="md:col-span-2 space-y-1">
                <label className="text-slate-400 block">Region</label>
                <select
                  value={newRuleRegion}
                  onChange={(e) => setNewRuleRegion(e.target.value as typeof newRuleRegion)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100 cursor-pointer"
                >
                  <option value="BOTH">EE + SEA</option>
                  <option value="EASTERN_EUROPE">{ag.regionEasternEurope}</option>
                  <option value="SOUTHEAST_ASIA">{ag.regionSoutheastAsia}</option>
                </select>
              </div>
              <div className="md:col-span-2 space-y-1">
                <label className="text-slate-400 block">Action</label>
                <select
                  value={newRuleAction}
                  onChange={(e) => setNewRuleAction(e.target.value as typeof newRuleAction)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-rose-300 cursor-pointer"
                >
                  <option value="DROP">DROP</option>
                  <option value="BGP_RTBH">BGP RTBH</option>
                  <option value="TARPIT">TARPIT</option>
                  <option value="RATE_LIMIT">RATE LIMIT</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800">
              <div className="flex items-center gap-3 text-[11px] text-slate-400">
                <span>Direction:</span>
                {(['BOTH', 'INGRESS', 'EGRESS'] as const).map((dir) => (
                  <label
                    key={dir}
                    className="inline-flex items-center gap-1 cursor-pointer text-slate-200"
                  >
                    <input
                      type="radio"
                      name="asn-dir"
                      checked={newRuleDirection === dir}
                      onChange={() => setNewRuleDirection(dir)}
                      className="accent-cyan-400 cursor-pointer"
                    />
                    <span>{dir}</span>
                  </label>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowAddForm(false)}
                  className="px-3 py-1.5 text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  {ag.cancel}
                </button>
                <button
                  type="submit"
                  className="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold cursor-pointer"
                >
                  {ag.saveRule}
                </button>
              </div>
            </div>
          </form>
        )}

        {/* Sync & n8n Feedback Banners */}
        {syncError && (
          <div
            role="alert"
            className="rounded-lg bg-rose-950/30 border border-rose-800/80 px-3.5 py-2.5 text-xs font-mono text-rose-300"
          >
            {syncError}
          </div>
        )}

        {lastSyncReceipt && (
          <div className="rounded-lg bg-slate-950 border border-emerald-800/80 px-4 py-3 text-xs font-mono flex flex-wrap items-center justify-between gap-2 tabular-nums">
            <span className="inline-flex items-center gap-2 text-emerald-400 font-semibold">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>
                Policy {lastSyncReceipt.policyRevision} enforced on{' '}
                {lastSyncReceipt.enforcedFirewalls} firewalls ({lastSyncReceipt.asnCount} ASNs)
              </span>
            </span>
            <span className="text-slate-400">SHA-256 {lastSyncReceipt.policySha256}</span>
          </div>
        )}

        {lastN8nNotice && (
          <div className="rounded-lg bg-slate-950 border border-orange-800/80 px-4 py-3 text-xs font-mono flex items-center gap-2 text-orange-300">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{lastN8nNotice}</span>
          </div>
        )}
      </div>

      {/* Live Automated ASN Block Enforcement Audit Log */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="inline-flex items-center gap-1.5 text-slate-200 font-semibold">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span>Live Automated EE/SEA ASN Block Enforcement Log</span>
          </span>
          <span className="text-slate-400 tabular-nums">
            {autoBlockedEventCount} auto-blocked · {autoBlockConfig.matchScope.replace(/_/g, ' ')}
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead className="text-[11px] text-slate-400 border-b border-slate-800 bg-slate-950/60">
              <tr>
                <th className="py-2 px-4 font-medium">UTC Time</th>
                <th className="py-2 px-3 font-medium">ASN / Region</th>
                <th className="py-2 px-3 font-medium">Prefix</th>
                <th className="py-2 px-3 font-medium">Match Reason</th>
                <th className="py-2 px-3 font-medium">Enforcement Pipeline</th>
                <th className="py-2 px-4 font-medium text-right">Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {autoBlockLog.slice(0, 6).map((item) => (
                <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-2 px-4 text-slate-400 whitespace-nowrap">
                    {item.timestampUtc.slice(11, 19)}Z · {item.latencyMs}ms
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span className="font-bold text-slate-100">{item.asn}</span>{' '}
                    <span className="text-slate-400">
                      ({item.country} · {item.region === 'EASTERN_EUROPE' ? 'EE' : 'SEA'})
                    </span>
                  </td>
                  <td className="py-2 px-3 text-cyan-300 whitespace-nowrap">{item.prefix}</td>
                  <td className="py-2 px-3 text-slate-300 font-sans text-[11px]">
                    {item.matchReason}
                  </td>
                  <td className="py-2 px-3 text-slate-400 text-[11px]">{item.enforcementTarget}</td>
                  <td className="py-2 px-4 text-right whitespace-nowrap">
                    <span
                      className={
                        item.verdict === 'AUTO_BLOCKED'
                          ? 'text-rose-400 font-bold'
                          : 'text-amber-300 font-semibold'
                      }
                    >
                      {item.verdict === 'AUTO_BLOCKED' ? 'AUTO-BLOCKED' : 'MONITORED'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Active Geofencing Rules Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400">
          <span className="inline-flex items-center gap-1.5 text-slate-200 font-semibold">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            <span>Active ASN Geofencing Rules</span>
          </span>
          <span className="tabular-nums">{rules.length} configured</span>
        </div>
        <div className="divide-y divide-slate-800/80">
          {rules.map((rule) => (
            <div
              key={rule.id}
              className="px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
            >
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span className="text-cyan-400 font-semibold">{rule.id}</span>
                  <span aria-hidden="true">·</span>
                  <span className="text-rose-400 font-semibold">{rule.action}</span>
                  <span aria-hidden="true">·</span>
                  <span>{rule.direction}</span>
                  <span aria-hidden="true">·</span>
                  <span className="text-slate-300">
                    {rule.regions
                      .map((r) =>
                        r === 'EASTERN_EUROPE'
                          ? ag.regionEasternEurope
                          : r === 'SOUTHEAST_ASIA'
                            ? ag.regionSoutheastAsia
                            : r
                      )
                      .join(' + ')}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="text-emerald-400">Splunk mTLS · QRadar · n8n</span>
                </div>
                <div className="text-sm font-semibold text-slate-100">{rule.name}</div>
                <div className="text-[11px] font-mono text-slate-400 truncate">
                  ASNs ({rule.asns.length}): {rule.asns.join(', ')}
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => toggleRule(rule.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border whitespace-nowrap cursor-pointer transition-colors ${
                    rule.enabled
                      ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                      : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {rule.enabled ? ag.statusEnforcing : ag.statusPaused}
                </button>
                {rule.id !== 'GEO-ASN-EE-SEA-AUTO-01' && (
                  <button
                    type="button"
                    onClick={() => deleteRule(rule.id)}
                    aria-label={`Remove ${rule.name}`}
                    className="p-1.5 text-slate-500 hover:text-rose-400 cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 12-Col Split: High-Risk ASN Catalog (Left) + Multi-OS Policy Synthesis (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
              {(
                [
                  { id: 'ALL', label: `${ag.regionAllBlocked} (${asnEntries.length})` },
                  {
                    id: 'EASTERN_EUROPE',
                    label: `${ag.regionEasternEurope} (${asnEntries.filter((a) => a.region === 'EASTERN_EUROPE').length})`,
                  },
                  {
                    id: 'SOUTHEAST_ASIA',
                    label: `${ag.regionSoutheastAsia} (${asnEntries.filter((a) => a.region === 'SOUTHEAST_ASIA').length})`,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRegionFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                    regionFilter === tab.id
                      ? 'bg-cyan-400 text-slate-950 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {filteredAsns.filter((a) => a.enabled).length} / {filteredAsns.length} blocked
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono tabular-nums">
              <thead className="text-[11px] text-slate-400 border-b border-slate-800 bg-slate-950/60">
                <tr>
                  <th className="py-2.5 px-3 font-medium">ASN / Country</th>
                  <th className="py-2.5 px-3 font-medium">Region &amp; Threat Profile</th>
                  <th className="py-2.5 px-3 font-medium">Sample CIDRs</th>
                  <th className="py-2.5 px-3 font-medium text-right">Policy</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredAsns.map((entry) => {
                  const excludedByThreshold =
                    autoBlockConfig.riskThreshold === 'CRITICAL_ONLY' &&
                    entry.riskLevel !== 'CRITICAL';
                  return (
                    <tr key={entry.asn} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-2.5 px-3 align-top whitespace-nowrap">
                        <div className="font-bold text-slate-100">{entry.asn}</div>
                        <div className="text-[11px] text-slate-400">
                          {entry.country} ·{' '}
                          <span
                            className={
                              entry.riskLevel === 'CRITICAL' ? 'text-rose-400' : 'text-amber-300'
                            }
                          >
                            {entry.riskLevel} ({entry.abuseScore})
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top">
                        <div className="text-slate-200 font-sans font-medium text-xs">
                          {entry.org}
                        </div>
                        <div className="text-[11px] text-slate-400 font-sans mt-0.5 leading-snug">
                          {entry.threatProfile}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top text-[11px] text-cyan-300 whitespace-nowrap">
                        {entry.samplePrefixes.map((p) => (
                          <div key={p}>{p}</div>
                        ))}
                      </td>
                      <td className="py-2.5 px-3 align-top text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => toggleAsnEntry(entry.asn)}
                          className={`px-2.5 py-1 rounded-md text-[11px] font-semibold border cursor-pointer transition-colors ${
                            entry.enabled && !excludedByThreshold
                              ? 'bg-rose-950/70 border-rose-700 text-rose-300'
                              : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {!entry.enabled
                            ? 'Allow'
                            : excludedByThreshold
                              ? 'Below Thr.'
                              : 'AUTO-DROP'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Multi-OS Policy Synthesis */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <h3 className="text-sm font-bold text-slate-100">{ag.multiOsSynthesisTitle}</h3>
            <button
              type="button"
              onClick={handleCopyPolicy}
              className="text-xs font-mono text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
            >
              {copiedPolicy ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Policy</span>
                </>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
            {(
              [
                { id: 'openbsd_pf', label: 'OpenBSD PF' },
                { id: 'linux_nftables', label: 'Linux nftables' },
                { id: 'bgp_rtbh', label: 'BGP RTBH' },
                { id: 'paloalto_fortinet', label: 'PAN-OS / FortiGate' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSynthesisTab(tab.id)}
                className={`px-2.5 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                  synthesisTab === tab.id
                    ? 'bg-cyan-400 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed max-h-[380px]">
            {synthesizedPolicy}
          </pre>
        </div>
      </div>
    </div>
  );
};
