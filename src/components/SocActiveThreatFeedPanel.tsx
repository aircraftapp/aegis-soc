import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  Globe,
  KeyRound,
  Layers,
  Play,
  Radio,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { SoarPlaybook, TelemetryEvent } from '../types/security';
import { INITIAL_IOCS } from './ThreatIntelFeed';
import { THREE_AUTOMATED_PLAYBOOKS } from '../data/mockSecurityData';
import { normalizeToZuluStamp } from '../utils/zuluTime';
import {
  ArtexIocMapping,
  correlateIocToArtexControl,
} from '../utils/artexDefenseFramework';

export type ThreatFeedIocType = 'IPv4' | 'Domain' | 'SHA-256' | 'Open-Source HSM';

export interface ActiveThreatFeedItem {
  id: string;
  indicator: string;
  type: ThreatFeedIocType;
  severity: 'critical' | 'high' | 'medium';
  feedSource: string;
  threatActor: string;
  device: string;
  platform: string;
  hits: number;
  lastSeen: string;
  latestEventMessage: string;
  mitreTactic: string;
  mitreTechniqueId: string;
  mitreTechniqueName: string;
  mitreDescription: string;
  artexMapping: ArtexIocMapping;
  suggestedPlaybook: {
    id: string;
    title: string;
    estimatedSeconds: number;
    objective: string;
    steps: { phase: string; action: string; target: string }[];
  };
}

interface SocActiveThreatFeedPanelProps {
  telemetryEvents: TelemetryEvent[];
  playbooks?: SoarPlaybook[];
  onExecuteSoarRemediation: () => void;
  onNavigateTab: (tab: any) => void;
  isSoarExecuting: boolean;
}

const THALES_HSM_PLAYBOOK = {
  id: 'PB-SOAR-HSM-04',
  title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Isolation & HA Partition Failover',
  estimatedSeconds: 4.2,
  objective:
    'Isolate unauthorized PKCS#11 client sessions before the 10-attempt zeroization threshold trips, pin NTLS mutual-TLS certificates, and fail over signing quorum to healthy HA standby.',
  steps: [
    {
      phase: 'Containment',
      action: 'Block offending PKCS#11 client IP on OpenBSD PF & VLAN-9 HSM management ACL (TCP/1792)',
      target: 'obsd-gw-edge-alpha / VLAN-9',
    },
    {
      phase: 'HSM Governance',
      action: 'Verify PED tamper sensor state and freeze Crypto Officer retries via nethsm-cli info && softhsm2-util --show-slots',
      target: 'oss-hsm-eu-vault01',
    },
    {
      phase: 'Recovery',
      action: 'Re-pin NTLS client certificates, resync NTP stratum-1 clock, and promote oss-hsm-ha-standby02 for ML-DSA-65 signing',
      target: 'EU-PQC-HA01 Cluster',
    },
  ],
};

function resolvePlaybookSummary(
  playbookId: string,
  playbooks: SoarPlaybook[]
): ActiveThreatFeedItem['suggestedPlaybook'] {
  if (playbookId === 'PB-SOAR-HSM-04') {
    return THALES_HSM_PLAYBOOK;
  }
  const sourceList = playbooks.length > 0 ? playbooks : THREE_AUTOMATED_PLAYBOOKS;
  const matched = sourceList.find((p) => p.playbookId === playbookId) || sourceList[0];

  if (!matched) {
    return THALES_HSM_PLAYBOOK;
  }

  return {
    id: matched.playbookId,
    title: matched.title,
    estimatedSeconds: matched.estimatedContainmentSeconds,
    objective: matched.objective,
    steps: matched.steps.slice(0, 4).map((s) => ({
      phase: s.phase,
      action: s.name,
      target: s.targetPlatform,
    })),
  };
}

function parseMitre(
  techniqueRaw?: string,
  tacticRaw?: string
): { tactic: string; id: string; name: string } {
  const tactic = tacticRaw || 'Command and Control';
  if (!techniqueRaw) {
    return {
      tactic,
      id: 'T1071.001',
      name: 'Application Layer Protocol: Web Protocols',
    };
  }
  const match = techniqueRaw.match(/(T\d{4}(?:\.\d{3})?)\s*[-–:]?\s*(.*)/);
  if (match) {
    return {
      tactic,
      id: match[1],
      name: match[2]?.trim() || 'Adversary Telemetry Match',
    };
  }
  return { tactic, id: 'T1071', name: techniqueRaw };
}

export const SocActiveThreatFeedPanel: React.FC<SocActiveThreatFeedPanelProps> = ({
  telemetryEvents,
  playbooks = [],
  onExecuteSoarRemediation,
  onNavigateTab,
  isSoarExecuting,
}) => {
  const [typeFilter, setTypeFilter] = useState<'ALL' | ThreatFeedIocType>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedItem, setSelectedItem] = useState<ActiveThreatFeedItem | null>(null);
  const [modalTab, setModalTab] = useState<'overview' | 'artex'>('overview');
  const [appliedArtexControls, setAppliedArtexControls] = useState<Record<string, boolean>>({});
  const [copiedValue, setCopiedValue] = useState(false);

  useEffect(() => {
    if (!selectedItem) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSelectedItem(null);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedItem]);

  // Correlate real-time telemetryEvents with INITIAL_IOCS (IPs, domains, hashes, and Open-Source HSM (Nitrokey NetHSM / CrypTech) faults)
  const feedItems = useMemo<ActiveThreatFeedItem[]>(() => {
    const map = new Map<string, ActiveThreatFeedItem>();
    const iocByValue = new Map(INITIAL_IOCS.map((i) => [i.indicatorValue, i]));

    const upsert = (item: Omit<ActiveThreatFeedItem, 'artexMapping'>) => {
      const existing = map.get(item.id);
      if (existing) {
        existing.hits += 1;
        return;
      }
      const artexMapping = correlateIocToArtexControl({
        type: item.type,
        severity: item.severity,
        mitreTechniqueId: item.mitreTechniqueId,
        mitreTactic: item.mitreTactic,
        device: item.device,
        latestEventMessage: item.latestEventMessage,
        indicator: item.indicator,
      });
      map.set(item.id, { ...item, artexMapping });
    };

    for (const evt of telemetryEvents) {
      if (evt.severity === 'info' && evt.action === 'PASS') continue;

      const zuluStamp = normalizeToZuluStamp(evt.timestamp);
      const mitre = parseMitre(evt.mitreTechnique, evt.mitreTactic);

      // 1. Open-Source HSM (Nitrokey NetHSM / CrypTech) Hardware / PKCS#11 / NTLS problems
      if (
        evt.platform === 'OpenHSM' ||
        evt.device.toLowerCase().includes('oss-hsm') ||
        evt.message.toLowerCase().includes('open-source hsm')
      ) {
        const isTamper =
          evt.message.toLowerCase().includes('tamper') ||
          evt.message.toLowerCase().includes('c_login') ||
          evt.message.toLowerCase().includes('zeroization');

        const indicator = isTamper
          ? `${evt.device}::Slot-0 (PED Tamper / PKCS#11)`
          : `${evt.device}::EU-PQC-HA01 (NTLS Cert / Clock Drift)`;

        upsert({
          id: `hsm-${isTamper ? 'tamper' : 'ntls'}-${evt.device}`,
          indicator,
          type: 'Open-Source HSM',
          severity: evt.severity === 'critical' ? 'critical' : 'high',
          feedSource: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Audit',
          threatActor: isTamper
            ? 'Unauthorized PKCS#11 Client (10.200.9.42)'
            : 'HA Quorum / NTLS Pinning Fault',
          device: evt.device,
          platform: evt.platform,
          hits: 1,
          lastSeen: zuluStamp,
          latestEventMessage: evt.message,
          mitreTactic: isTamper ? 'Credential Access' : 'Impact',
          mitreTechniqueId: isTamper ? 'T1110.001' : 'T1489',
          mitreTechniqueName: isTamper
            ? 'Brute Force: Crypto Officer PKCS#11 Login Spray'
            : 'Service Stop: HSM Root Key Signing Degradation',
          mitreDescription: isTamper
            ? 'Repeated failed PKCS#11 C_Login authentication attempts and PED sensor pre-trip risk triggering hardware partition zeroization of PQC root signing keys.'
            : 'NTLS mutual-TLS certificate mismatch combined with HSM clock drift prevents ML-DSA-65 / ML-KEM-1024 envelope wrapping across the sovereign cluster.',
          suggestedPlaybook: resolvePlaybookSummary('PB-SOAR-HSM-04', playbooks),
        });
        continue;
      }

      // 2. Fileless / Binary SHA-256 Hash IOCs extracted from EDR LSM events
      if (
        evt.platform === 'EDR' ||
        evt.message.toLowerCase().includes('memfd_create') ||
        evt.message.toLowerCase().includes('sha256:') ||
        evt.message.toLowerCase().includes('ptrace')
      ) {
        const isMemfd = evt.message.toLowerCase().includes('memfd_create');
        const hashVal = isMemfd
          ? 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
          : '9f84b2c1e04a7183c2019be55fa8812c4d90a13e6b17a5f98204c7e1a390d712';

        upsert({
          id: `hash-${hashVal.slice(0, 12)}`,
          indicator: hashVal,
          type: 'SHA-256',
          severity: evt.severity === 'critical' ? 'critical' : 'high',
          feedSource: 'AegisCore EDR LSM / YARA',
          threatActor: isMemfd ? 'Fileless In-Memory Shell Loader' : 'Linux Ptrace Process Injector',
          device: evt.device,
          platform: evt.platform,
          hits: 1,
          lastSeen: zuluStamp,
          latestEventMessage: evt.message,
          mitreTactic: mitre.tactic,
          mitreTechniqueId: isMemfd ? 'T1059.004' : 'T1055.008',
          mitreTechniqueName: isMemfd ? 'Command & Scripting: Unix Shell (memfd)' : 'Process Injection: Ptrace System Calls',
          mitreDescription: isMemfd
            ? 'Anonymous in-memory ELF payload created via memfd_create without disk backing to evade static filesystem antivirus inspection.'
            : 'Anomalous ptrace syscall injection detected targeting Kubernetes worker process space on sovereign Linux host.',
          suggestedPlaybook: resolvePlaybookSummary('PB-SOAR-03', playbooks),
        });
      }

      // 3. Domain IOCs (C2 Beacon / DNS Tunneling / Threat ID 91021)
      if (
        evt.message.includes('91021') ||
        evt.message.includes('edge-sync') ||
        evt.proto === 'DNS' ||
        evt.message.toLowerCase().includes('dns')
      ) {
        const domainVal = evt.message.toLowerCase().includes('dns')
          ? 'exfil-txt-981a.dns-tunnel-relay.io'
          : 'c2-relay.edge-sync.net';
        upsert({
          id: `dom-${domainVal}`,
          indicator: domainVal,
          type: 'Domain',
          severity: evt.severity === 'critical' ? 'critical' : 'high',
          feedSource: 'Palo Alto Threat ID 91021 / MISP',
          threatActor: 'Cobalt Strike Malleable C2 Infrastructure',
          device: evt.device,
          platform: evt.platform,
          hits: 1,
          lastSeen: zuluStamp,
          latestEventMessage: evt.message,
          mitreTactic: 'Command and Control',
          mitreTechniqueId: evt.proto === 'DNS' ? 'T1071.004' : 'T1071.001',
          mitreTechniqueName:
            evt.proto === 'DNS'
              ? 'Application Layer Protocol: DNS Tunneling'
              : 'Application Layer Protocol: Malleable HTTPS C2',
          mitreDescription:
            'Beaconing domain observed matching malleable TLS profile and high-entropy egress payload cadence across perimeter NGFW sensors.',
          suggestedPlaybook: resolvePlaybookSummary('PB-SOAR-01', playbooks),
        });
      }

      // 4. External / Correlated IPv4 IOCs from srcIp or dstIp
      const candidateIp = iocByValue.has(evt.dstIp)
        ? evt.dstIp
        : iocByValue.has(evt.srcIp)
        ? evt.srcIp
        : !evt.srcIp.startsWith('10.') && !evt.srcIp.startsWith('192.168.')
        ? evt.srcIp
        : null;

      if (candidateIp) {
        const matchedIntel = iocByValue.get(candidateIp);
        const playbookId =
          evt.message.toLowerCase().includes('syn flood') || evt.message.toLowerCase().includes('overload')
            ? 'PB-SOAR-02'
            : 'PB-SOAR-01';

        upsert({
          id: `ip-${candidateIp}`,
          indicator: candidateIp,
          type: 'IPv4',
          severity:
            matchedIntel?.severity === 'critical' || evt.severity === 'critical'
              ? 'critical'
              : evt.severity === 'high' || matchedIntel?.severity === 'high'
              ? 'high'
              : 'medium',
          feedSource: matchedIntel?.feedSource || `${evt.platform} Live Telemetry`,
          threatActor: matchedIntel?.threatActor || 'Unattributed External Scanner / Brute-Force',
          device: evt.device,
          platform: evt.platform,
          hits: 1,
          lastSeen: zuluStamp,
          latestEventMessage: evt.message,
          mitreTactic: mitre.tactic,
          mitreTechniqueId: mitre.id,
          mitreTechniqueName: mitre.name,
          mitreDescription:
            matchedIntel?.description ||
            `Suspicious external IPv4 traffic detected by ${evt.device} (${evt.platform}) requiring perimeter table blocking and session teardown.`,
          suggestedPlaybook: resolvePlaybookSummary(playbookId, playbooks),
        });
      }
    }

    // Sort critical first, then Open-Source HSM / highest hit count
    const sevRank: Record<ActiveThreatFeedItem['severity'], number> = {
      critical: 3,
      high: 2,
      medium: 1,
    };
    return Array.from(map.values()).sort(
      (a, b) => sevRank[b.severity] - sevRank[a.severity] || b.hits - a.hits
    );
  }, [telemetryEvents, playbooks]);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return feedItems.filter((item) => {
      const matchesType = typeFilter === 'ALL' || item.type === typeFilter;
      const matchesQuery =
        !q ||
        item.indicator.toLowerCase().includes(q) ||
        item.threatActor.toLowerCase().includes(q) ||
        item.device.toLowerCase().includes(q) ||
        item.mitreTechniqueId.toLowerCase().includes(q) ||
        item.artexMapping.controlId.toLowerCase().includes(q) ||
        item.artexMapping.categoryName.toLowerCase().includes(q);
      return matchesType && matchesQuery;
    });
  }, [feedItems, typeFilter, searchQuery]);

  const counts = useMemo(() => {
    return {
      total: feedItems.length,
      critical: feedItems.filter((i) => i.severity === 'critical').length,
      hsm: feedItems.filter((i) => i.type === 'Open-Source HSM').length,
    };
  }, [feedItems]);

  const handleCopyIndicator = (val: string) => {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(val).catch(() => {});
    }
    setCopiedValue(true);
    setTimeout(() => setCopiedValue(false), 1800);
  };

  return (
    <section
      aria-label="Active Threat Feed"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-red-400 font-semibold">Live IOC Correlation</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{counts.total} Active Indicators</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-red-400">
              {counts.critical} Critical
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-purple-300">
              {counts.hsm} Open-Source HSM (Nitrokey NetHSM / CrypTech) Faults
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100 mt-0.5">
            Active Threat Feed — Real-Time IOCs &amp; Open-Source HSM (Nitrokey NetHSM / CrypTech) Alerts
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IOC, MITRE, ARTEX..."
              className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-56"
            />
          </div>

          <div className="inline-flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(['ALL', 'IPv4', 'Domain', 'SHA-256', 'Open-Source HSM'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setTypeFilter(tab)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  typeFilter === tab
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab === 'ALL' ? 'All IOCs' : tab}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Real-Time IOC List Table */}
      <div className="overflow-x-auto">
        {filteredItems.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400 font-mono">
            No active IOCs match the current filter in the live telemetry buffer.
          </div>
        ) : (
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] text-slate-400">
                <th className="py-2.5 px-4 font-semibold">Detected Indicator (IOC)</th>
                <th className="py-2.5 px-3 font-semibold">Type</th>
                <th className="py-2.5 px-3 font-semibold">Severity</th>
                <th className="py-2.5 px-3 font-semibold">Source / Sensor</th>
                <th className="py-2.5 px-3 font-semibold">MITRE ATT&amp;CK</th>
                <th className="py-2.5 px-3 font-semibold">ARTEX Mapping</th>
                <th className="py-2.5 px-3 font-semibold text-right">Hits</th>
                <th className="py-2.5 px-3 font-semibold text-right">Last Seen</th>
                <th className="py-2.5 px-4 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredItems.map((item) => {
                const TypeIcon =
                  item.type === 'IPv4'
                    ? Globe
                    : item.type === 'Domain'
                    ? Radio
                    : item.type === 'SHA-256'
                    ? FileCode2
                    : KeyRound;

                return (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-2.5 px-4 max-w-[270px]">
                      <div className="flex items-center gap-2 min-w-0">
                        <TypeIcon
                          className={`w-3.5 h-3.5 shrink-0 ${
                            item.type === 'Open-Source HSM'
                              ? 'text-purple-400'
                              : item.severity === 'critical'
                              ? 'text-red-400'
                              : 'text-cyan-400'
                          }`}
                        />
                        <span
                          className="text-slate-100 font-semibold truncate"
                          title={item.indicator}
                        >
                          {item.type === 'SHA-256'
                            ? `${item.indicator.slice(0, 18)}…${item.indicator.slice(-8)}`
                            : item.indicator}
                        </span>
                      </div>
                      <div className="text-[11px] font-sans text-slate-400 truncate mt-0.5 pl-5">
                        {item.threatActor}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap text-slate-300">
                      {item.type}
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-1 font-bold uppercase text-[11px] ${
                          item.severity === 'critical'
                            ? 'text-red-400'
                            : item.severity === 'high'
                            ? 'text-amber-300'
                            : 'text-slate-300'
                        }`}
                      >
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                        <span>{item.severity}</span>
                      </span>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="text-slate-200">{item.device}</div>
                      <div className="text-[10px] text-slate-400">{item.feedSource}</div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="text-cyan-300 font-semibold">{item.mitreTechniqueId}</span>
                      <span className="text-slate-500 mx-1" aria-hidden="true">·</span>
                      <span className="text-slate-400 font-sans">{item.mitreTactic}</span>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => {
                          setCopiedValue(false);
                          setModalTab('artex');
                          setSelectedItem(item);
                        }}
                        className="text-left group cursor-pointer focus:outline-none focus-visible:underline"
                        title={`Open ARTEX Mitigation for ${item.artexMapping.controlId}`}
                      >
                        <div className="flex items-center gap-1.5">
                          <span className="text-emerald-300 font-semibold group-hover:text-emerald-200 transition-colors">
                            {item.artexMapping.controlId}
                          </span>
                          <span
                            className={`text-[10px] font-sans ${
                              item.artexMapping.enforcementStatus === 'Active Alert'
                                ? 'text-red-400'
                                : item.artexMapping.enforcementStatus === 'Partial Gap'
                                ? 'text-amber-300'
                                : 'text-slate-400'
                            }`}
                          >
                            {item.artexMapping.enforcementStatus}
                          </span>
                        </div>
                        <div className="text-[11px] font-sans text-slate-400 group-hover:text-slate-300 transition-colors">
                          {item.artexMapping.shortLabel}
                        </div>
                      </button>
                    </td>

                    <td className="py-2.5 px-3 text-right tabular-nums text-slate-200 font-semibold">
                      {item.hits}
                    </td>

                    <td className="py-2.5 px-3 text-right tabular-nums text-slate-400 whitespace-nowrap">
                      {item.lastSeen}
                    </td>

                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => {
                          setCopiedValue(false);
                          setModalTab('overview');
                          setSelectedItem(item);
                        }}
                        className="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* IOC Details Modal (MITRE ATT&CK Mapping & Suggested SOAR Playbook) */}
      {selectedItem && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label="Threat IOC Details Modal"
          onClick={() => setSelectedItem(null)}
        >
          <div
            className="w-full max-w-2xl bg-slate-900 border border-slate-800 rounded-xl shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex items-start justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span
                    className={`font-bold uppercase inline-flex items-center gap-1 ${
                      selectedItem.severity === 'critical'
                        ? 'text-red-400'
                        : selectedItem.severity === 'high'
                        ? 'text-amber-300'
                        : 'text-slate-300'
                    }`}
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    <span>{selectedItem.severity}</span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedItem.type}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedItem.feedSource}</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{selectedItem.hits} Stream Hits</span>
                </div>
                <div className="flex items-center gap-2 mt-1">
                  <h3 className="text-sm sm:text-base font-bold font-mono text-slate-100 break-all">
                    {selectedItem.indicator}
                  </h3>
                  <button
                    type="button"
                    onClick={() => handleCopyIndicator(selectedItem.indicator)}
                    className="p-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 shrink-0 cursor-pointer"
                    title="Copy indicator value"
                    aria-label="Copy indicator value"
                  >
                    {copiedValue ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedItem(null)}
                aria-label="Close IOC details modal"
                className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-100 shrink-0 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Tab Navigation */}
            <div className="px-5 py-2.5 bg-slate-950/80 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div
                role="tablist"
                aria-label="Incident Details Views"
                className="inline-flex items-center p-0.5 bg-slate-900 border border-slate-800 rounded-lg text-xs"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={modalTab === 'overview'}
                  onClick={() => setModalTab('overview')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    modalTab === 'overview'
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  MITRE &amp; SOAR Overview
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={modalTab === 'artex'}
                  onClick={() => setModalTab('artex')}
                  className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                    modalTab === 'artex'
                      ? 'bg-slate-800 text-emerald-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Shield className="w-3.5 h-3.5 shrink-0" />
                  <span>ARTEX Mitigation</span>
                </button>
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                <span className="text-emerald-300 font-semibold">
                  {selectedItem.artexMapping.controlId}
                </span>
                <span className="mx-1.5" aria-hidden="true">·</span>
                <span>{selectedItem.artexMapping.categoryName}</span>
              </div>
            </div>

            {/* Modal Body */}
            <div className="p-5 space-y-4 max-h-[70vh] overflow-y-auto">
              {modalTab === 'overview' ? (
                <>
                  {/* Raw Telemetry Trigger */}
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-xs text-slate-400">
                      <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                        <Server className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Observed Stream Telemetry ({selectedItem.device})</span>
                      </span>
                      <span className="font-mono tabular-nums">{selectedItem.lastSeen}</span>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-slate-200 leading-relaxed">
                      {selectedItem.latestEventMessage}
                    </div>
                  </div>

                  {/* MITRE ATT&CK Mapping */}
                  <div className="pt-3 border-t border-slate-800 space-y-1.5">
                    <div className="text-xs font-semibold text-slate-200">
                      MITRE ATT&amp;CK Mapping
                    </div>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span className="text-cyan-300 font-bold">
                        {selectedItem.mitreTechniqueId}
                      </span>
                      <span className="text-slate-500" aria-hidden="true">·</span>
                      <span className="text-slate-100 font-semibold">
                        {selectedItem.mitreTechniqueName}
                      </span>
                      <span className="text-slate-500" aria-hidden="true">·</span>
                      <span className="text-amber-300">{selectedItem.mitreTactic}</span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      {selectedItem.mitreDescription}
                    </p>
                  </div>

                  {/* Suggested SOAR Playbook */}
                  <div className="pt-3 border-t border-slate-800 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Suggested SOAR Playbook</span>
                      </div>
                      <span className="text-xs font-mono text-emerald-400 tabular-nums">
                        {selectedItem.suggestedPlaybook.id} · Est. Containment{' '}
                        {selectedItem.suggestedPlaybook.estimatedSeconds}s
                      </span>
                    </div>

                    <div>
                      <div className="text-sm font-bold text-slate-100">
                        {selectedItem.suggestedPlaybook.title}
                      </div>
                      <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                        {selectedItem.suggestedPlaybook.objective}
                      </p>
                    </div>

                    <ol className="space-y-1.5 font-mono text-xs">
                      {selectedItem.suggestedPlaybook.steps.map((step, i) => (
                        <li
                          key={`${step.phase}-${i}`}
                          className="flex items-start gap-2.5 py-1.5 px-3 rounded-lg bg-slate-950 border border-slate-800/90"
                        >
                          <span className="text-cyan-400 font-bold tabular-nums shrink-0">
                            0{i + 1}.
                          </span>
                          <div className="min-w-0 flex-1">
                            <span className="text-slate-100">{step.action}</span>
                            <div className="text-[11px] text-slate-400 mt-0.5">
                              {step.phase} · Target: {step.target}
                            </div>
                          </div>
                        </li>
                      ))}
                    </ol>
                  </div>
                </>
              ) : (
                <>
                  {/* ARTEX Threat Control Correlation Summary */}
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                        <Layers className="w-3.5 h-3.5 text-emerald-400" />
                        <span>ARTEX Defensive Threat Control Correlation</span>
                      </div>
                      <span className="font-mono text-xs text-emerald-400 tabular-nums">
                        Est. Risk Reduction: {selectedItem.artexMapping.estimatedRiskReductionPct}%
                      </span>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-xs">
                      <div>
                        <div className="text-[11px] text-slate-400">Control Category</div>
                        <div className="font-mono font-semibold text-emerald-300 mt-0.5">
                          {selectedItem.artexMapping.controlId}
                        </div>
                        <div className="text-slate-200 mt-0.5">
                          {selectedItem.artexMapping.categoryName}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-400">AegisCore Defense Layer</div>
                        <div className="text-slate-100 font-medium mt-0.5">
                          {selectedItem.artexMapping.defenseLayer}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                          {selectedItem.artexMapping.automatedTrigger}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-400">Posture Alignment</div>
                        <div
                          className={`font-semibold mt-0.5 flex items-center gap-1 ${
                            selectedItem.artexMapping.enforcementStatus === 'Active Alert'
                              ? 'text-red-400'
                              : selectedItem.artexMapping.enforcementStatus === 'Partial Gap'
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                          }`}
                        >
                          {selectedItem.artexMapping.enforcementStatus === 'Enforcing' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>{selectedItem.artexMapping.enforcementStatus}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          Sensor: {selectedItem.device}
                        </div>
                      </div>
                    </div>

                    <p className="text-xs text-slate-400 leading-relaxed">
                      <span className="text-slate-200 font-medium">Countered Vector: </span>
                      {selectedItem.artexMapping.threatVectorCountered}
                    </p>
                  </div>

                  {/* Behavioral Signatures Watched */}
                  <div className="pt-3 border-t border-slate-800 space-y-2">
                    <div className="text-xs font-semibold text-slate-200">
                      Behavioral &amp; Telemetry Detection Signatures
                    </div>
                    <ul className="space-y-1.5 font-mono text-[11px] text-slate-300">
                      {selectedItem.artexMapping.behavioralSignatures.map((sig, idx) => (
                        <li
                          key={idx}
                          className="flex items-start gap-2 py-1.5 px-3 rounded-lg bg-slate-950 border border-slate-800/80"
                        >
                          <span className="text-cyan-400 font-bold tabular-nums shrink-0">
                            S{idx + 1}.
                          </span>
                          <span>{sig}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Actionable ARTEX Defensive Mitigation Controls */}
                  <div className="pt-3 border-t border-slate-800 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Automated ARTEX Mitigation Controls</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setAppliedArtexControls((prev) => {
                            const next = { ...prev };
                            for (const ctrl of selectedItem.artexMapping.mitigationControls) {
                              next[`${selectedItem.id}:${ctrl.id}`] = true;
                            }
                            return next;
                          });
                        }}
                        className="px-2.5 py-1 rounded-md bg-emerald-950/70 hover:bg-emerald-900/80 border border-emerald-700/70 text-emerald-300 text-[11px] font-semibold transition-colors cursor-pointer whitespace-nowrap"
                      >
                        Apply All Controls
                      </button>
                    </div>

                    <div className="space-y-2">
                      {selectedItem.artexMapping.mitigationControls.map((ctrl) => {
                        const ctrlKey = `${selectedItem.id}:${ctrl.id}`;
                        const isApplied =
                          appliedArtexControls[ctrlKey] !== undefined
                            ? appliedArtexControls[ctrlKey]
                            : ctrl.defaultApplied;

                        return (
                          <div
                            key={ctrl.id}
                            className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-col sm:flex-row sm:items-start justify-between gap-3"
                          >
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex flex-wrap items-center gap-2 text-xs">
                                <span className="font-semibold text-slate-100">
                                  {ctrl.layer}
                                </span>
                                <span className="text-slate-500" aria-hidden="true">·</span>
                                <span
                                  className={`font-mono text-[11px] inline-flex items-center gap-1 ${
                                    isApplied ? 'text-emerald-400' : 'text-amber-300'
                                  }`}
                                >
                                  {isApplied ? (
                                    <>
                                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                                      <span>Enforced</span>
                                    </>
                                  ) : (
                                    <>
                                      <AlertTriangle className="w-3 h-3 shrink-0" />
                                      <span>Pending Enforcement</span>
                                    </>
                                  )}
                                </span>
                              </div>
                              <p className="text-xs text-slate-300 leading-relaxed">
                                {ctrl.controlAction}
                              </p>
                              <div className="font-mono text-[11px] text-cyan-300/90 break-all pt-0.5">
                                {ctrl.enforcementPolicy}
                              </div>
                            </div>

                            <button
                              type="button"
                              onClick={() =>
                                setAppliedArtexControls((prev) => ({
                                  ...prev,
                                  [ctrlKey]: !isApplied,
                                }))
                              }
                              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0 border ${
                                isApplied
                                  ? 'bg-emerald-950/60 border-emerald-700/70 text-emerald-300 hover:bg-emerald-950'
                                  : 'bg-slate-800 border-slate-700 text-slate-100 hover:bg-slate-700'
                              }`}
                            >
                              {isApplied ? 'Enforced' : 'Apply Control'}
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </>
              )}
            </div>

            {/* Modal Footer */}
            <div className="px-5 py-3.5 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => {
                  setSelectedItem(null);
                  onNavigateTab('soar');
                }}
                className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
              >
                Open SOAR Console
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedItem(null)}
                  className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={isSoarExecuting}
                  onClick={() => {
                    onExecuteSoarRemediation();
                    setSelectedItem(null);
                  }}
                  className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>{isSoarExecuting ? 'Executing...' : 'Execute Playbook'}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
