import React, { useMemo, useState } from 'react';
import {
  Network,
  GitFork,
  Layers,
  ShieldCheck,
  Search,
  Copy,
  Check,
  Download,
  ChevronDown,
  ChevronUp,
  AlertTriangle,
  CheckCircle2,
  Zap,
  Terminal,
  ArrowUpRight,
  BookOpen,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { FirewallNode } from '../types/security';
import { BgpHijackRpkiReplaySimulator } from './BgpHijackRpkiReplaySimulator';
import { MplsL3VpnLdpMonitorOverlay } from './MplsL3VpnLdpMonitorOverlay';
import { ZeroTrustBsdCeProfilePanel } from './ZeroTrustBsdCeProfilePanel';
import { NetworkEngineeringLabPanel } from './NetworkEngineeringLabPanel';
import {
  ROUTER_PROTOCOLS,
  PROTOCOL_CATEGORY_LABELS,
  ProtocolCategory,
  ECMP_MECHANISMS,
  EcmpMechanismSpec,
  ISIS_TLVS,
  ISIS_VS_OSPF_MATRIX,
  ROUTING_SECURITY_CONTROLS,
  fnv1a32,
  ipv4ToIsisSystemId,
} from '../data/routingProtocolsData';
import {
  GLOSSARY_DOMAIN_LABELS,
  GlossaryDomain,
  OSPF_AREA_TYPES,
  OSPF_LSA_TYPES,
  OSPF_NEIGHBOR_STATES,
  ROUTING_GLOSSARY_TERMS,
  STANDARDS_AND_ISBN_REFERENCES,
  StandardsCitation,
} from '../data/routingGlossaryAndStandards';

interface RoutingProtocolsEcmpHubProps {
  firewalls?: FirewallNode[];
  onNavigateTab?: (tab: AppNavTab) => void;
}

type HubSection =
  | 'all_protocols'
  | 'mpls_l3vpn_ldp'
  | 'zerotrustbsd_ce'
  | 'neteng_lab'
  | 'bgp_hijack_sim'
  | 'ecmp_lab'
  | 'isis_deep_dive'
  | 'routing_security'
  | 'glossary_references';

interface SimFlow {
  id: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  proto: 'TCP' | 'UDP';
  gbps: number;
  elephant?: boolean;
}

const SAMPLE_FLOWS: SimFlow[] = [
  { id: 'F-01', srcIp: '10.40.1.12', dstIp: '10.80.2.44', srcPort: 51204, dstPort: 443, proto: 'TCP', gbps: 12 },
  { id: 'F-02', srcIp: '10.40.1.18', dstIp: '10.80.2.51', srcPort: 49811, dstPort: 443, proto: 'TCP', gbps: 14 },
  { id: 'F-03', srcIp: '10.40.2.25', dstIp: '10.80.3.19', srcPort: 54102, dstPort: 5432, proto: 'TCP', gbps: 18 },
  { id: 'F-04', srcIp: '10.40.2.31', dstIp: '10.80.4.88', srcPort: 60012, dstPort: 4791, proto: 'UDP', gbps: 16 },
  { id: 'F-05', srcIp: '10.40.3.42', dstIp: '10.80.5.10', srcPort: 52390, dstPort: 443, proto: 'TCP', gbps: 11 },
  { id: 'F-06', srcIp: '10.40.3.55', dstIp: '10.80.6.22', srcPort: 58901, dstPort: 8443, proto: 'TCP', gbps: 15 },
  { id: 'F-07', srcIp: '10.40.4.60', dstIp: '10.80.7.33', srcPort: 50214, dstPort: 4791, proto: 'UDP', gbps: 13 },
  { id: 'F-08', srcIp: '10.40.4.77', dstIp: '10.80.8.41', srcPort: 61422, dstPort: 443, proto: 'TCP', gbps: 10 },
  { id: 'F-09', srcIp: '10.40.5.14', dstIp: '10.80.9.52', srcPort: 55310, dstPort: 50051, proto: 'TCP', gbps: 17 },
  { id: 'F-10', srcIp: '10.40.5.29', dstIp: '10.80.10.63', srcPort: 57120, dstPort: 443, proto: 'TCP', gbps: 14 },
  { id: 'F-11', srcIp: '10.40.6.38', dstIp: '10.80.11.74', srcPort: 59004, dstPort: 4791, proto: 'UDP', gbps: 12 },
  { id: 'F-12', srcIp: '10.40.6.81', dstIp: '10.80.12.85', srcPort: 62199, dstPort: 443, proto: 'TCP', gbps: 16 },
];

const SPINE_NODES = [
  { id: 0, label: 'Spine-1', baseCapGbps: 100, wcmpCapGbps: 400 },
  { id: 1, label: 'Spine-2', baseCapGbps: 100, wcmpCapGbps: 200 },
  { id: 2, label: 'Spine-3', baseCapGbps: 100, wcmpCapGbps: 100 },
  { id: 3, label: 'Spine-4', baseCapGbps: 100, wcmpCapGbps: 100 },
];

async function computeSha256Hex(payload: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto?.subtle) {
    const bytes = new TextEncoder().encode(payload);
    const digest = await window.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return fnv1a32(payload).toString(16).padStart(64, '0');
}

function assignFlowToSpine(
  flowKey: string,
  mechanism: EcmpMechanismSpec['id'],
  activeSpineIds: number[],
  polarized: boolean,
  spineLoads: number[],
  spineCaps: number[]
): number {
  if (activeSpineIds.length === 0) return 0;

  // Polarization causes identical tier hash space narrowing (only even spines receive flows)
  const candidatePool =
    polarized && activeSpineIds.length > 2
      ? activeSpineIds.filter((_, idx) => idx % 2 === 0)
      : activeSpineIds;

  const h = fnv1a32(flowKey, polarized ? 0 : 17);

  if (mechanism === 'modulo') {
    return candidatePool[h % candidatePool.length];
  }

  if (mechanism === 'rfc2992') {
    const regionSize = Math.floor(0xffffffff / candidatePool.length);
    const idx = Math.min(candidatePool.length - 1, Math.floor(h / regionSize));
    return candidatePool[idx];
  }

  if (mechanism === 'resilient_hrw') {
    let bestId = candidatePool[0];
    let bestScore = -1;
    for (const spineId of candidatePool) {
      const score = fnv1a32(`${flowKey}|spine-${spineId}`, 41);
      if (score > bestScore) {
        bestScore = score;
        bestId = spineId;
      }
    }
    return bestId;
  }

  if (mechanism === 'wcmp_ucmp') {
    const totalWeight = candidatePool.reduce((acc, id) => acc + spineCaps[id], 0);
    let ticket = h % totalWeight;
    for (const id of candidatePool) {
      if (ticket < spineCaps[id]) return id;
      ticket -= spineCaps[id];
    }
    return candidatePool[0];
  }

  // dlb_flowlet: pick spine with lowest real-time utilization ratio
  let bestSpine = candidatePool[0];
  let bestUtil = Number.POSITIVE_INFINITY;
  for (const id of candidatePool) {
    const util = spineLoads[id] / spineCaps[id];
    if (util < bestUtil) {
      bestUtil = util;
      bestSpine = id;
    }
  }
  return bestSpine;
}

export const RoutingProtocolsEcmpHub: React.FC<RoutingProtocolsEcmpHubProps> = ({
  firewalls = [],
  onNavigateTab,
}) => {
  const [activeSection, setActiveSection] = useState<HubSection>('all_protocols');

  // Section 1: Protocols Taxonomy state
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | ProtocolCategory>('ALL');
  const [protocolSearch, setProtocolSearch] = useState('');
  const [expandedProtocolId, setExpandedProtocolId] = useState<string>('isis');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Section 2: ECMP Simulator state
  const [selectedEcmp, setSelectedEcmp] = useState<EcmpMechanismSpec['id']>('resilient_hrw');
  const [dropSpine2, setDropSpine2] = useState(false);
  const [enablePolarization, setEnablePolarization] = useState(false);
  const [injectElephants, setInjectElephants] = useState(true);
  const [probeSrcIp, setProbeSrcIp] = useState('10.40.12.50');
  const [probeDstIp, setProbeDstIp] = useState('10.80.99.21');
  const [probeSrcPort, setProbeSrcPort] = useState('54321');
  const [probeDstPort, setProbeDstPort] = useState('443');
  const [probeProto, setProbeProto] = useState<'TCP' | 'UDP'>('TCP');

  // Section 3: IS-IS Builder & TI-LFA state
  const [isisAfi, setIsisAfi] = useState('49');
  const [isisAreaId, setIsisAreaId] = useState('0001');
  const [isisLoopback, setIsisLoopback] = useState('192.168.1.1');
  const [isisNsel, setIsisNsel] = useState('00');
  const [tiLfaLinkCut, setTiLfaLinkCut] = useState(false);
  const [ospfRefBwMbps, setOspfRefBwMbps] = useState<number>(400000);

  // Section 4: Security Audit state
  const [securityState, setSecurityState] = useState<Record<string, boolean>>(() =>
    ROUTING_SECURITY_CONTROLS.reduce<Record<string, boolean>>((acc, c) => {
      acc[c.id] = c.defaultEnabled;
      return acc;
    }, {})
  );

  // Section 5: Glossary & IEEE/DOI/ISBN References state
  const [glossaryDomain, setGlossaryDomain] = useState<'ALL' | GlossaryDomain>('ALL');
  const [glossarySearch, setGlossarySearch] = useState('');
  const [citationBodyFilter, setCitationBodyFilter] = useState<'ALL' | StandardsCitation['body']>('ALL');

  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const filteredGlossary = useMemo(() => {
    const q = glossarySearch.trim().toLowerCase();
    return ROUTING_GLOSSARY_TERMS.filter((g) => {
      if (glossaryDomain !== 'ALL' && g.domain !== glossaryDomain) return false;
      if (!q) return true;
      return (
        g.term.toLowerCase().includes(q) ||
        (g.acronym && g.acronym.toLowerCase().includes(q)) ||
        g.definition.toLowerCase().includes(q) ||
        g.standardRef.toLowerCase().includes(q) ||
        (g.doi && g.doi.toLowerCase().includes(q)) ||
        (g.isbnRef && g.isbnRef.toLowerCase().includes(q))
      );
    });
  }, [glossaryDomain, glossarySearch]);

  const filteredCitations = useMemo(() => {
    if (citationBodyFilter === 'ALL') return STANDARDS_AND_ISBN_REFERENCES;
    return STANDARDS_AND_ISBN_REFERENCES.filter((c) => c.body === citationBodyFilter);
  }, [citationBodyFilter]);

  const ospfCostRows = useMemo(() => {
    const speeds = [
      { label: '100 Mbps (FastEthernet)', mbps: 100 },
      { label: '1 Gbps (GigabitEthernet)', mbps: 1000 },
      { label: '10 Gbps (10GbE SFP+)', mbps: 10000 },
      { label: '40 Gbps (40GbE QSFP+)', mbps: 40000 },
      { label: '100 Gbps (100GbE QSFP28)', mbps: 100000 },
      { label: '400 Gbps (400GbE QSFP-DD)', mbps: 400000 },
    ];
    return speeds.map((s) => {
      const raw = ospfRefBwMbps / s.mbps;
      const cost = Math.max(1, Math.floor(raw));
      return {
        ...s,
        cost,
        collapsed: raw < 1,
      };
    });
  }, [ospfRefBwMbps]);

  const filteredProtocols = useMemo(() => {
    const q = protocolSearch.trim().toLowerCase();
    return ROUTER_PROTOCOLS.filter((p) => {
      if (categoryFilter !== 'ALL' && p.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.shortName.toLowerCase().includes(q) ||
        p.rfcs.some((r) => r.toLowerCase().includes(q)) ||
        p.algorithm.toLowerCase().includes(q) ||
        p.encapsulation.toLowerCase().includes(q) ||
        p.primaryUseCase.toLowerCase().includes(q)
      );
    });
  }, [categoryFilter, protocolSearch]);

  // ECMP Live Simulation Calculation
  const ecmpSim = useMemo(() => {
    const flows: SimFlow[] = injectElephants
      ? [
          ...SAMPLE_FLOWS,
          { id: 'ELE-1', srcIp: '10.90.0.10', dstIp: '10.91.0.20', srcPort: 47910, dstPort: 4791, proto: 'UDP', gbps: 75, elephant: true },
          { id: 'ELE-2', srcIp: '10.90.0.11', dstIp: '10.91.0.21', srcPort: 47912, dstPort: 4791, proto: 'UDP', gbps: 72, elephant: true },
        ]
      : SAMPLE_FLOWS;

    const spineCaps = SPINE_NODES.map((s) =>
      selectedEcmp === 'wcmp_ucmp' ? s.wcmpCapGbps : s.baseCapGbps
    );

    const allSpines = [0, 1, 2, 3];
    const activeSpines = dropSpine2 ? [0, 2, 3] : allSpines;

    // Baseline mapping (all 4 spines up)
    const baselineLoads = [0, 0, 0, 0];
    const baselineMap: Record<string, number> = {};
    for (const f of flows) {
      const key = `${f.srcIp}:${f.srcPort}->${f.dstIp}:${f.dstPort}/${f.proto}`;
      const chosen = assignFlowToSpine(
        key,
        selectedEcmp,
        allSpines,
        enablePolarization,
        baselineLoads,
        spineCaps
      );
      baselineMap[f.id] = chosen;
      baselineLoads[chosen] += f.gbps;
    }

    // Current mapping (with optional Spine-2 link cut)
    const currentLoads = [0, 0, 0, 0];
    const currentFlowCounts = [0, 0, 0, 0];
    const currentMap: Record<string, number> = {};
    let remappedFlows = 0;

    for (const f of flows) {
      const key = `${f.srcIp}:${f.srcPort}->${f.dstIp}:${f.dstPort}/${f.proto}`;
      const chosen = assignFlowToSpine(
        key,
        selectedEcmp,
        activeSpines,
        enablePolarization,
        currentLoads,
        spineCaps
      );
      currentMap[f.id] = chosen;
      currentLoads[chosen] += f.gbps;
      currentFlowCounts[chosen] += 1;
      if (dropSpine2 && chosen !== baselineMap[f.id]) {
        remappedFlows += 1;
      }
    }

    // Live user-editable 5-tuple probe
    const probeKey = `${probeSrcIp}:${probeSrcPort}->${probeDstIp}:${probeDstPort}/${probeProto}`;
    const probeHashHex = fnv1a32(probeKey, enablePolarization ? 0 : 17)
      .toString(16)
      .padStart(8, '0')
      .toUpperCase();
    const probeTargetSpine = assignFlowToSpine(
      probeKey,
      selectedEcmp,
      activeSpines,
      enablePolarization,
      currentLoads,
      spineCaps
    );

    const utils = SPINE_NODES.map((s) =>
      dropSpine2 && s.id === 1 ? 0 : Math.round((currentLoads[s.id] / spineCaps[s.id]) * 100)
    );
    const peakUtil = Math.max(...utils);
    const churnPct = dropSpine2 ? Math.round((remappedFlows / flows.length) * 100) : 0;

    return {
      flows,
      spineCaps,
      currentLoads,
      currentFlowCounts,
      utils,
      peakUtil,
      churnPct,
      remappedFlows,
      probeHashHex,
      probeTargetSpine,
    };
  }, [
    selectedEcmp,
    dropSpine2,
    enablePolarization,
    injectElephants,
    probeSrcIp,
    probeDstIp,
    probeSrcPort,
    probeDstPort,
    probeProto,
  ]);

  const activeEcmpSpec = useMemo(
    () => ECMP_MECHANISMS.find((m) => m.id === selectedEcmp) ?? ECMP_MECHANISMS[0],
    [selectedEcmp]
  );

  // IS-IS NET Decoder calculation
  const isisNetDecoded = useMemo(() => {
    const cleanAfi = isisAfi.replace(/[^0-9a-fA-F]/g, '').slice(0, 2).padStart(2, '4') || '49';
    const cleanArea = isisAreaId.replace(/[^0-9a-fA-F]/g, '').slice(0, 4).padStart(4, '0') || '0001';
    const systemId = ipv4ToIsisSystemId(isisLoopback);
    const cleanNsel = isisNsel.replace(/[^0-9a-fA-F]/g, '').slice(0, 2).padStart(2, '0') || '00';
    return {
      afi: cleanAfi,
      area: cleanArea,
      systemId,
      nsel: cleanNsel,
      fullNet: `${cleanAfi}.${cleanArea}.${systemId}.${cleanNsel}`,
    };
  }, [isisAfi, isisAreaId, isisLoopback, isisNsel]);

  const securityMetrics = useMemo(() => {
    const total = ROUTING_SECURITY_CONTROLS.length;
    const passed = ROUTING_SECURITY_CONTROLS.filter((c) => securityState[c.id]).length;
    return {
      total,
      passed,
      pct: Math.round((passed / total) * 100),
    };
  }, [securityState]);

  const handleCopy = (id: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedId(id);
    window.setTimeout(() => setCopiedId(null), 1800);
  };

  const handleExportDossier = async () => {
    const exportedAtUtc = new Date().toISOString();
    const payload = {
      schema: 'aegiscore.routing_protocols_ecmp_isis_research.v1',
      exported_at_utc: exportedAtUtc,
      protocols_cataloged: ROUTER_PROTOCOLS.length,
      ecmp_simulation_snapshot: {
        mechanism: activeEcmpSpec.name,
        spine2_failed: dropSpine2,
        hash_polarization_enabled: enablePolarization,
        elephant_flows_injected: injectElephants,
        peak_link_utilization_pct: ecmpSim.peakUtil,
        flow_churn_on_failure_pct: ecmpSim.churnPct,
      },
      isis_net_configuration: isisNetDecoded,
      control_plane_security_audit: {
        score_pct: securityMetrics.pct,
        controls_enforced: `${securityMetrics.passed}/${securityMetrics.total}`,
        controls: ROUTING_SECURITY_CONTROLS.map((c) => ({
          code: c.code,
          title: c.title,
          standard: c.standardRef,
          enforced: Boolean(securityState[c.id]),
        })),
      },
      protocols: ROUTER_PROTOCOLS.map((p) => ({
        id: p.id,
        name: p.name,
        category: p.categoryLabel,
        rfcs: p.rfcs,
        encapsulation: p.encapsulation,
        algorithm: p.algorithm,
        admin_distance: p.adminDistance,
        convergence: p.convergenceClass,
        ecmp_support: p.ecmpSupport,
      })),
    };
    const sha256 = await computeSha256Hex(JSON.stringify(payload));
    const blob = new Blob([JSON.stringify({ ...payload, sha256_integrity_seal: sha256 }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_routing_ecmp_isis_dossier_${exportedAtUtc.slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setExportNotice(`Exported SHA-256 sealed Routing, ECMP & IS-IS Dossier (${sha256.slice(0, 14)}...)`);
    window.setTimeout(() => setExportNotice(null), 4000);
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="space-y-2 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span>Routing Architecture & Control Plane</span>
              <span aria-hidden="true">·</span>
              <span>RFC 2991 / 2992 ECMP</span>
              <span aria-hidden="true">·</span>
              <span>MPLS L3VPN & LDP (RFC 5036)</span>
              <span aria-hidden="true">·</span>
              <span>ISO 10589 IS-IS</span>
            </div>
            <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-100">
              Routing Protocols, BGP/ECMP, MPLS L3VPN & IS-IS Hub
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Complete technical reference and interactive simulation lab covering Equal-Cost & Dynamic Load Balancing
              (ECMP, Resilient Hashing, WCMP/UCMP, DLB), MPLS L3VPN Path Tracing & LDP Health Monitoring, IS-IS (L1/L2, NSAP/NET, TLVs, Segment Routing, TI-LFA), and
              all Interior, Exterior, MPLS/SRv6, Redundancy, and Multicast routing protocols.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('topology')}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Network className="w-3.5 h-3.5 text-cyan-400" />
                <span>Topology View</span>
                <ArrowUpRight className="w-3.5 h-3.5 text-slate-400" />
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleExportDossier()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Dossier (.json)</span>
            </button>
          </div>
        </div>

        {exportNotice && (
          <div className="mt-4 px-3.5 py-2 rounded-lg bg-emerald-950/60 border border-emerald-800/70 text-xs font-mono text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{exportNotice}</span>
          </div>
        )}

        {/* Top Summary KPI Strip */}
        <div className="mt-5 pt-5 border-t border-slate-800 grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div>
            <div className="text-xs text-slate-400">Protocols Cataloged</div>
            <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-100">
              {ROUTER_PROTOCOLS.length}
            </div>
            <div className="text-[11px] text-slate-500">IGP · EGP · MPLS/SR · IEEE 802.1 · SDN</div>
          </div>
          <div>
            <div className="text-xs text-slate-400">ECMP / Load-Balance Modes</div>
            <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-cyan-300">
              {ECMP_MECHANISMS.length}
            </div>
            <div className="text-[11px] text-slate-500">Modulo · RFC 2992 · HRW · WCMP · DLB</div>
          </div>
          <div>
            <div className="text-xs text-slate-400">Verified Citations</div>
            <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-emerald-300">
              {STANDARDS_AND_ISBN_REFERENCES.length}
            </div>
            <div className="text-[11px] text-slate-500">IEEE DOIs · IETF RFC DOIs · Textbook ISBN-13</div>
          </div>
          <div>
            <div className="text-xs text-slate-400">Control-Plane Hardening</div>
            <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-100">
              {securityMetrics.passed}/{securityMetrics.total}{' '}
              <span className="text-xs text-emerald-400">({securityMetrics.pct}%)</span>
            </div>
            <div className="text-[11px] text-slate-500">
              {firewalls.length} managed perimeter nodes tracked
            </div>
          </div>
        </div>
      </div>

      {/* Primary Segmented Tab Bar */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-xl w-fit max-w-full overflow-x-auto">
        {(
          [
            { id: 'all_protocols', label: `All Protocols (${ROUTER_PROTOCOLS.length})`, icon: Layers },
            { id: 'mpls_l3vpn_ldp', label: 'MPLS L3VPN & LDP Monitor', icon: Zap },
            { id: 'zerotrustbsd_ce', label: 'ZeroTrustBSD CE', icon: ShieldCheck },
            { id: 'neteng_lab', label: 'NetEng Lab (CIDR · SRv6 · MTU · QoS · DNS)', icon: Terminal },
            { id: 'bgp_hijack_sim', label: 'BGP Hijack & RPKI Replay', icon: AlertTriangle },
            { id: 'ecmp_lab', label: 'ECMP · WCMP · DLB Lab', icon: GitFork },
            { id: 'isis_deep_dive', label: 'IS-IS & OSPF Deep Dive', icon: Network },
            { id: 'routing_security', label: 'Control-Plane Security', icon: ShieldCheck },
            { id: 'glossary_references', label: 'Glossary, IEEE / DOI & ISBN', icon: BookOpen },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeSection === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSection(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                active
                  ? 'bg-slate-800 text-cyan-200 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-100 border border-transparent'
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* ===================================================================== */}
      {/* TAB 1: ALL ROUTER PROTOCOLS TAXONOMY & COMPARISON MATRIX              */}
      {/* ===================================================================== */}
      {activeSection === 'all_protocols' && (
        <div className="space-y-4">
          {/* Filter + Search Controls */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setCategoryFilter('ALL')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  categoryFilter === 'ALL'
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                    : 'bg-slate-950/60 text-slate-400 hover:text-slate-200 border border-slate-800'
                }`}
              >
                All ({ROUTER_PROTOCOLS.length})
              </button>
              {(Object.keys(PROTOCOL_CATEGORY_LABELS) as ProtocolCategory[]).map((cat) => {
                const count = ROUTER_PROTOCOLS.filter((p) => p.category === cat).length;
                const active = categoryFilter === cat;
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(cat)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                        : 'bg-slate-950/60 text-slate-400 hover:text-slate-200 border border-slate-800'
                    }`}
                  >
                    {PROTOCOL_CATEGORY_LABELS[cat]} ({count})
                  </button>
                );
              })}
            </div>

            <div className="relative w-full lg:w-72 shrink-0">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={protocolSearch}
                onChange={(e) => setProtocolSearch(e.target.value)}
                placeholder="Search RFC, IS-IS, BGP, SRv6, RIFT..."
                className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
              />
            </div>
          </div>

          {/* Complete Protocol Reference Table with Expandable Engineering Dossier */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-3 px-4 font-medium">Protocol & RFCs</th>
                    <th className="py-3 px-3 font-medium">Layer / Encapsulation</th>
                    <th className="py-3 px-3 font-medium">Algorithm</th>
                    <th className="py-3 px-3 font-medium text-right">AD (Cisco / Jun / FRR)</th>
                    <th className="py-3 px-3 font-medium">Convergence</th>
                    <th className="py-3 px-4 font-medium text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {filteredProtocols.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-400">
                        No routing protocols match &ldquo;{protocolSearch}&rdquo;. Try clearing your search filter.
                      </td>
                    </tr>
                  ) : (
                    filteredProtocols.map((proto) => {
                      const isExpanded = expandedProtocolId === proto.id;
                      return (
                        <React.Fragment key={proto.id}>
                          <tr
                            onClick={() =>
                              setExpandedProtocolId(isExpanded ? '' : proto.id)
                            }
                            className={`cursor-pointer transition-colors ${
                              isExpanded
                                ? 'bg-slate-800/60'
                                : 'hover:bg-slate-800/35'
                            }`}
                          >
                            <td className="py-3 px-4 align-top">
                              <div className="font-semibold text-slate-100">{proto.shortName}</div>
                              <div className="text-[11px] text-slate-400 mt-0.5">
                                {proto.categoryLabel} · {proto.rfcs.slice(0, 3).join(', ')}
                              </div>
                            </td>
                            <td className="py-3 px-3 align-top font-mono text-[11px] text-slate-300 max-w-[220px]">
                              {proto.encapsulation}
                            </td>
                            <td className="py-3 px-3 align-top text-slate-300 max-w-[230px]">
                              {proto.algorithm}
                            </td>
                            <td className="py-3 px-3 align-top text-right font-mono tabular-nums text-slate-200 whitespace-nowrap">
                              {proto.adminDistance.cisco} / {proto.adminDistance.juniper} / {proto.adminDistance.frr}
                            </td>
                            <td className="py-3 px-3 align-top text-slate-300 max-w-[200px]">
                              {proto.convergenceClass}
                            </td>
                            <td className="py-3 px-4 align-top text-right">
                              <button
                                type="button"
                                aria-label={`Inspect ${proto.shortName}`}
                                className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap"
                              >
                                <span>{isExpanded ? 'Hide' : 'Dossier'}</span>
                                {isExpanded ? (
                                  <ChevronUp className="w-3.5 h-3.5" />
                                ) : (
                                  <ChevronDown className="w-3.5 h-3.5" />
                                )}
                              </button>
                            </td>
                          </tr>

                          {isExpanded && (
                            <tr className="bg-slate-950/75">
                              <td colSpan={6} className="p-5">
                                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                                  <div className="lg:col-span-7 space-y-4">
                                    <div>
                                      <h3 className="text-sm font-semibold text-slate-100">
                                        {proto.name}
                                      </h3>
                                      <p className="text-xs text-slate-400 mt-1">
                                        {proto.primaryUseCase}
                                      </p>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs border-t border-slate-800/80 pt-3">
                                      <div>
                                        <span className="text-slate-500 block">Metric Basis</span>
                                        <span className="text-slate-200 font-medium">{proto.metric}</span>
                                      </div>
                                      <div>
                                        <span className="text-slate-500 block">ECMP / Multi-Path</span>
                                        <span className="text-cyan-300 font-medium">{proto.ecmpSupport}</span>
                                      </div>
                                      <div>
                                        <span className="text-slate-500 block">IPv6 Capability</span>
                                        <span className="text-slate-200">{proto.ipv6Support}</span>
                                      </div>
                                      <div>
                                        <span className="text-slate-500 block">Standards / RFCs</span>
                                        <span className="font-mono text-[11px] text-slate-300">
                                          {proto.rfcs.join(' · ')}
                                        </span>
                                      </div>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 border-t border-slate-800/80 pt-3">
                                      <div>
                                        <div className="text-[11px] font-semibold text-emerald-400 mb-1.5">
                                          Engineering Strengths
                                        </div>
                                        <ul className="space-y-1 text-xs text-slate-300 list-disc pl-4">
                                          {proto.strengths.map((s) => (
                                            <li key={s}>{s}</li>
                                          ))}
                                        </ul>
                                      </div>
                                      <div>
                                        <div className="text-[11px] font-semibold text-amber-400 mb-1.5">
                                          Operational Trade-Offs
                                        </div>
                                        <ul className="space-y-1 text-xs text-slate-300 list-disc pl-4">
                                          {proto.tradeOffs.map((t) => (
                                            <li key={t}>{t}</li>
                                          ))}
                                        </ul>
                                      </div>
                                    </div>

                                    <div className="border-t border-slate-800/80 pt-3 text-xs space-y-1.5">
                                      <div>
                                        <span className="text-slate-500">Packet / PDU Types: </span>
                                        <span className="font-mono text-[11px] text-slate-200">
                                          {proto.packetTypes.join(' · ')}
                                        </span>
                                      </div>
                                      <div>
                                        <span className="text-slate-500">Security Controls: </span>
                                        <span className="text-emerald-300">
                                          {proto.securityMechanisms.join(' · ')}
                                        </span>
                                      </div>
                                    </div>
                                  </div>

                                  <div className="lg:col-span-5 flex flex-col">
                                    <div className="flex items-center justify-between mb-2">
                                      <div className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300">
                                        <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                                        <span>Reference Config ({proto.cliVendor})</span>
                                      </div>
                                      <button
                                        type="button"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          handleCopy(proto.id, proto.cliSnippet);
                                        }}
                                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300 cursor-pointer whitespace-nowrap"
                                      >
                                        {copiedId === proto.id ? (
                                          <>
                                            <Check className="w-3 h-3 text-emerald-400" />
                                            <span>Copied</span>
                                          </>
                                        ) : (
                                          <>
                                            <Copy className="w-3 h-3" />
                                            <span>Copy CLI</span>
                                          </>
                                        )}
                                      </button>
                                    </div>
                                    <pre className="flex-1 p-3.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] leading-relaxed text-cyan-100 overflow-x-auto">
                                      {proto.cliSnippet}
                                    </pre>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 1B: MPLS L3VPN PATH TRACER & LDP HEALTH MONITORING OVERLAY        */}
      {/* ===================================================================== */}
      {activeSection === 'mpls_l3vpn_ldp' && <MplsL3VpnLdpMonitorOverlay />}

      {/* ===================================================================== */}
      {/* TAB 1C: ZEROTRUSTBSD CE SOVEREIGN EDGE & BGP/RPKI WORKBENCH           */}
      {/* ===================================================================== */}
      {activeSection === 'zerotrustbsd_ce' && (
        <ZeroTrustBsdCeProfilePanel firewalls={firewalls} />
      )}

      {/* ===================================================================== */}
      {/* TAB 1D: NETWORK ENGINEERING LAB (CIDR, SRv6, MTU/MSS, QoS & DNSSEC)  */}
      {/* ===================================================================== */}
      {activeSection === 'neteng_lab' && <NetworkEngineeringLabPanel />}

      {/* ===================================================================== */}
      {/* TAB 2: INTERACTIVE ECMP, WCMP/UCMP & DLB FLOWLET LAB                  */}
      {/* ===================================================================== */}
      {activeSection === 'ecmp_lab' && (
        <div className="space-y-6">
          {/* Algorithm Selector & Fault Injection Controls */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Interactive Clos Leaf-Spine ECMP & Flow-Hashing Simulator
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Compare flow churn during spine link failure, hash polarization, asymmetric link capacities (WCMP), and elephant-flow collisions (DLB).
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setDropSpine2((v) => !v)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    dropSpine2
                      ? 'bg-rose-500/15 text-rose-200 border-rose-500/50'
                      : 'bg-slate-950 text-slate-300 border-slate-700 hover:border-slate-600'
                  }`}
                >
                  {dropSpine2 ? 'Spine-2 Link: FAILED' : 'Simulate Spine-2 Failure'}
                </button>
                <button
                  type="button"
                  onClick={() => setEnablePolarization((v) => !v)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    enablePolarization
                      ? 'bg-amber-500/15 text-amber-200 border-amber-500/50'
                      : 'bg-slate-950 text-slate-300 border-slate-700 hover:border-slate-600'
                  }`}
                >
                  {enablePolarization ? 'Polarization: SAME SEED' : 'Unique Per-Tier Seed'}
                </button>
                <button
                  type="button"
                  onClick={() => setInjectElephants((v) => !v)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    injectElephants
                      ? 'bg-cyan-500/15 text-cyan-200 border-cyan-500/50'
                      : 'bg-slate-950 text-slate-300 border-slate-700 hover:border-slate-600'
                  }`}
                >
                  {injectElephants ? 'AI/RDMA Elephant Flows: ON' : 'Uniform Mice Flows Only'}
                </button>
              </div>
            </div>

            {/* Mechanism Selector Buttons */}
            <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-800/80">
              {ECMP_MECHANISMS.map((mech) => {
                const active = selectedEcmp === mech.id;
                return (
                  <button
                    key={mech.id}
                    type="button"
                    onClick={() => setSelectedEcmp(mech.id)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-cyan-600 text-white'
                        : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {mech.name}
                  </button>
                );
              })}
            </div>

            {/* Split Visual: Clos SVG Diagram + Live 5-Tuple Hash Inspector */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 pt-2">
              {/* SVG Clos Fabric */}
              <div className="lg:col-span-8 bg-slate-950/90 border border-slate-800 rounded-xl p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3 text-xs">
                  <span className="font-medium text-slate-200">{activeEcmpSpec.name}</span>
                  <div className="flex items-center gap-3 font-mono tabular-nums text-[11px]">
                    <span className={ecmpSim.peakUtil >= 90 ? 'text-rose-400' : 'text-emerald-400'}>
                      Peak Link Util: {ecmpSim.peakUtil}%
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className={ecmpSim.churnPct > 35 ? 'text-amber-400' : 'text-cyan-300'}>
                      Failover Flow Churn: {ecmpSim.churnPct}% ({ecmpSim.remappedFlows}/{ecmpSim.flows.length})
                    </span>
                  </div>
                </div>

                <svg
                  viewBox="0 0 720 270"
                  className="w-full h-auto"
                  role="img"
                  aria-label="Interactive Clos Leaf-Spine ECMP Forwarding Diagram"
                >
                  {/* Links from Leaf-1 to Spines 1..4 */}
                  {SPINE_NODES.map((spine, idx) => {
                    const sx = 110 + idx * 166;
                    const isFailed = dropSpine2 && spine.id === 1;
                    const util = ecmpSim.utils[spine.id];
                    const isProbePath = ecmpSim.probeTargetSpine === spine.id;
                    const strokeColor = isFailed
                      ? '#f43f5e'
                      : util >= 90
                      ? '#f59e0b'
                      : isProbePath
                      ? '#22d3ee'
                      : '#38bdf8';
                    return (
                      <g key={spine.id}>
                        <line
                          x1={360}
                          y1={206}
                          x2={sx}
                          y2={74}
                          stroke={strokeColor}
                          strokeWidth={isProbePath ? 3.5 : isFailed ? 2 : Math.max(1.5, Math.min(6, util / 20))}
                          strokeDasharray={isFailed ? '6 5' : undefined}
                          opacity={isFailed ? 0.55 : util === 0 ? 0.25 : 0.9}
                        />
                        {/* Spine Box */}
                        <rect
                          x={sx - 64}
                          y={16}
                          width={128}
                          height={60}
                          rx={8}
                          fill={isFailed ? '#3f111c' : '#0f172a'}
                          stroke={isFailed ? '#fb7185' : isProbePath ? '#22d3ee' : '#334155'}
                          strokeWidth={isProbePath ? 2 : 1.2}
                        />
                        <text
                          x={sx}
                          y={36}
                          textAnchor="middle"
                          fill={isFailed ? '#fda4af' : '#f1f5f9'}
                          fontSize={12}
                          fontWeight={600}
                        >
                          {spine.label} ({ecmpSim.spineCaps[spine.id]}G)
                        </text>
                        <text
                          x={sx}
                          y={53}
                          textAnchor="middle"
                          fill={isFailed ? '#fb7185' : util >= 90 ? '#fbbf24' : '#94a3b8'}
                          fontSize={10.5}
                          fontFamily="monospace"
                        >
                          {isFailed
                            ? 'LINK DOWN'
                            : `${ecmpSim.currentLoads[spine.id]}G · ${util}% (${ecmpSim.currentFlowCounts[spine.id]} flows)`}
                        </text>
                        {/* Utilization micro-bar */}
                        <rect x={sx - 48} y={62} width={96} height={5} rx={2.5} fill="#1e293b" />
                        {!isFailed && (
                          <rect
                            x={sx - 48}
                            y={62}
                            width={Math.min(96, Math.round((util / 100) * 96))}
                            height={5}
                            rx={2.5}
                            fill={util >= 90 ? '#f43f5e' : util >= 70 ? '#f59e0b' : '#10b981'}
                          />
                        )}
                      </g>
                    );
                  })}

                  {/* Ingress Leaf / Firewall ECMP Switch */}
                  <rect
                    x={210}
                    y={202}
                    width={300}
                    height={52}
                    rx={8}
                    fill="#0f172a"
                    stroke="#0ea5e9"
                    strokeWidth={1.4}
                  />
                  <text x={360} y={224} textAnchor="middle" fill="#f8fafc" fontSize={12.5} fontWeight={600}>
                    Ingress Leaf / AegisCore ECMP Router
                  </text>
                  <text
                    x={360}
                    y={242}
                    textAnchor="middle"
                    fill="#67e8f9"
                    fontSize={10.5}
                    fontFamily="monospace"
                  >
                    Probe Hash 0x{ecmpSim.probeHashHex} → Spine-{ecmpSim.probeTargetSpine + 1}
                  </text>
                </svg>

                <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                  {activeEcmpSpec.summary}
                </p>
              </div>

              {/* Live 5-Tuple Hash Calculator */}
              <div className="lg:col-span-4 bg-slate-950/90 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-semibold text-slate-100">
                  Live 5-Tuple Flow Hash Inspector
                </div>
                <div className="grid grid-cols-2 gap-2.5 text-xs">
                  <label className="space-y-1">
                    <span className="text-[11px] text-slate-400">Source IP</span>
                    <input
                      type="text"
                      value={probeSrcIp}
                      onChange={(e) => setProbeSrcIp(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-slate-100 text-[11px]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[11px] text-slate-400">Destination IP</span>
                    <input
                      type="text"
                      value={probeDstIp}
                      onChange={(e) => setProbeDstIp(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-slate-100 text-[11px]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[11px] text-slate-400">Src Port</span>
                    <input
                      type="text"
                      value={probeSrcPort}
                      onChange={(e) => setProbeSrcPort(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-slate-100 text-[11px]"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[11px] text-slate-400">Dst Port</span>
                    <input
                      type="text"
                      value={probeDstPort}
                      onChange={(e) => setProbeDstPort(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-slate-100 text-[11px]"
                    />
                  </label>
                </div>

                <div className="flex items-center gap-2 text-xs">
                  <span className="text-[11px] text-slate-400">Protocol:</span>
                  {(['TCP', 'UDP'] as const).map((proto) => (
                    <button
                      key={proto}
                      type="button"
                      onClick={() => setProbeProto(proto)}
                      className={`px-2.5 py-1 rounded-md font-mono text-[11px] cursor-pointer ${
                        probeProto === proto
                          ? 'bg-cyan-600 text-white'
                          : 'bg-slate-900 text-slate-400 border border-slate-800'
                      }`}
                    >
                      {proto}
                    </button>
                  ))}
                </div>

                <div className="pt-3 border-t border-slate-800 space-y-1.5 font-mono text-[11px]">
                  <div className="flex justify-between">
                    <span className="text-slate-500">FNV-1a 32-bit Hash</span>
                    <span className="text-cyan-300 tabular-nums">0x{ecmpSim.probeHashHex}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">Selected Next-Hop</span>
                    <span className="text-emerald-300 font-semibold">
                      Spine-{ecmpSim.probeTargetSpine + 1}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">Algorithm Basis</span>
                    <span className="text-slate-300">{activeEcmpSpec.rfcOrStandard.split(' ')[0]}</span>
                  </div>
                </div>

                {enablePolarization && (
                  <div className="p-2.5 rounded-lg bg-amber-950/50 border border-amber-800/60 text-[11px] text-amber-200 flex items-start gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-400" />
                    <span>
                      Hash Polarization active: Identical leaf/spine hash seeds strand Spine-2 & Spine-4 at 0% utilization.
                    </span>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Complete ECMP vs WCMP vs DLB Comparison Matrix */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                ECMP, Resilient Hashing, WCMP/UCMP & DLB Architectural Comparison
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Mechanism</th>
                    <th className="py-2.5 px-3 font-medium">RFC / Standard</th>
                    <th className="py-2.5 px-3 font-medium text-right">Churn on 1/4 Drop</th>
                    <th className="py-2.5 px-3 font-medium">Elephant Collision</th>
                    <th className="py-2.5 px-4 font-medium">Optimal Deployment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {ECMP_MECHANISMS.map((m) => (
                    <tr key={m.id} className="hover:bg-slate-800/35">
                      <td className="py-3 px-4 font-medium text-slate-100">{m.name}</td>
                      <td className="py-3 px-3 font-mono text-[11px] text-slate-300">{m.rfcOrStandard}</td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-200">
                        ~{m.churnOnLinkDropPct}%
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px]">
                        <span
                          className={
                            m.elephantCollisionRisk === 'LOW'
                              ? 'text-emerald-400'
                              : m.elephantCollisionRisk === 'MEDIUM'
                              ? 'text-amber-400'
                              : 'text-rose-400'
                          }
                        >
                          {m.elephantCollisionRisk}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-slate-300">{m.bestFor}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 3: IS-IS DEEP DIVE — NET BUILDER, TLVS, SR-MPLS & TI-LFA          */}
      {/* ===================================================================== */}
      {activeSection === 'isis_deep_dive' && (
        <div className="space-y-6">
          {/* Interactive NSAP / NET Builder + TI-LFA Fast Reroute Diagram */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* NET Address Builder */}
            <div className="lg:col-span-5 bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Interactive IS-IS NSAP / NET Address Builder
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Auto-convert an IPv4 Loopback into a canonical ISO 10589 System ID and inspect each OSI byte segment.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-400">AFI (Private = 49)</span>
                  <input
                    type="text"
                    value={isisAfi}
                    onChange={(e) => setIsisAfi(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-400">Area ID (Hex)</span>
                  <input
                    type="text"
                    value={isisAreaId}
                    onChange={(e) => setIsisAreaId(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-400">Loopback IPv4 → System ID</span>
                  <input
                    type="text"
                    value={isisLoopback}
                    onChange={(e) => setIsisLoopback(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-400">NSEL (Always 00)</span>
                  <input
                    type="text"
                    value={isisNsel}
                    onChange={(e) => setIsisNsel(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-100"
                  />
                </label>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-mono text-slate-400">Generated NET Address</span>
                  <button
                    type="button"
                    onClick={() => handleCopy('isis-net', `net ${isisNetDecoded.fullNet}`)}
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    {copiedId === 'isis-net' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedId === 'isis-net' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <div className="font-mono text-sm sm:text-base font-semibold tracking-wide tabular-nums">
                  <span className="text-amber-300">{isisNetDecoded.afi}</span>
                  <span className="text-slate-600">.</span>
                  <span className="text-cyan-300">{isisNetDecoded.area}</span>
                  <span className="text-slate-600">.</span>
                  <span className="text-emerald-300">{isisNetDecoded.systemId}</span>
                  <span className="text-slate-600">.</span>
                  <span className="text-purple-300">{isisNetDecoded.nsel}</span>
                </div>
                <div className="grid grid-cols-2 gap-1.5 pt-2 border-t border-slate-800/80 text-[11px] text-slate-400">
                  <div><span className="text-amber-300 font-mono">AFI</span>: Authority & Format (1B)</div>
                  <div><span className="text-cyan-300 font-mono">Area</span>: L1 Routing Area (2B)</div>
                  <div><span className="text-emerald-300 font-mono">SysID</span>: Router Unique ID (6B)</div>
                  <div><span className="text-purple-300 font-mono">NSEL</span>: Network Selector (1B)</div>
                </div>
              </div>
            </div>

            {/* Interactive IS-IS L1/L2 & TI-LFA Fast Reroute Diagram */}
            <div className="lg:col-span-7 bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">
                    IS-IS L1/L2 Hierarchy & Segment Routing TI-LFA (&lt;50ms FRR)
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    RFC 8667 SR-MPLS Topology-Independent Loop-Free Alternate pre-computes PQ-Node repair stacks.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setTiLfaLinkCut((v) => !v)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    tiLfaLinkCut
                      ? 'bg-rose-500/15 text-rose-200 border-rose-500/50'
                      : 'bg-slate-950 text-cyan-300 border-cyan-500/40 hover:bg-slate-800'
                  }`}
                >
                  <Zap className="w-3.5 h-3.5" />
                  <span>{tiLfaLinkCut ? 'Restore Primary L2 Fiber' : 'Simulate Core Link Cut'}</span>
                </button>
              </div>

              <svg
                viewBox="0 0 640 220"
                className="w-full h-auto bg-slate-950/90 border border-slate-800 rounded-lg"
                role="img"
                aria-label="IS-IS L1 L2 Backbone and TI-LFA Sub-50ms Repair Path Diagram"
              >
                {/* Primary Link R1 -> R2 */}
                <line
                  x1={115}
                  y1={64}
                  x2={525}
                  y2={64}
                  stroke={tiLfaLinkCut ? '#f43f5e' : '#10b981'}
                  strokeWidth={tiLfaLinkCut ? 2 : 3}
                  strokeDasharray={tiLfaLinkCut ? '7 5' : undefined}
                />
                <text
                  x={320}
                  y={52}
                  textAnchor="middle"
                  fill={tiLfaLinkCut ? '#fda4af' : '#6ee7b7'}
                  fontSize={10.5}
                  fontFamily="monospace"
                >
                  {tiLfaLinkCut
                    ? 'PRIMARY L2 LINK CUT — BFD 15ms DETECT → TI-LFA ACTIVE (<50ms)'
                    : 'Primary L2 Shortest Path · Metric 10 · Node-SID 16002'}
                </text>

                {/* Backup TI-LFA Path R1 -> R3 (PQ-Node) -> R4 -> R2 */}
                <line
                  x1={115}
                  y1={84}
                  x2={230}
                  y2={156}
                  stroke={tiLfaLinkCut ? '#22d3ee' : '#334155'}
                  strokeWidth={tiLfaLinkCut ? 3 : 1.5}
                />
                <line
                  x1={230}
                  y1={156}
                  x2={410}
                  y2={156}
                  stroke={tiLfaLinkCut ? '#22d3ee' : '#334155'}
                  strokeWidth={tiLfaLinkCut ? 3 : 1.5}
                />
                <line
                  x1={410}
                  y1={156}
                  x2={525}
                  y2={84}
                  stroke={tiLfaLinkCut ? '#22d3ee' : '#334155'}
                  strokeWidth={tiLfaLinkCut ? 3 : 1.5}
                />

                {/* Nodes */}
                {[
                  { x: 115, y: 68, title: 'R1 (L1/L2)', sub: 'SID 16001 · PLR', color: '#0ea5e9' },
                  { x: 525, y: 68, title: 'R2 (L2)', sub: 'SID 16002 · Dest', color: '#10b981' },
                  { x: 230, y: 162, title: 'R3 (L2)', sub: 'PQ-Node · SID 16003', color: tiLfaLinkCut ? '#22d3ee' : '#64748b' },
                  { x: 410, y: 162, title: 'R4 (L2)', sub: 'Adj-SID 24042', color: tiLfaLinkCut ? '#22d3ee' : '#64748b' },
                ].map((n) => (
                  <g key={n.title}>
                    <rect
                      x={n.x - 68}
                      y={n.y - 24}
                      width={136}
                      height={48}
                      rx={8}
                      fill="#0f172a"
                      stroke={n.color}
                      strokeWidth={1.5}
                    />
                    <text x={n.x} y={n.y - 4} textAnchor="middle" fill="#f8fafc" fontSize={11.5} fontWeight={600}>
                      {n.title}
                    </text>
                    <text x={n.x} y={n.y + 13} textAnchor="middle" fill="#94a3b8" fontSize={10} fontFamily="monospace">
                      {n.sub}
                    </text>
                  </g>
                ))}

                {tiLfaLinkCut && (
                  <text x={320} y={206} textAnchor="middle" fill="#67e8f9" fontSize={10.5} fontFamily="monospace">
                    TI-LFA Repair Label Stack Pushed by R1: [Node-SID 16003 → Adj-SID 24042 → Node-SID 16002]
                  </text>
                )}
              </svg>
            </div>
          </div>

          {/* IS-IS TLV Reference Table */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                Essential IS-IS Type-Length-Value (TLV) Catalog
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">TLV</th>
                    <th className="py-2.5 px-3 font-medium">Name</th>
                    <th className="py-2.5 px-3 font-medium">Standard</th>
                    <th className="py-2.5 px-3 font-medium">PDU Scope</th>
                    <th className="py-2.5 px-4 font-medium">Protocol Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {ISIS_TLVS.map((tlv) => (
                    <tr key={tlv.tlvCode} className="hover:bg-slate-800/35">
                      <td className="py-2.5 px-4 font-mono font-semibold text-cyan-300 tabular-nums">
                        TLV {tlv.tlvCode}
                      </td>
                      <td className="py-2.5 px-3 font-medium text-slate-100">{tlv.name}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300">{tlv.rfc}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">{tlv.pduScope}</td>
                      <td className="py-2.5 px-4 text-slate-300">{tlv.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* IS-IS vs OSPF Side-by-Side Matrix */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                IS-IS vs. OSPF Architectural Comparison
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Architectural Dimension</th>
                    <th className="py-2.5 px-4 font-medium text-cyan-300">IS-IS (ISO 10589 / Integrated)</th>
                    <th className="py-2.5 px-4 font-medium text-emerald-300">OSPFv2 / OSPFv3</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {ISIS_VS_OSPF_MATRIX.map((row) => (
                    <tr key={row.dimension} className="hover:bg-slate-800/35">
                      <td className="py-2.5 px-4 font-medium text-slate-100">{row.dimension}</td>
                      <td className="py-2.5 px-4 text-slate-300">{row.isis}</td>
                      <td className="py-2.5 px-4 text-slate-300">{row.ospf}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* OSPFv2 / OSPFv3 Deep Dive Workbench */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Interactive OSPF Reference Bandwidth Cost Calculator */}
            <div className="lg:col-span-5 bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  OSPFv2 / OSPFv3 Reference Bandwidth Cost Calculator
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Formula: Cost = floor(Reference Bandwidth / Interface Bandwidth). Default 100 Mbps collapses 1G–400G links to identical Cost 1!
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {[
                  { label: '100M (Legacy Default)', value: 100 },
                  { label: '10G', value: 10000 },
                  { label: '100G', value: 100000 },
                  { label: '400G (Recommended)', value: 400000 },
                  { label: '1Tbps', value: 1000000 },
                ].map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setOspfRefBwMbps(opt.value)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      ospfRefBwMbps === opt.value
                        ? 'bg-emerald-600 text-white'
                        : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <div className="border border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="bg-slate-950/70 border-b border-slate-800 text-[11px] font-mono text-slate-400">
                      <th className="py-2 px-3">Interface Speed</th>
                      <th className="py-2 px-3 text-right">OSPF Cost</th>
                      <th className="py-2 px-3 text-right">Differentiation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {ospfCostRows.map((row) => (
                      <tr key={row.label}>
                        <td className="py-2 px-3 text-slate-200">{row.label}</td>
                        <td className="py-2 px-3 text-right font-mono font-semibold tabular-nums text-cyan-300">
                          {row.cost.toLocaleString()}
                        </td>
                        <td className="py-2 px-3 text-right font-mono text-[11px]">
                          {row.collapsed ? (
                            <span className="text-amber-400">Collapsed (=1)</span>
                          ) : (
                            <span className="text-emerald-400">Distinct</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* OSPF 7-State Neighbor Machine + Area Types */}
            <div className="lg:col-span-7 bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  OSPF Neighbor Adjacency State Machine (RFC 2328 §10.1)
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Deterministic progression from Hello discovery through DBD LSDB exchange to Full SPF convergence.
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {OSPF_NEIGHBOR_STATES.map((st) => (
                  <div
                    key={st.state}
                    className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 space-y-1"
                  >
                    <div className="font-mono text-xs font-semibold text-emerald-300">{st.state}</div>
                    <div className="text-[11px] text-slate-400 leading-relaxed">{st.detail}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* OSPF LSA Types 1–11 & Area Types */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                OSPFv2 & OSPFv3 Link-State Advertisement (LSA Types 1–11) Reference
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">LSA</th>
                    <th className="py-2.5 px-3 font-medium">Name</th>
                    <th className="py-2.5 px-3 font-medium">Originator</th>
                    <th className="py-2.5 px-3 font-medium">Flooding Scope</th>
                    <th className="py-2.5 px-4 font-medium">Purpose</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {OSPF_LSA_TYPES.map((lsa) => (
                    <tr key={lsa.typeNumber} className="hover:bg-slate-800/35">
                      <td className="py-2.5 px-4 font-mono font-semibold text-emerald-300 whitespace-nowrap">
                        {lsa.typeNumber}
                      </td>
                      <td className="py-2.5 px-3 font-medium text-slate-100">{lsa.name}</td>
                      <td className="py-2.5 px-3 text-slate-300">{lsa.originator}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">{lsa.floodingScope}</td>
                      <td className="py-2.5 px-4 text-slate-300">{lsa.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                OSPF Area Types & LSA Filtering Matrix (RFC 2328 / RFC 3101)
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Area Type</th>
                    <th className="py-2.5 px-3 font-medium">Allowed LSAs</th>
                    <th className="py-2.5 px-3 font-medium">Auto Default Route</th>
                    <th className="py-2.5 px-4 font-medium">Recommended Deployment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {OSPF_AREA_TYPES.map((area) => (
                    <tr key={area.areaType} className="hover:bg-slate-800/35">
                      <td className="py-2.5 px-4 font-medium text-slate-100">{area.areaType}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-cyan-300">{area.allowedLsas}</td>
                      <td className="py-2.5 px-3 text-slate-300">{area.defaultRouteInjected}</td>
                      <td className="py-2.5 px-4 text-slate-300">{area.bestUseCase}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 4: ROUTING CONTROL-PLANE SECURITY & HARDENING AUDIT               */}
      {/* ===================================================================== */}
      {activeSection === 'routing_security' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Routing Control-Plane Security & Hardening Checklist
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Aligned with RFC 7454, MANRS, NIST SP 800-189, ANSSI Backbone Hardening, and DORA/NIS2 resilience mandates.
              </p>
            </div>
            <div className="font-mono text-xs tabular-nums text-emerald-300">
              {securityMetrics.passed}/{securityMetrics.total} Enforced ({securityMetrics.pct}%)
            </div>
          </div>

          <div className="divide-y divide-slate-800/80">
            {ROUTING_SECURITY_CONTROLS.map((ctrl) => {
              const enabled = Boolean(securityState[ctrl.id]);
              return (
                <div
                  key={ctrl.id}
                  className="p-4 sm:px-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-slate-800/30 transition-colors"
                >
                  <div className="space-y-1 max-w-4xl">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
                      <span className="text-cyan-300 font-semibold">{ctrl.code}</span>
                      <span aria-hidden="true">·</span>
                      <span>{ctrl.standardRef}</span>
                      <span aria-hidden="true">·</span>
                      <span>{ctrl.targetProtocols}</span>
                      <span aria-hidden="true">·</span>
                      <span className={ctrl.severity === 'CRITICAL' ? 'text-rose-400' : 'text-amber-400'}>
                        {ctrl.severity}
                      </span>
                    </div>
                    <div className="text-sm font-medium text-slate-100">{ctrl.title}</div>
                    <p className="text-xs text-slate-400">
                      <span className="text-slate-300 font-medium">Mitigates:</span> {ctrl.threatMitigated}
                    </p>
                    <p className="text-xs text-slate-400">
                      <span className="text-emerald-300 font-medium">Enforcement:</span> {ctrl.enforcementRule}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() =>
                      setSecurityState((prev) => ({ ...prev, [ctrl.id]: !prev[ctrl.id] }))
                    }
                    className={`px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      enabled
                        ? 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40'
                        : 'bg-slate-950 text-slate-400 border-slate-700 hover:text-slate-200'
                    }`}
                  >
                    {enabled ? 'Enforced' : 'Mark Enforced'}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 5: GLOSSARY OF TERMS + VERIFIED IEEE / RFC DOI & ISBN REFERENCES  */}
      {/* ===================================================================== */}
      {activeSection === 'glossary_references' && (
        <div className="space-y-6">
          {/* Interactive Glossary Section */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-800 space-y-4">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">
                    Technical Glossary of Routing, ECMP, IS-IS, OSPF & IEEE Terms
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Every term is cross-referenced to its authoritative IEEE / IETF RFC DOI and textbook ISBN-13 below.
                  </p>
                </div>
                <div className="relative w-full lg:w-72 shrink-0">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={glossarySearch}
                    onChange={(e) => setGlossarySearch(e.target.value)}
                    placeholder="Search term, DOI, ISBN, TLV, LFA..."
                    className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setGlossaryDomain('ALL')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    glossaryDomain === 'ALL'
                      ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                      : 'bg-slate-950/60 text-slate-400 hover:text-slate-200 border border-slate-800'
                  }`}
                >
                  All Terms ({ROUTING_GLOSSARY_TERMS.length})
                </button>
                {(Object.keys(GLOSSARY_DOMAIN_LABELS) as GlossaryDomain[]).map((dom) => {
                  const count = ROUTING_GLOSSARY_TERMS.filter((g) => g.domain === dom).length;
                  const active = glossaryDomain === dom;
                  return (
                    <button
                      key={dom}
                      type="button"
                      onClick={() => setGlossaryDomain(dom)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        active
                          ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                          : 'bg-slate-950/60 text-slate-400 hover:text-slate-200 border border-slate-800'
                      }`}
                    >
                      {GLOSSARY_DOMAIN_LABELS[dom]} ({count})
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="divide-y divide-slate-800/80">
              {filteredGlossary.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  No glossary terms match &ldquo;{glossarySearch}&rdquo;.
                </div>
              ) : (
                filteredGlossary.map((item) => (
                  <div key={item.id} className="p-4 sm:px-5 hover:bg-slate-800/30 transition-colors space-y-1.5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className="text-sm font-semibold text-slate-100">{item.term}</span>
                        {item.acronym && (
                          <span className="font-mono text-xs text-cyan-300 font-semibold">
                            ({item.acronym})
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] font-mono text-slate-400">{item.domainLabel}</span>
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed max-w-5xl">
                      {item.definition}
                    </p>
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] font-mono text-slate-400 pt-0.5">
                      <span className="text-emerald-400">{item.standardRef}</span>
                      {item.doi && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-cyan-300">DOI: {item.doi}</span>
                        </>
                      )}
                      {item.isbnRef && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-amber-300">ISBN-13: {item.isbnRef}</span>
                        </>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Verified Standards (IEEE / IETF RFC DOI) & Textbooks (ISBN-13) Bibliography */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Verified IEEE Standards (DOI), IETF RFCs (DOI) &amp; Authoritative Textbooks (ISBN-13)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Normative engineering bibliography with copyable IEEE-format citations for architecture HLD/LLD reports and academic whitepapers.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {(['ALL', 'IEEE', 'IETF RFC', 'TEXTBOOK (ISBN)'] as const).map((body) => (
                  <button
                    key={body}
                    type="button"
                    onClick={() => setCitationBodyFilter(body)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      citationBodyFilter === body
                        ? 'bg-cyan-600 text-white'
                        : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {body === 'ALL' ? `All (${STANDARDS_AND_ISBN_REFERENCES.length})` : body}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Source &amp; Identifier</th>
                    <th className="py-2.5 px-3 font-medium">Title &amp; Authors</th>
                    <th className="py-2.5 px-3 font-medium">DOI / ISBN-13</th>
                    <th className="py-2.5 px-3 font-medium">Scope</th>
                    <th className="py-2.5 px-4 font-medium text-right">Cite</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {filteredCitations.map((ref) => (
                    <tr key={ref.id} className="hover:bg-slate-800/35">
                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <div className="font-mono text-[11px] font-semibold text-cyan-300">
                          {ref.body}
                        </div>
                        <div className="text-slate-100 font-medium mt-0.5">{ref.identifier}</div>
                        <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                          {ref.year}
                        </div>
                      </td>
                      <td className="py-3 px-3 align-top max-w-[300px]">
                        <div className="text-slate-100 font-medium leading-snug">{ref.title}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">{ref.authorsOrGroup}</div>
                      </td>
                      <td className="py-3 px-3 align-top font-mono text-[11px] text-emerald-300 max-w-[230px] break-all">
                        {ref.doiOrIsbn}
                      </td>
                      <td className="py-3 px-3 align-top text-slate-300 max-w-[220px]">
                        {ref.scope}
                      </td>
                      <td className="py-3 px-4 align-top text-right">
                        <button
                          type="button"
                          onClick={() => handleCopy(ref.id, ref.ieeeCitationText)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300 cursor-pointer whitespace-nowrap"
                        >
                          {copiedId === ref.id ? (
                            <>
                              <Check className="w-3 h-3 text-emerald-400" />
                              <span>Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3 h-3" />
                              <span>IEEE Cite</span>
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Interactive BGP Hijack & RPKI ROA Replay Simulator */}
      {activeSection === 'bgp_hijack_sim' && <BgpHijackRpkiReplaySimulator />}
    </div>
  );
};
