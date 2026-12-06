import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  GitBranch,
  Network,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';
import { EcmpTrafficDistributionHeatmapD3 } from './EcmpTrafficDistributionHeatmapD3';

interface BgpPeerSession {
  id: string;
  neighborName: string;
  neighborIp: string;
  remoteAsn: number;
  localAsn: number;
  sessionType: 'eBGP IXP' | 'eBGP DCI' | 'iBGP EVPN-RR';
  corridor: string;
  state: 'ESTABLISHED' | 'BFD_DOWN';
  prefixesRx: number;
  prefixesTx: number;
  rpkiRoa: 'STRICT_VALID' | 'INTERNAL_RR';
  bfdTimer: string;
  authMode: 'TCP-AO (SHA-256)' | 'MD5 + GTSM';
  uptime: string;
}

interface EcmpPathMember {
  id: string;
  group: 'DCI-EU-400G (4-Way)' | 'UAE-IN-SUBSEA (4-Way)' | 'SPINE-LEAF-K8S (8-Way)';
  nextHop: string;
  interfaceName: string;
  protocolSource: 'eBGP Multipath' | 'IS-IS L2 ECMP';
  baselineGbps: number;
  capacityGbps: number;
  status: 'ACTIVE' | 'DRAINED_FAILOVER';
}

interface IsisAdjacency {
  id: string;
  systemId: string;
  routerName: string;
  interfaceName: string;
  level: 'Level-2' | 'Level-1/2';
  state: 'UP' | 'DOWN_TILFA';
  wideMetric: number;
  srv6Sid: string;
  spfConvergenceMs: number;
  tiLfaBackupPath: string;
}

const INITIAL_BGP_PEERS: BgpPeerSession[] = [
  {
    id: 'bgp-decix',
    neighborName: 'DE-CIX Frankfurt RS-1',
    neighborIp: '80.81.192.156',
    remoteAsn: 6695,
    localAsn: 65100,
    sessionType: 'eBGP IXP',
    corridor: 'Frankfurt FR5 Sovereign Core',
    state: 'ESTABLISHED',
    prefixesRx: 412840,
    prefixesTx: 64,
    rpkiRoa: 'STRICT_VALID',
    bfdTimer: '3×15ms (45ms)',
    authMode: 'TCP-AO (SHA-256)',
    uptime: '142d 09h',
  },
  {
    id: 'bgp-franceix',
    neighborName: 'France-IX Paris PA4',
    neighborIp: '37.49.236.12',
    remoteAsn: 51706,
    localAsn: 65100,
    sessionType: 'eBGP IXP',
    corridor: 'Paris Equinix PA4 (SecNumCloud)',
    state: 'ESTABLISHED',
    prefixesRx: 289410,
    prefixesTx: 64,
    rpkiRoa: 'STRICT_VALID',
    bfdTimer: '3×15ms (45ms)',
    authMode: 'TCP-AO (SHA-256)',
    uptime: '118d 21h',
  },
  {
    id: 'bgp-uaeix',
    neighborName: 'UAE-IX Dubai / Fujairah Edge',
    neighborIp: '185.1.124.44',
    remoteAsn: 59645,
    localAsn: 65100,
    sessionType: 'eBGP DCI',
    corridor: 'Fujairah CLS ↔ Arabian Sea Subsea',
    state: 'ESTABLISHED',
    prefixesRx: 146920,
    prefixesTx: 48,
    rpkiRoa: 'STRICT_VALID',
    bfdTimer: '3×20ms (60ms)',
    authMode: 'TCP-AO (SHA-256)',
    uptime: '96d 14h',
  },
  {
    id: 'bgp-mumbai',
    neighborName: 'Equinix MB2 Mumbai Peering',
    neighborIp: '103.247.18.19',
    remoteAsn: 45528,
    localAsn: 65100,
    sessionType: 'eBGP DCI',
    corridor: 'Mumbai CLS (EIG / IMEWE / TGN-Gulf)',
    state: 'ESTABLISHED',
    prefixesRx: 198340,
    prefixesTx: 48,
    rpkiRoa: 'STRICT_VALID',
    bfdTimer: '3×20ms (60ms)',
    authMode: 'TCP-AO (SHA-256)',
    uptime: '84d 06h',
  },
  {
    id: 'bgp-evpn-rr1',
    neighborName: 'EVPN Route Reflector Spine-01',
    neighborIp: '10.255.0.11',
    remoteAsn: 65100,
    localAsn: 65100,
    sessionType: 'iBGP EVPN-RR',
    corridor: 'VXLAN / GENEVE L2VPN EVPN Overlay',
    state: 'ESTABLISHED',
    prefixesRx: 18420,
    prefixesTx: 18420,
    rpkiRoa: 'INTERNAL_RR',
    bfdTimer: '3×10ms (30ms)',
    authMode: 'MD5 + GTSM',
    uptime: '214d 03h',
  },
  {
    id: 'bgp-evpn-rr2',
    neighborName: 'EVPN Route Reflector Spine-02',
    neighborIp: '10.255.0.12',
    remoteAsn: 65100,
    localAsn: 65100,
    sessionType: 'iBGP EVPN-RR',
    corridor: 'VXLAN / GENEVE L2VPN EVPN Overlay',
    state: 'ESTABLISHED',
    prefixesRx: 18420,
    prefixesTx: 18420,
    rpkiRoa: 'INTERNAL_RR',
    bfdTimer: '3×10ms (30ms)',
    authMode: 'MD5 + GTSM',
    uptime: '214d 03h',
  },
];

const INITIAL_ECMP_MEMBERS: EcmpPathMember[] = [
  {
    id: 'ecmp-1',
    group: 'DCI-EU-400G (4-Way)',
    nextHop: '10.254.1.1 (North-A)',
    interfaceName: 'et-0/0/0',
    protocolSource: 'IS-IS L2 ECMP',
    baselineGbps: 148,
    capacityGbps: 400,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-2',
    group: 'DCI-EU-400G (4-Way)',
    nextHop: '10.254.1.5 (North-B)',
    interfaceName: 'et-0/0/1',
    protocolSource: 'IS-IS L2 ECMP',
    baselineGbps: 152,
    capacityGbps: 400,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-3',
    group: 'DCI-EU-400G (4-Way)',
    nextHop: '10.254.2.1 (South-A)',
    interfaceName: 'et-0/0/2',
    protocolSource: 'IS-IS L2 ECMP',
    baselineGbps: 146,
    capacityGbps: 400,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-4',
    group: 'DCI-EU-400G (4-Way)',
    nextHop: '10.254.2.5 (South-B)',
    interfaceName: 'et-0/0/3',
    protocolSource: 'IS-IS L2 ECMP',
    baselineGbps: 150,
    capacityGbps: 400,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-5',
    group: 'UAE-IN-SUBSEA (4-Way)',
    nextHop: '172.30.10.1 (EIG)',
    interfaceName: 'et-0/1/0',
    protocolSource: 'eBGP Multipath',
    baselineGbps: 88,
    capacityGbps: 200,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-6',
    group: 'UAE-IN-SUBSEA (4-Way)',
    nextHop: '172.30.10.5 (IMEWE)',
    interfaceName: 'et-0/1/1',
    protocolSource: 'eBGP Multipath',
    baselineGbps: 91,
    capacityGbps: 200,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-7',
    group: 'UAE-IN-SUBSEA (4-Way)',
    nextHop: '172.30.10.9 (TGN-Gulf)',
    interfaceName: 'et-0/1/2',
    protocolSource: 'eBGP Multipath',
    baselineGbps: 86,
    capacityGbps: 200,
    status: 'ACTIVE',
  },
  {
    id: 'ecmp-8',
    group: 'UAE-IN-SUBSEA (4-Way)',
    nextHop: '172.30.10.13 (IEX)',
    interfaceName: 'et-0/1/3',
    protocolSource: 'eBGP Multipath',
    baselineGbps: 89,
    capacityGbps: 200,
    status: 'ACTIVE',
  },
];

const INITIAL_ISIS_ADJACENCIES: IsisAdjacency[] = [
  {
    id: 'isis-1',
    systemId: '1921.6800.1001',
    routerName: 'spine-pa4-01.eu',
    interfaceName: 'et-0/0/0',
    level: 'Level-2',
    state: 'UP',
    wideMetric: 10,
    srv6Sid: 'fc00:aeg1:0001::/48',
    spfConvergenceMs: 11.4,
    tiLfaBackupPath: 'spine-pa4-02 via et-0/0/1 (14ms TI-LFA)',
  },
  {
    id: 'isis-2',
    systemId: '1921.6800.1002',
    routerName: 'spine-fr5-01.eu',
    interfaceName: 'et-0/0/1',
    level: 'Level-2',
    state: 'UP',
    wideMetric: 10,
    srv6Sid: 'fc00:aeg1:0002::/48',
    spfConvergenceMs: 12.1,
    tiLfaBackupPath: 'spine-zh4-01 via et-0/0/2 (16ms TI-LFA)',
  },
  {
    id: 'isis-3',
    systemId: '1921.6800.1003',
    routerName: 'spine-zh4-01.eu',
    interfaceName: 'et-0/0/2',
    level: 'Level-2',
    state: 'UP',
    wideMetric: 20,
    srv6Sid: 'fc00:aeg1:0003::/48',
    spfConvergenceMs: 13.8,
    tiLfaBackupPath: 'spine-pa4-01 via et-0/0/0 (15ms TI-LFA)',
  },
  {
    id: 'isis-4',
    systemId: '1921.6800.2001',
    routerName: 'edge-fujairah-01.ae',
    interfaceName: 'et-0/1/0',
    level: 'Level-1/2',
    state: 'UP',
    wideMetric: 15,
    srv6Sid: 'fc00:aeg2:0010::/48',
    spfConvergenceMs: 14.2,
    tiLfaBackupPath: 'edge-fujairah-02 via et-0/1/1 (18ms TI-LFA)',
  },
  {
    id: 'isis-5',
    systemId: '1921.6800.2002',
    routerName: 'edge-mumbai-01.in',
    interfaceName: 'et-0/1/2',
    level: 'Level-1/2',
    state: 'UP',
    wideMetric: 15,
    srv6Sid: 'fc00:aeg2:0020::/48',
    spfConvergenceMs: 15.6,
    tiLfaBackupPath: 'edge-mumbai-02 via et-0/1/3 (19ms TI-LFA)',
  },
];

export const BgpEcmpIsisPeeringPanel: React.FC = () => {
  const [activePlane, setActivePlane] = useState<'ALL' | 'BGP' | 'ECMP' | 'ISIS'>('ALL');
  const [ecmpGroupFilter, setEcmpGroupFilter] = useState<'DCI-EU-400G (4-Way)' | 'UAE-IN-SUBSEA (4-Way)'>(
    'DCI-EU-400G (4-Way)'
  );
  const [flapSimulated, setFlapSimulated] = useState<boolean>(false);
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [jitterTick, setJitterTick] = useState<number>(0);
  const [lastSampleZ, setLastSampleZ] = useState<string>(() => formatZuluTime());

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setJitterTick((t) => t + 1);
      setLastSampleZ(formatZuluTime());
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const bgpPeers = useMemo(() => {
    return INITIAL_BGP_PEERS.map((peer) => {
      if (flapSimulated && peer.id === 'bgp-decix') {
        return { ...peer, state: 'BFD_DOWN' as const, prefixesRx: 0 };
      }
      return peer;
    });
  }, [flapSimulated]);

  const isisAdjacencies = useMemo(() => {
    return INITIAL_ISIS_ADJACENCIES.map((adj) => {
      if (flapSimulated && adj.id === 'isis-1') {
        return { ...adj, state: 'DOWN_TILFA' as const, spfConvergenceMs: 14.0 };
      }
      return adj;
    });
  }, [flapSimulated]);

  const ecmpMembers = useMemo(() => {
    return INITIAL_ECMP_MEMBERS.filter((m) => m.group === ecmpGroupFilter).map((member, idx) => {
      const isFailedLink = flapSimulated && idx === 0;
      const wave = ((jitterTick + idx * 2) % 5) - 2;
      if (isFailedLink) {
        return {
          ...member,
          status: 'DRAINED_FAILOVER' as const,
          liveGbps: 0,
        };
      }
      // Redistribute failed link's load evenly across remaining 3 ECMP next-hops
      const redistributedBonus = flapSimulated ? Math.round(member.baselineGbps / 3) : 0;
      return {
        ...member,
        status: 'ACTIVE' as const,
        liveGbps: Math.max(10, member.baselineGbps + redistributedBonus + wave * 2),
      };
    });
  }, [ecmpGroupFilter, flapSimulated, jitterTick]);

  const summary = useMemo(() => {
    const establishedBgp = bgpPeers.filter((p) => p.state === 'ESTABLISHED').length;
    const totalPrefixes = bgpPeers.reduce((sum, p) => sum + p.prefixesRx, 0);
    const activeEcmp = ecmpMembers.filter((m) => m.status === 'ACTIVE');
    const maxGbps = Math.max(...activeEcmp.map((m) => m.liveGbps), 1);
    const minGbps = Math.min(...activeEcmp.map((m) => m.liveGbps), maxGbps);
    const hashSkewPct = Number((((maxGbps - minGbps) / maxGbps) * 100).toFixed(1));
    const upIsis = isisAdjacencies.filter((a) => a.state === 'UP').length;
    return {
      establishedBgp,
      totalBgp: bgpPeers.length,
      totalPrefixes,
      activeEcmpCount: activeEcmp.length,
      totalEcmpCount: ecmpMembers.length,
      hashSkewPct,
      upIsis,
      totalIsis: isisAdjacencies.length,
    };
  }, [bgpPeers, ecmpMembers, isisAdjacencies]);

  const handleExportFrrConfig = () => {
    const frrConfig = `! AegisCore XDR — Hardened FRRouting (BGP EVPN + ECMP Multipath + IS-IS L2 TI-LFA)
! Generated: ${new Date().toISOString()}
frr defaults datacenter
hostname aegiscore-spine-pa4-01
!
router isis AEGIS_CORE
 net 49.0001.1921.6800.1001.00
 is-type level-2-only
 metric-style wide
 fast-reroute ti-lfa
 segment-routing on
 segment-routing srv6
!
router bgp 65100
 bgp router-id 10.255.0.11
 bgp log-neighbor-changes
 bgp bestpath as-path multipath-relax
 maximum-paths 8
 maximum-paths ibgp 8
 !
 neighbor 80.81.192.156 remote-as 6695
 neighbor 80.81.192.156 description DE-CIX-Frankfurt-RS1
 neighbor 80.81.192.156 bfd
 neighbor 185.1.124.44 remote-as 59645
 neighbor 185.1.124.44 description UAE-IX-Fujairah-Edge
 neighbor 185.1.124.44 bfd
 neighbor 103.247.18.19 remote-as 45528
 neighbor 103.247.18.19 description Equinix-MB2-Mumbai
 neighbor 103.247.18.19 bfd
 !
 address-family l2vpn evpn
  neighbor 10.255.0.12 activate
  advertise-all-vni
 exit-address-family
!
bfd
 profile fast-dci
  transmit-interval 15
  receive-interval 15
  detect-multiplier 3
!`;
    const blob = new Blob([frrConfig], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-bgp-ecmp-isis-frr-${new Date().toISOString().slice(0, 10)}.conf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="BGP, ECMP, and IS-IS Peering Telemetry"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={flapSimulated ? 'text-amber-300 font-semibold' : 'text-emerald-300 font-semibold'}>
              {flapSimulated
                ? 'TI-LFA / ECMP Sub-45ms Failover Active'
                : 'All Routing Planes Converged'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              BGP {summary.establishedBgp}/{summary.totalBgp} Established
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              ECMP {summary.activeEcmpCount}/{summary.totalEcmpCount} Paths (Skew {summary.hashSkewPct}%)
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              IS-IS {summary.upIsis}/{summary.totalIsis} L2 Up
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Sampled {lastSampleZ}</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              BGP (eBGP / EVPN), Multi-Path ECMP &amp; IS-IS Underlay Peering Control Plane
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <div
            role="group"
            aria-label="Filter routing control plane view"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800"
          >
            {(
              [
                { id: 'ALL', label: 'All Planes' },
                { id: 'BGP', label: 'BGP Peering' },
                { id: 'ECMP', label: 'ECMP Hash' },
                { id: 'ISIS', label: 'IS-IS Underlay' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActivePlane(tab.id)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                  activePlane === tab.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 transition-colors cursor-pointer"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3 h-3 text-cyan-400" />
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
            onClick={() => setFlapSimulated((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer ${
              flapSimulated
                ? 'bg-rose-950/50 border-rose-600/70 text-rose-200 hover:bg-rose-950/70'
                : 'bg-slate-950 hover:bg-slate-900 border-slate-700 text-amber-200'
            }`}
          >
            {flapSimulated ? (
              <>
                <RefreshCw className="w-3 h-3 text-emerald-400" />
                <span>Restore Primary Link</span>
              </>
            ) : (
              <>
                <Zap className="w-3 h-3 text-amber-400" />
                <span>Simulate Link Flap (BFD/TI-LFA)</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleExportFrrConfig}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>FRR Config</span>
          </button>
        </div>
      </div>

      {flapSimulated && (
        <div className="rounded-lg bg-amber-950/25 border border-amber-700/60 px-3.5 py-2.5 text-xs font-mono text-amber-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <span>
            Simulated optical link flap on <strong className="text-slate-100">et-0/0/0</strong> and{' '}
            <strong className="text-slate-100">DE-CIX RS-1</strong>: BFD (3×15ms) withdrew the
            degraded eBGP session in 45 ms while IS-IS TI-LFA converged in 14.0 ms, rebalancing ECMP
            flows across the 3 surviving equal-cost paths with zero blackholing.
          </span>
        </div>
      )}

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">BGP Rib / EVPN Prefixes</div>
          <div className="text-xl font-bold text-cyan-300 mt-0.5">
            {summary.totalPrefixes.toLocaleString()}
          </div>
          <div className="text-[10.5px] text-emerald-400 mt-0.5">100% RPKI ROA Enforced</div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">ECMP Hash Balance Skew</div>
          <div className="text-xl font-bold text-emerald-400 mt-0.5">{summary.hashSkewPct}%</div>
          <div className="text-[10.5px] text-slate-400 mt-0.5">
            {summary.activeEcmpCount}/{summary.totalEcmpCount} Active Next-Hops (L4 5-Tuple)
          </div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">IS-IS L2 SPF / TI-LFA</div>
          <div className="text-xl font-bold text-slate-100 mt-0.5">14.0 ms</div>
          <div className="text-[10.5px] text-cyan-300 mt-0.5">SRv6 Micro-SID Fast Reroute</div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">BFD Failure Detection</div>
          <div className="text-xl font-bold text-amber-300 mt-0.5">45 ms</div>
          <div className="text-[10.5px] text-slate-400 mt-0.5">3×15ms Hardware Offload</div>
        </div>
      </div>

      {/* 1. BGP Peering Table */}
      {(activePlane === 'ALL' || activePlane === 'BGP') && (
        <div className="space-y-2.5">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="font-semibold text-slate-200 flex items-center gap-2">
              <Network className="w-4 h-4 text-cyan-400" />
              <span>eBGP Internet Exchange, UAE–India DCI &amp; iBGP EVPN Sessions (AS65100)</span>
            </span>
            <span className="text-slate-400">TCP-AO · RPKI Strict · BFD Armed</span>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                  <th className="py-2.5 px-3 font-semibold">BGP Neighbor / Corridor</th>
                  <th className="py-2.5 px-3 font-semibold">Peer IP · ASN</th>
                  <th className="py-2.5 px-3 font-semibold">Session Type</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Prefixes Rx / Tx</th>
                  <th className="py-2.5 px-3 font-semibold">RPKI &amp; Auth</th>
                  <th className="py-2.5 px-3 font-semibold text-right">State / BFD</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {bgpPeers.map((peer) => {
                  const isUp = peer.state === 'ESTABLISHED';
                  return (
                    <tr
                      key={peer.id}
                      className={
                        isUp
                          ? 'hover:bg-slate-900/60 transition-colors'
                          : 'bg-rose-950/20 hover:bg-rose-950/30 transition-colors'
                      }
                    >
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-slate-100">{peer.neighborName}</div>
                        <div className="text-[10.5px] text-slate-400">{peer.corridor}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] tabular-nums whitespace-nowrap">
                        <div className="text-slate-200">{peer.neighborIp}</div>
                        <div className="text-cyan-300">AS{peer.remoteAsn}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                        {peer.sessionType}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums whitespace-nowrap">
                        <span className="text-slate-100 font-semibold">
                          {peer.prefixesRx.toLocaleString()}
                        </span>
                        <span className="text-slate-500"> / {peer.prefixesTx.toLocaleString()}</span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                        <div className="text-emerald-300">{peer.rpkiRoa.replace('_', ' ')}</div>
                        <div className="text-[10px] text-slate-400">{peer.authMode}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right whitespace-nowrap">
                        {isUp ? (
                          <div className="inline-flex flex-col items-end">
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>ESTABLISHED</span>
                            </span>
                            <span className="text-[10px] text-slate-400">
                              {peer.bfdTimer} · {peer.uptime}
                            </span>
                          </div>
                        ) : (
                          <div className="inline-flex flex-col items-end">
                            <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              <span>BFD DOWN</span>
                            </span>
                            <span className="text-[10px] text-rose-300">Traffic shifted in 45ms</span>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* 2. ECMP Multi-Path Load Distribution */}
      {(activePlane === 'ALL' || activePlane === 'ECMP') && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-mono font-semibold text-slate-100 flex items-center gap-2">
                <Activity className="w-4 h-4 text-emerald-400" />
                <span>ECMP Multi-Path Load Distribution (Gbps per Equal-Cost Next-Hop)</span>
              </span>

              <div className="inline-flex p-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10.5px]">
                {(['DCI-EU-400G (4-Way)', 'UAE-IN-SUBSEA (4-Way)'] as const).map((grp) => (
                  <button
                    key={grp}
                    type="button"
                    onClick={() => setEcmpGroupFilter(grp)}
                    className={`px-2 py-0.5 rounded transition-colors cursor-pointer ${
                      ecmpGroupFilter === grp
                        ? 'bg-slate-800 text-cyan-200 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {grp}
                  </button>
                ))}
              </div>
            </div>

            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={ecmpMembers} margin={{ top: 10, right: 16, left: -10, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="nextHop"
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  />
                  <YAxis
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    unit="G"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#1e293b',
                      borderRadius: '6px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#e2e8f0',
                    }}
                    formatter={(value) => [`${Number(value ?? 0)} Gbps`, 'Active ECMP Load']}
                  />
                  <Bar dataKey="liveGbps" radius={[4, 4, 0, 0]} barSize={36}>
                    {ecmpMembers.map((entry) => (
                      <Cell
                        key={entry.id}
                        fill={
                          entry.status === 'DRAINED_FAILOVER'
                            ? '#f43f5e'
                            : flapSimulated
                            ? '#f59e0b'
                            : '#22d3ee'
                        }
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2.5">
            <div className="text-xs font-mono font-semibold text-slate-100 pb-2 border-b border-slate-800">
              ECMP Next-Hop Hash Table ({ecmpGroupFilter})
            </div>
            <div className="space-y-2 font-mono text-xs">
              {ecmpMembers.map((m) => (
                <div
                  key={m.id}
                  className={`p-2.5 rounded border flex items-center justify-between gap-2 ${
                    m.status === 'DRAINED_FAILOVER'
                      ? 'bg-rose-950/20 border-rose-700/60'
                      : 'bg-slate-900/70 border-slate-800'
                  }`}
                >
                  <div>
                    <div className="text-slate-100 font-semibold">{m.nextHop}</div>
                    <div className="text-[10.5px] text-slate-400">
                      {m.interfaceName} · {m.protocolSource}
                    </div>
                  </div>
                  <div className="text-right tabular-nums">
                    <div
                      className={`font-bold ${
                        m.status === 'DRAINED_FAILOVER' ? 'text-rose-400' : 'text-cyan-300'
                      }`}
                    >
                      {m.liveGbps} / {m.capacityGbps} Gbps
                    </div>
                    <div className="text-[10px] text-slate-400">
                      {m.status === 'DRAINED_FAILOVER' ? 'WITHDRAWN (0%)' : 'RESILIENT HASH'}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 2b. D3.js ECMP Traffic Distribution Heat Map across Critical Backbone Links */}
      {(activePlane === 'ALL' || activePlane === 'ECMP') && (
        <EcmpTrafficDistributionHeatmapD3
          isStreaming={isStreaming}
          flapSimulated={flapSimulated}
        />
      )}

      {/* 3. IS-IS Link-State Underlay Adjacencies */}
      {(activePlane === 'ALL' || activePlane === 'ISIS') && (
        <div className="space-y-2.5">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="font-semibold text-slate-200 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>IS-IS Underlay Adjacencies (Level-2 / SRv6 / TI-LFA Fast Reroute)</span>
            </span>
            <span className="text-slate-400">Wide Metrics · HMAC-SHA256 Area Auth</span>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                  <th className="py-2.5 px-3 font-semibold">Router / System ID</th>
                  <th className="py-2.5 px-3 font-semibold">Interface · Level</th>
                  <th className="py-2.5 px-3 font-semibold">SRv6 Locator SID</th>
                  <th className="py-2.5 px-3 font-semibold">TI-LFA Backup Path</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Metric / SPF</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Adjacency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {isisAdjacencies.map((adj) => {
                  const isUp = adj.state === 'UP';
                  return (
                    <tr
                      key={adj.id}
                      className={
                        isUp
                          ? 'hover:bg-slate-900/60 transition-colors'
                          : 'bg-amber-950/20 hover:bg-amber-950/30 transition-colors'
                      }
                    >
                      <td className="py-2.5 px-3 font-mono">
                        <div className="font-semibold text-slate-100">{adj.routerName}</div>
                        <div className="text-[10.5px] text-slate-400">{adj.systemId}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                        <span className="text-slate-200">{adj.interfaceName}</span>
                        <span className="text-slate-500"> · {adj.level}</span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-cyan-300 whitespace-nowrap">
                        {adj.srv6Sid}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 text-[11px]">{adj.tiLfaBackupPath}</td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums whitespace-nowrap">
                        <div className="text-slate-100 font-semibold">Metric {adj.wideMetric}</div>
                        <div className="text-[10px] text-emerald-300">
                          SPF {adj.spfConvergenceMs.toFixed(1)} ms
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right whitespace-nowrap">
                        {isUp ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>UP</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-amber-300 font-bold">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            <span>TI-LFA ACTIVE</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
};
