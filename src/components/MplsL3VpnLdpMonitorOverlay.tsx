import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Layers,
  Network,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';
import { MplsEdgeLsrTelemetryPanel } from './MplsEdgeLsrTelemetryPanel';

interface MplsHopSpec {
  id: string;
  hostname: string;
  role: 'Ingress PE' | 'P Core' | 'Backup P (TI-LFA)' | 'Egress PE';
  osStack: string;
  loopback: string;
  operation: 'PUSH' | 'SWAP' | 'PHP (POP)' | 'POP -> VRF';
  inLabel: string;
  outLabel: string;
  vpnServiceLabel: string;
  expTc: number;
  ttl: number;
  rttMs: number;
  mtu: number;
}

interface MplsL3VpnProfile {
  id: string;
  vrfName: string;
  rdomain: number;
  rd: string;
  rt: string;
  customerPrefix: string;
  remotePrefix: string;
  vpnLabel: string;
  qosProfile: string;
  primaryPath: MplsHopSpec[];
  backupPath: MplsHopSpec[];
  openbsdCli: string;
  linuxFrrCli: string;
}

interface LdpPeerSession {
  id: string;
  peerRouterId: string;
  peerName: string;
  localIntf: string;
  osRuntime: string;
  state: 'OPERATIONAL' | 'DEGRADED' | 'GRACEFUL_RESTART';
  helloHoldSec: number;
  keepaliveSec: number;
  authMode: 'TCP-AO (RFC 5925)' | 'TCP-MD5 (RFC 2385)';
  boundFecs: number;
  labelSpace: number;
  uptime: string;
  rttMs: number;
}

const MPLS_VPN_PROFILES: MplsL3VpnProfile[] = [
  {
    id: 'vrf-banking-eu',
    vrfName: 'VRF-BANKING-EU',
    rdomain: 10,
    rd: '65100:1010',
    rt: '65100:1010',
    customerPrefix: '10.40.10.0/24 (Paris Core)',
    remotePrefix: '10.40.20.0/24 (Frankfurt Clearing)',
    vpnLabel: '24010',
    qosProfile: 'EF (EXP 5) · DORA Tier-0 Clearing',
    primaryPath: [
      {
        id: 'h1',
        hostname: 'pe-par-obsd-01',
        role: 'Ingress PE',
        osStack: 'OpenBSD 7.6 · mpe0 / ldpd(8)',
        loopback: '10.255.0.1',
        operation: 'PUSH',
        inLabel: 'IPv4 (rdomain 10)',
        outLabel: '16041 / 24010',
        vpnServiceLabel: '24010 (S=1)',
        expTc: 5,
        ttl: 255,
        rttMs: 0.42,
        mtu: 1560,
      },
      {
        id: 'h2',
        hostname: 'p-lyo-frr-01',
        role: 'P Core',
        osStack: 'Debian 12 · Linux mpls_router + FRR',
        loopback: '10.255.1.1',
        operation: 'SWAP',
        inLabel: '16041',
        outLabel: '16088',
        vpnServiceLabel: '24010 (S=1)',
        expTc: 5,
        ttl: 254,
        rttMs: 4.18,
        mtu: 9000,
      },
      {
        id: 'h3',
        hostname: 'p-zrh-fbsd-02',
        role: 'P Core',
        osStack: 'FreeBSD 14.2 · ng_mpls + FRR',
        loopback: '10.255.1.2',
        operation: 'PHP (POP)',
        inLabel: '16088',
        outLabel: 'Imp-Null (3)',
        vpnServiceLabel: '24010 (S=1)',
        expTc: 5,
        ttl: 253,
        rttMs: 7.64,
        mtu: 9000,
      },
      {
        id: 'h4',
        hostname: 'pe-fra-obsd-02',
        role: 'Egress PE',
        osStack: 'OpenBSD 7.6 · mpe0 / rdomain 10',
        loopback: '10.255.0.2',
        operation: 'POP -> VRF',
        inLabel: '24010',
        outLabel: 'VRF Lookup (rdomain 10)',
        vpnServiceLabel: 'Popped',
        expTc: 5,
        ttl: 252,
        rttMs: 10.91,
        mtu: 1560,
      },
    ],
    backupPath: [
      {
        id: 'bh1',
        hostname: 'pe-par-obsd-01',
        role: 'Ingress PE',
        osStack: 'OpenBSD 7.6 · mpe0 / ldpd(8)',
        loopback: '10.255.0.1',
        operation: 'PUSH',
        inLabel: 'IPv4 (rdomain 10)',
        outLabel: '16901 / 16088 / 24010',
        vpnServiceLabel: '24010 (S=1)',
        expTc: 5,
        ttl: 255,
        rttMs: 0.44,
        mtu: 1560,
      },
      {
        id: 'bh2',
        hostname: 'p-bru-xdp-03',
        role: 'Backup P (TI-LFA)',
        osStack: 'Ubuntu 24.04 · SR-MPLS TI-LFA + XDP',
        loopback: '10.255.1.3',
        operation: 'SWAP',
        inLabel: '16901',
        outLabel: '16088 (Adj-SID)',
        vpnServiceLabel: '24010 (S=1)',
        expTc: 5,
        ttl: 254,
        rttMs: 5.85,
        mtu: 9000,
      },
      {
        id: 'bh3',
        hostname: 'p-zrh-fbsd-02',
        role: 'P Core',
        osStack: 'FreeBSD 14.2 · ng_mpls + FRR',
        loopback: '10.255.1.2',
        operation: 'PHP (POP)',
        inLabel: '16088',
        outLabel: 'Imp-Null (3)',
        vpnServiceLabel: '24010 (S=1)',
        expTc: 5,
        ttl: 253,
        rttMs: 9.41,
        mtu: 9000,
      },
      {
        id: 'bh4',
        hostname: 'pe-fra-obsd-02',
        role: 'Egress PE',
        osStack: 'OpenBSD 7.6 · mpe0 / rdomain 10',
        loopback: '10.255.0.2',
        operation: 'POP -> VRF',
        inLabel: '24010',
        outLabel: 'VRF Lookup (rdomain 10)',
        vpnServiceLabel: 'Popped',
        expTc: 5,
        ttl: 252,
        rttMs: 12.84,
        mtu: 1560,
      },
    ],
    openbsdCli: `# OpenBSD 7.6 — Inspect MPLS LFIB, LDP bindings & rdomain 10 VRF
ldpctl show neighbor
ldpctl show lib | grep 10.255.0.2
route -T 10 show -mpls
ifconfig mpe0`,
    linuxFrrCli: `# Linux / FRRouting 10 — Verify MPLS L3VPN LSP & SR-MPLS TI-LFA backup
ip -M route show
vtysh -c "show mpls ldp neighbor detail"
vtysh -c "show bgp vrf VRF-BANKING-EU ipv4 unicast labels"`,
  },
  {
    id: 'vrf-healthcare-hds',
    vrfName: 'VRF-HEALTHCARE-HDS',
    rdomain: 20,
    rd: '65100:2020',
    rt: '65100:2020',
    customerPrefix: '10.42.20.0/24 (Paris HDS)',
    remotePrefix: '10.42.80.0/24 (Amsterdam BioVault)',
    vpnLabel: '24020',
    qosProfile: 'AF41 (EXP 4) · SecNumCloud HDS Vault',
    primaryPath: [
      {
        id: 'hh1',
        hostname: 'pe-par-obsd-01',
        role: 'Ingress PE',
        osStack: 'OpenBSD 7.6 · mpe1 / ldpd(8)',
        loopback: '10.255.0.1',
        operation: 'PUSH',
        inLabel: 'IPv4 (rdomain 20)',
        outLabel: '16102 / 24020',
        vpnServiceLabel: '24020 (S=1)',
        expTc: 4,
        ttl: 255,
        rttMs: 0.39,
        mtu: 1560,
      },
      {
        id: 'hh2',
        hostname: 'p-bru-xdp-03',
        role: 'P Core',
        osStack: 'Ubuntu 24.04 · mpls_router + XDP',
        loopback: '10.255.1.3',
        operation: 'PHP (POP)',
        inLabel: '16102',
        outLabel: 'Imp-Null (3)',
        vpnServiceLabel: '24020 (S=1)',
        expTc: 4,
        ttl: 254,
        rttMs: 4.92,
        mtu: 9000,
      },
      {
        id: 'hh3',
        hostname: 'pe-ams-lin-04',
        role: 'Egress PE',
        osStack: 'Debian 12 · VRF-HEALTHCARE-HDS + FRR',
        loopback: '10.255.0.4',
        operation: 'POP -> VRF',
        inLabel: '24020',
        outLabel: 'VRF Lookup (table 20)',
        vpnServiceLabel: 'Popped',
        expTc: 4,
        ttl: 253,
        rttMs: 8.14,
        mtu: 1560,
      },
    ],
    backupPath: [
      {
        id: 'hbh1',
        hostname: 'pe-par-obsd-01',
        role: 'Ingress PE',
        osStack: 'OpenBSD 7.6 · mpe1 / ldpd(8)',
        loopback: '10.255.0.1',
        operation: 'PUSH',
        inLabel: 'IPv4 (rdomain 20)',
        outLabel: '16041 / 16145 / 24020',
        vpnServiceLabel: '24020 (S=1)',
        expTc: 4,
        ttl: 255,
        rttMs: 0.41,
        mtu: 1560,
      },
      {
        id: 'hbh2',
        hostname: 'p-lyo-frr-01',
        role: 'Backup P (TI-LFA)',
        osStack: 'Debian 12 · Linux mpls_router + FRR',
        loopback: '10.255.1.1',
        operation: 'SWAP',
        inLabel: '16041',
        outLabel: '16145',
        vpnServiceLabel: '24020 (S=1)',
        expTc: 4,
        ttl: 254,
        rttMs: 6.48,
        mtu: 9000,
      },
      {
        id: 'hbh3',
        hostname: 'pe-ams-lin-04',
        role: 'Egress PE',
        osStack: 'Debian 12 · VRF-HEALTHCARE-HDS + FRR',
        loopback: '10.255.0.4',
        operation: 'POP -> VRF',
        inLabel: '24020',
        outLabel: 'VRF Lookup (table 20)',
        vpnServiceLabel: 'Popped',
        expTc: 4,
        ttl: 253,
        rttMs: 11.37,
        mtu: 1560,
      },
    ],
    openbsdCli: `# OpenBSD 7.6 — Inspect Healthcare HDS MPLS rdomain 20
ldpctl show fib | grep 10.255.0.4
route -T 20 show -mpls
ifconfig mpe1`,
    linuxFrrCli: `# Debian 12 / FRR — Inspect VRF-HEALTHCARE-HDS MPLS label stack
ip -M route show
vtysh -c "show mpls table"
vtysh -c "show bgp vrf VRF-HEALTHCARE-HDS ipv4 unicast"`,
  },
  {
    id: 'vrf-ot-scada',
    vrfName: 'VRF-OT-SCADA-PURDUE',
    rdomain: 30,
    rd: '65100:3030',
    rt: '65100:3030',
    customerPrefix: '10.99.30.0/24 (Marseille Grid OT)',
    remotePrefix: '10.99.60.0/24 (Munich Substation)',
    vpnLabel: '24030',
    qosProfile: 'CS6 (EXP 6) · Deterministic IEC 60870-5-104',
    primaryPath: [
      {
        id: 'oh1',
        hostname: 'pe-mrs-obsd-05',
        role: 'Ingress PE',
        osStack: 'OpenBSD 7.6 · mpe2 / rdomain 30',
        loopback: '10.255.0.5',
        operation: 'PUSH',
        inLabel: 'IPv4 (rdomain 30)',
        outLabel: '16210 / 24030',
        vpnServiceLabel: '24030 (S=1)',
        expTc: 6,
        ttl: 255,
        rttMs: 0.35,
        mtu: 1560,
      },
      {
        id: 'oh2',
        hostname: 'p-lyo-frr-01',
        role: 'P Core',
        osStack: 'Debian 12 · Linux mpls_router + FRR',
        loopback: '10.255.1.1',
        operation: 'SWAP',
        inLabel: '16210',
        outLabel: '16277',
        vpnServiceLabel: '24030 (S=1)',
        expTc: 6,
        ttl: 254,
        rttMs: 3.12,
        mtu: 9000,
      },
      {
        id: 'oh3',
        hostname: 'p-zrh-fbsd-02',
        role: 'P Core',
        osStack: 'FreeBSD 14.2 · ng_mpls + FRR',
        loopback: '10.255.1.2',
        operation: 'PHP (POP)',
        inLabel: '16277',
        outLabel: 'Imp-Null (3)',
        vpnServiceLabel: '24030 (S=1)',
        expTc: 6,
        ttl: 253,
        rttMs: 6.45,
        mtu: 9000,
      },
      {
        id: 'oh4',
        hostname: 'pe-muc-fbsd-06',
        role: 'Egress PE',
        osStack: 'FreeBSD 14.2 · VNET Jail + ng_mpls',
        loopback: '10.255.0.6',
        operation: 'POP -> VRF',
        inLabel: '24030',
        outLabel: 'VNET Jail Lookup (VRF 30)',
        vpnServiceLabel: 'Popped',
        expTc: 6,
        ttl: 252,
        rttMs: 9.08,
        mtu: 1560,
      },
    ],
    backupPath: [
      {
        id: 'obh1',
        hostname: 'pe-mrs-obsd-05',
        role: 'Ingress PE',
        osStack: 'OpenBSD 7.6 · mpe2 / rdomain 30',
        loopback: '10.255.0.5',
        operation: 'PUSH',
        inLabel: 'IPv4 (rdomain 30)',
        outLabel: '16955 / 16277 / 24030',
        vpnServiceLabel: '24030 (S=1)',
        expTc: 6,
        ttl: 255,
        rttMs: 0.37,
        mtu: 1560,
      },
      {
        id: 'obh2',
        hostname: 'p-mil-xdp-04',
        role: 'Backup P (TI-LFA)',
        osStack: 'Ubuntu 24.04 · SR-MPLS TI-LFA + XDP',
        loopback: '10.255.1.4',
        operation: 'SWAP',
        inLabel: '16955',
        outLabel: '16277',
        vpnServiceLabel: '24030 (S=1)',
        expTc: 6,
        ttl: 254,
        rttMs: 5.19,
        mtu: 9000,
      },
      {
        id: 'obh3',
        hostname: 'pe-muc-fbsd-06',
        role: 'Egress PE',
        osStack: 'FreeBSD 14.2 · VNET Jail + ng_mpls',
        loopback: '10.255.0.6',
        operation: 'POP -> VRF',
        inLabel: '24030',
        outLabel: 'VNET Jail Lookup (VRF 30)',
        vpnServiceLabel: 'Popped',
        expTc: 6,
        ttl: 253,
        rttMs: 11.42,
        mtu: 1560,
      },
    ],
    openbsdCli: `# OpenBSD 7.6 — OT SCADA Purdue MPLS PE Verification
ldpctl show discovery
route -T 30 show -mpls
pfctl -sr | grep -E "mpe2|646"`,
    linuxFrrCli: `# FreeBSD / Linux FRR — OT VRF MPLS LSP & TI-LFA Status
vtysh -c "show isis segment-routing prefix-sids"
vtysh -c "show mpls ldp binding"`,
  },
];

const INITIAL_LDP_SESSIONS: LdpPeerSession[] = [
  {
    id: 'ldp-01',
    peerRouterId: '10.255.1.1',
    peerName: 'p-lyo-frr-01',
    localIntf: 'ix3 (VLAN 3001)',
    osRuntime: 'Debian 12 · FRRouting 10 ldpd',
    state: 'OPERATIONAL',
    helloHoldSec: 15,
    keepaliveSec: 180,
    authMode: 'TCP-AO (RFC 5925)',
    boundFecs: 148,
    labelSpace: 0,
    uptime: '42d 14h 22m',
    rttMs: 3.74,
  },
  {
    id: 'ldp-02',
    peerRouterId: '10.255.1.2',
    peerName: 'p-zrh-fbsd-02',
    localIntf: 'ix4 (VLAN 3002)',
    osRuntime: 'FreeBSD 14.2 · ng_mpls + FRR',
    state: 'OPERATIONAL',
    helloHoldSec: 15,
    keepaliveSec: 180,
    authMode: 'TCP-AO (RFC 5925)',
    boundFecs: 142,
    labelSpace: 0,
    uptime: '38d 09h 11m',
    rttMs: 6.18,
  },
  {
    id: 'ldp-03',
    peerRouterId: '10.255.1.3',
    peerName: 'p-bru-xdp-03',
    localIntf: 'ix5 (VLAN 3003)',
    osRuntime: 'Ubuntu 24.04 · SR-MPLS + XDP',
    state: 'OPERATIONAL',
    helloHoldSec: 15,
    keepaliveSec: 180,
    authMode: 'TCP-AO (RFC 5925)',
    boundFecs: 136,
    labelSpace: 0,
    uptime: '27d 04h 55m',
    rttMs: 4.53,
  },
  {
    id: 'ldp-04',
    peerRouterId: '10.255.0.2',
    peerName: 'pe-fra-obsd-02',
    localIntf: 'mpe0 (Targeted LDP)',
    osRuntime: 'OpenBSD 7.6 · native ldpd(8)',
    state: 'OPERATIONAL',
    helloHoldSec: 45,
    keepaliveSec: 180,
    authMode: 'TCP-MD5 (RFC 2385)',
    boundFecs: 94,
    labelSpace: 0,
    uptime: '61d 19h 04m',
    rttMs: 10.42,
  },
];

export const MplsL3VpnLdpMonitorOverlay: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [selectedVpnId, setSelectedVpnId] = useState<string>(MPLS_VPN_PROFILES[0].id);
  const [simulateLinkFault, setSimulateLinkFault] = useState<boolean>(false);
  const [showLdpOverlay, setShowLdpOverlay] = useState<boolean>(true);
  const [activeHopIndex, setActiveHopIndex] = useState<number>(-1);
  const [isTracing, setIsTracing] = useState<boolean>(false);
  const [traceTimestamp, setTraceTimestamp] = useState<string>('Ready');
  const [ldpSessions, setLdpSessions] = useState<LdpPeerSession[]>(INITIAL_LDP_SESSIONS);
  const [cliTab, setCliTab] = useState<'openbsd' | 'linux'>('openbsd');
  const [copiedCli, setCopiedCli] = useState(false);

  const traceTimersRef = useRef<number[]>([]);

  const selectedVpn = useMemo(
    () => MPLS_VPN_PROFILES.find((v) => v.id === selectedVpnId) ?? MPLS_VPN_PROFILES[0],
    [selectedVpnId]
  );

  const activeHops = useMemo(
    () => (simulateLinkFault ? selectedVpn.backupPath : selectedVpn.primaryPath),
    [selectedVpn, simulateLinkFault]
  );

  useEffect(() => {
    return () => {
      traceTimersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const clearTraceTimers = () => {
    traceTimersRef.current.forEach((id) => window.clearTimeout(id));
    traceTimersRef.current = [];
  };

  const runLspTrace = () => {
    clearTraceTimers();
    setIsTracing(true);
    setActiveHopIndex(0);
    const hops = simulateLinkFault ? selectedVpn.backupPath : selectedVpn.primaryPath;
    hops.forEach((_, idx) => {
      const tid = window.setTimeout(() => {
        setActiveHopIndex(idx);
        if (idx === hops.length - 1) {
          setIsTracing(false);
          setTraceTimestamp(new Date().toISOString().slice(11, 19) + 'Z');
        }
      }, idx * 320);
      traceTimersRef.current.push(tid);
    });
  };

  const handleToggleLinkFault = () => {
    const nextFault = !simulateLinkFault;
    setSimulateLinkFault(nextFault);
    setActiveHopIndex(-1);
    setLdpSessions((prev) =>
      prev.map((sess) => {
        if (sess.id === 'ldp-01') {
          return {
            ...sess,
            state: nextFault ? 'DEGRADED' : 'OPERATIONAL',
            rttMs: nextFault ? 41.8 : 3.74,
          };
        }
        return sess;
      })
    );
  };

  const handleLdpGracefulRestart = (sessionId: string) => {
    setLdpSessions((prev) =>
      prev.map((s) => (s.id === sessionId ? { ...s, state: 'GRACEFUL_RESTART' } : s))
    );
    const tid = window.setTimeout(() => {
      setLdpSessions((prev) =>
        prev.map((s) =>
          s.id === sessionId
            ? {
                ...s,
                state: 'OPERATIONAL',
                uptime: '0d 00h 00m (GR Reconciled)',
                rttMs: Math.max(2.1, Number((s.rttMs * 0.92).toFixed(2))),
              }
            : s
        )
      );
    }, 1100);
    traceTimersRef.current.push(tid);
  };

  const handleCopyCli = () => {
    const text = cliTab === 'openbsd' ? selectedVpn.openbsdCli : selectedVpn.linuxFrrCli;
    navigator.clipboard.writeText(text);
    setCopiedCli(true);
    window.setTimeout(() => setCopiedCli(false), 1800);
  };

  const operationalCount = ldpSessions.filter((s) => s.state === 'OPERATIONAL').length;
  const totalFecs = ldpSessions.reduce((acc, s) => acc + s.boundFecs, 0);
  const endToEndRtt = activeHops[activeHops.length - 1]?.rttMs ?? 0;

  return (
    <div className="space-y-5" data-testid="mpls-l3vpn-ldp-overlay">
      {/* Top Control & Summary Header */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-400 font-semibold">RFC 4364 L3VPN</span>
              <span aria-hidden="true">·</span>
              <span>RFC 5036 LDP (TCP/UDP 646)</span>
              <span aria-hidden="true">·</span>
              <span>RFC 8029 MPLS LSP Trace</span>
              <span aria-hidden="true">·</span>
              <span>EtherType 0x8847</span>
            </div>
            <h2 className="text-base sm:text-lg font-semibold text-slate-100">
              {isFr
                ? 'Traceur de chemin MPLS L3VPN & Supervision Santé LDP (Multi-OS)'
                : 'MPLS L3VPN Path Tracer & LDP Health Monitoring Overlay'}
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
              {isFr
                ? 'Inspectez l’empilement d’étiquettes MPLS (PUSH / SWAP / PHP / POP VRF) entre les routeurs OpenBSD mpe(4)/ldpd(8), FreeBSD ng_mpls et Linux mpls_router/FRR, testez la bascule TI-LFA sous 50 ms et surveillez les sessions LDP en temps réel.'
                : 'Trace hop-by-hop MPLS label stack operations (PUSH / SWAP / PHP / VRF POP) across OpenBSD mpe(4)/ldpd(8), FreeBSD ng_mpls, and Linux mpls_router/FRR nodes, simulate <50 ms TI-LFA fast reroute, and monitor live RFC 5036 LDP peer health.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={runLspTrace}
              disabled={isTracing}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white transition-colors whitespace-nowrap cursor-pointer"
            >
              {isTracing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
              <span>{isFr ? 'Lancer Trace LSP' : 'Trace MPLS LSP'}</span>
            </button>
            <button
              type="button"
              onClick={handleToggleLinkFault}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                simulateLinkFault
                  ? 'bg-rose-950/70 border-rose-600 text-rose-200 hover:bg-rose-900/70'
                  : 'bg-slate-950 border-slate-700 text-amber-300 hover:bg-slate-800'
              }`}
            >
              <Zap className="w-3.5 h-3.5" />
              <span>
                {simulateLinkFault
                  ? isFr
                    ? 'Rétablir lien P-Core'
                    : 'Restore Core Link'
                  : isFr
                    ? 'Simuler coupure TI-LFA'
                    : 'Simulate Core Link Cut'}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setShowLdpOverlay((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                showLdpOverlay
                  ? 'bg-emerald-950/50 border-emerald-700/70 text-emerald-300'
                  : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>{isFr ? 'Overlay Santé LDP' : 'LDP Health Overlay'}</span>
            </button>
          </div>
        </div>

        {/* VRF Selector Tabs + Key Metrics */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            {MPLS_VPN_PROFILES.map((vpn) => (
              <button
                key={vpn.id}
                type="button"
                onClick={() => {
                  setSelectedVpnId(vpn.id);
                  setActiveHopIndex(-1);
                }}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  selectedVpnId === vpn.id
                    ? 'bg-cyan-500/20 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {vpn.vrfName} (rd {vpn.rdomain})
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs font-mono tabular-nums text-slate-300">
            <div>
              <span className="text-slate-500 mr-1.5">RD/RT:</span>
              <span className="text-cyan-300 font-semibold">{selectedVpn.rd}</span>
            </div>
            <div>
              <span className="text-slate-500 mr-1.5">VPN Label:</span>
              <span className="text-purple-300 font-semibold">{selectedVpn.vpnLabel}</span>
            </div>
            <div>
              <span className="text-slate-500 mr-1.5">E2E RTT:</span>
              <span className={simulateLinkFault ? 'text-amber-300 font-semibold' : 'text-emerald-300 font-semibold'}>
                {endToEndRtt.toFixed(2)} ms
              </span>
            </div>
            <div>
              <span className="text-slate-500 mr-1.5">LDP Peers:</span>
              <span className={operationalCount === ldpSessions.length ? 'text-emerald-300 font-semibold' : 'text-amber-300 font-semibold'}>
                {operationalCount}/{ldpSessions.length} · {totalFecs} FECs
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Visual SVG Label-Switched Path (LSP) Topology & Label Stack Diagram */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
            <Network className="w-4 h-4 text-cyan-400" />
            <span>
              {selectedVpn.customerPrefix} → {selectedVpn.remotePrefix}
            </span>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono text-slate-400 tabular-nums">
            <span>{selectedVpn.qosProfile}</span>
            <span aria-hidden="true">·</span>
            <span className={simulateLinkFault ? 'text-amber-300 font-semibold' : 'text-emerald-400'}>
              {simulateLinkFault
                ? isFr
                  ? 'Chemin TI-LFA actif (< 42 ms)'
                  : 'TI-LFA Backup LSP Active (< 42 ms)'
                : isFr
                  ? 'Chemin LDP/SR nominal'
                  : 'Primary LDP/SR-MPLS LSP Nominal'}
            </span>
            <span aria-hidden="true">·</span>
            <span>Last trace: {traceTimestamp}</span>
          </div>
        </div>

        <div className="w-full overflow-x-auto bg-slate-950 border border-slate-800 rounded-xl p-4">
          <svg
            viewBox="0 0 920 190"
            className="w-full min-w-[700px] h-auto"
            role="img"
            aria-label="MPLS L3VPN hop-by-hop label stack forwarding path diagram"
          >
            {/* Primary Link Fault Warning Callout when active */}
            {simulateLinkFault && (
              <g>
                <line
                  x1="150"
                  y1="30"
                  x2="450"
                  y2="30"
                  stroke="#f43f5e"
                  strokeWidth="1.6"
                  strokeDasharray="6 4"
                />
                <rect x="235" y="14" width="130" height="22" rx="4" fill="#4c0519" stroke="#f43f5e" strokeWidth="1" />
                <text x="300" y="28" textAnchor="middle" fill="#fda4af" fontSize="9" fontFamily="monospace" fontWeight="bold">
                  PRIMARY LINK CUT · FRR
                </text>
              </g>
            )}

            {activeHops.map((hop, idx) => {
              const stepX = activeHops.length === 3 ? 310 : 225;
              const cx = 105 + idx * stepX;
              const isHighlighted = activeHopIndex === idx;
              const isPassed = activeHopIndex > idx;
              const borderStroke = isHighlighted
                ? '#22d3ee'
                : hop.role === 'Backup P (TI-LFA)'
                  ? '#f59e0b'
                  : isPassed
                    ? '#10b981'
                    : '#334155';

              return (
                <g key={hop.id}>
                  {/* Connector line to next hop */}
                  {idx < activeHops.length - 1 && (
                    <g>
                      <line
                        x1={cx + 84}
                        y1={98}
                        x2={cx + stepX - 84}
                        y2={98}
                        stroke={isPassed || isHighlighted ? '#22d3ee' : simulateLinkFault ? '#f59e0b' : '#475569'}
                        strokeWidth={isPassed || isHighlighted ? '2.5' : '1.8'}
                        strokeDasharray={simulateLinkFault ? '5 3' : undefined}
                      />
                      <text
                        x={cx + stepX / 2}
                        y={88}
                        textAnchor="middle"
                        fill="#38bdf8"
                        fontSize="9"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {hop.outLabel}
                      </text>
                      <text
                        x={cx + stepX / 2}
                        y={113}
                        textAnchor="middle"
                        fill="#94a3b8"
                        fontSize="8"
                        fontFamily="monospace"
                      >
                        0x8847 · {hop.rttMs.toFixed(2)}ms
                      </text>
                    </g>
                  )}

                  {/* Hop Node Box */}
                  <rect
                    x={cx - 84}
                    y={50}
                    width="168"
                    height="96"
                    rx="10"
                    fill={isHighlighted ? '#082f49' : '#0f172a'}
                    stroke={borderStroke}
                    strokeWidth={isHighlighted ? '2.2' : '1.3'}
                  />
                  <text
                    x={cx}
                    y={68}
                    textAnchor="middle"
                    fill={hop.role === 'Backup P (TI-LFA)' ? '#fbbf24' : '#38bdf8'}
                    fontSize="8.5"
                    fontFamily="monospace"
                    fontWeight="bold"
                  >
                    {hop.role.toUpperCase()} · {hop.operation}
                  </text>
                  <text x={cx} y={84} textAnchor="middle" fill="#f1f5f9" fontSize="10.5" fontFamily="monospace" fontWeight="bold">
                    {hop.hostname}
                  </text>
                  <text x={cx} y={98} textAnchor="middle" fill="#94a3b8" fontSize="8" fontFamily="monospace">
                    Lo0 {hop.loopback}
                  </text>
                  <rect x={cx - 72} y={106} width="144" height="17" rx="4" fill="#020617" stroke="#1e293b" strokeWidth="1" />
                  <text x={cx} y={118} textAnchor="middle" fill="#c084fc" fontSize="8" fontFamily="monospace">
                    SVC {hop.vpnServiceLabel} · TTL {hop.ttl}
                  </text>
                  <text x={cx} y={137} textAnchor="middle" fill="#64748b" fontSize="7.5" fontFamily="monospace">
                    {hop.osStack}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Hop-by-Hop LFIB / Label Stack Inspection Table */}
        <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead className="bg-slate-900/90 text-[11px] text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3 font-medium">Hop</th>
                <th className="py-2.5 px-3 font-medium">Router / OS Plane</th>
                <th className="py-2.5 px-3 font-medium">Operation</th>
                <th className="py-2.5 px-3 font-medium">In Label</th>
                <th className="py-2.5 px-3 font-medium">Out Label Stack</th>
                <th className="py-2.5 px-3 font-medium text-right">EXP / TTL</th>
                <th className="py-2.5 px-3 font-medium text-right">MTU</th>
                <th className="py-2.5 px-3 font-medium text-right">RTT</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {activeHops.map((hop, idx) => (
                <tr
                  key={hop.id}
                  onClick={() => setActiveHopIndex(idx)}
                  className={`cursor-pointer transition-colors ${
                    activeHopIndex === idx ? 'bg-cyan-950/35' : 'hover:bg-slate-900/60'
                  }`}
                >
                  <td className="py-2.5 px-3 text-slate-400">{idx + 1}</td>
                  <td className="py-2.5 px-3">
                    <div className="text-slate-100 font-semibold">{hop.hostname}</div>
                    <div className="text-[10px] text-slate-500">{hop.osStack}</div>
                  </td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`font-semibold ${
                        hop.operation === 'PUSH'
                          ? 'text-cyan-300'
                          : hop.operation === 'SWAP'
                            ? 'text-amber-300'
                            : 'text-emerald-300'
                      }`}
                    >
                      {hop.operation}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{hop.inLabel}</td>
                  <td className="py-2.5 px-3 text-purple-300 font-semibold">{hop.outLabel}</td>
                  <td className="py-2.5 px-3 text-right text-slate-300">
                    EXP {hop.expTc} / {hop.ttl}
                  </td>
                  <td className="py-2.5 px-3 text-right text-slate-400">{hop.mtu} B</td>
                  <td className="py-2.5 px-3 text-right text-emerald-300 font-semibold">
                    {hop.rttMs.toFixed(2)} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dedicated MPLS L3VPN Edge Label Switching Router (LSR) Real-Time LSP Loss & Jitter Telemetry */}
      <MplsEdgeLsrTelemetryPanel />

      {/* LDP Health Monitoring Overlay & CLI Verification */}
      {showLdpOverlay && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left 8 cols: RFC 5036 LDP Peer Health Monitor */}
          <div className="xl:col-span-8 bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {isFr
                    ? 'Supervision Santé LDP (RFC 5036 · Port TCP/UDP 646)'
                    : 'LDP (RFC 5036) Session Health & FEC Binding Monitor'}
                </h3>
              </div>
              <span className="text-[11px] font-mono text-slate-400">
                {isFr
                  ? 'Anti-spoofing 0x8847 actif sur WAN non fiable'
                  : 'Untrusted WAN 0x8847 Anti-Spoofing Enforced'}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono tabular-nums">
                <thead className="text-[11px] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-2.5 font-medium">LDP Peer / ID</th>
                    <th className="py-2 px-2.5 font-medium">State</th>
                    <th className="py-2 px-2.5 font-medium">Auth / Timers</th>
                    <th className="py-2 px-2.5 font-medium text-right">FECs</th>
                    <th className="py-2 px-2.5 font-medium text-right">RTT</th>
                    <th className="py-2 px-2.5 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {ldpSessions.map((sess) => (
                    <tr key={sess.id} className="hover:bg-slate-950/60">
                      <td className="py-2.5 px-2.5">
                        <div className="text-slate-100 font-semibold">{sess.peerName}</div>
                        <div className="text-[10px] text-slate-500">
                          {sess.peerRouterId}:{sess.labelSpace} · {sess.localIntf}
                        </div>
                        <div className="text-[10px] text-slate-400">{sess.osRuntime}</div>
                      </td>
                      <td className="py-2.5 px-2.5">
                        {sess.state === 'OPERATIONAL' ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            OPERATIONAL
                          </span>
                        ) : sess.state === 'GRACEFUL_RESTART' ? (
                          <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                            <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                            GR SYNCING
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            DEGRADED
                          </span>
                        )}
                        <div className="text-[10px] text-slate-500 mt-0.5">{sess.uptime}</div>
                      </td>
                      <td className="py-2.5 px-2.5">
                        <div className="text-slate-300">{sess.authMode}</div>
                        <div className="text-[10px] text-slate-500">
                          Hello {sess.helloHoldSec}s · KA {sess.keepaliveSec}s
                        </div>
                      </td>
                      <td className="py-2.5 px-2.5 text-right text-cyan-300 font-semibold">
                        {sess.boundFecs}
                      </td>
                      <td className="py-2.5 px-2.5 text-right text-slate-200">
                        {sess.rttMs.toFixed(2)} ms
                      </td>
                      <td className="py-2.5 px-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => handleLdpGracefulRestart(sess.id)}
                          disabled={sess.state === 'GRACEFUL_RESTART'}
                          className="px-2.5 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] text-cyan-300 disabled:opacity-50 transition-colors cursor-pointer"
                        >
                          {isFr ? 'Restart GR' : 'Graceful Restart'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Right 4 cols: Live OpenBSD ldpctl / Linux FRR Verification CLI */}
          <div className="xl:col-span-4 bg-slate-900/90 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  <span>{isFr ? 'Commandes MPLS / LDP' : 'MPLS / LDP Verification CLI'}</span>
                </div>
                <button
                  type="button"
                  onClick={handleCopyCli}
                  className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-300 hover:text-cyan-200 cursor-pointer"
                >
                  {copiedCli ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedCli ? 'Copied' : 'Copy'}</span>
                </button>
              </div>

              <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
                <button
                  type="button"
                  onClick={() => setCliTab('openbsd')}
                  className={`flex-1 py-1.5 rounded-md transition-colors cursor-pointer ${
                    cliTab === 'openbsd'
                      ? 'bg-cyan-500/20 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  OpenBSD ldpctl / mpe
                </button>
                <button
                  type="button"
                  onClick={() => setCliTab('linux')}
                  className={`flex-1 py-1.5 rounded-md transition-colors cursor-pointer ${
                    cliTab === 'linux'
                      ? 'bg-cyan-500/20 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Linux / FRR vtysh
                </button>
              </div>

              <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-300/95 overflow-x-auto leading-relaxed">
                {cliTab === 'openbsd' ? selectedVpn.openbsdCli : selectedVpn.linuxFrrCli}
              </pre>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-400 space-y-1">
              <div className="flex items-center gap-1.5 text-amber-300 font-semibold font-mono">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{isFr ? 'Garde de bordure MPLS (RFC 8754 / 4381)' : 'MPLS Edge Trust Boundary (RFC 4381)'}</span>
              </div>
              <p className="leading-relaxed">
                {isFr
                  ? 'Bloquez tout paquet EtherType 0x8847/0x8848 sur les ports WAN non fiables via eBPF/XDP ou nftables pour empêcher l’injection de labels.'
                  : 'Drop all externally sourced EtherType 0x8847/0x8848 frames on untrusted WAN interfaces via eBPF/XDP or nftables to block MPLS label-spoofing attacks.'}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
