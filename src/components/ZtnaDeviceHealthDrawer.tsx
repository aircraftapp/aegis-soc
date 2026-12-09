import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Fingerprint,
  HardDrive,
  Key,
  Laptop,
  Lock,
  Pause,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
  Zap,
} from 'lucide-react';
import type { ZtnaLiveSession } from './ZtnaManagementConsole';
import type { EdrSensor } from '../types/security';

interface ZtnaDeviceHealthDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  sessions: ZtnaLiveSession[];
  edrSensors: EdrSensor[];
  initialSessionId?: string | null;
  onGrantAccess: (sessionId: string) => void;
  onChallengeMfa: (sessionId: string, userEmail: string) => void;
  onUpgradeToPqc: (sessionId: string, userEmail: string) => void;
  onQuarantineDevice: (sessionId: string, clientIp: string, userEmail: string) => void;
}

interface DerivedPeerTelemetry {
  firmwareVersion: string;
  secureBootState: 'ENFORCED' | 'TAMPERED' | 'DISABLED';
  tpmPcrDigest: string;
  osPatchLevel: string;
  patchLagDays: number;
  patchStatus: 'CURRENT' | 'LAGGING' | 'OVERDUE';
  diskCipher: string;
  edrEngineVersion: string;
  edrHeartbeat: string;
  edrSensorStatus: 'HEALTHY' | 'DEGRADED' | 'OFFLINE';
  gateVerdict: 'PERMITTED' | 'STEP_UP_REQUIRED' | 'POSTURE_DRIFT' | 'BLOCKED';
  failingBlockers: string[];
  checks: {
    id: string;
    label: string;
    measured: string;
    baseline: string;
    status: 'PASS' | 'WARN' | 'FAIL';
  }[];
}

function derivePeerTelemetry(
  session: ZtnaLiveSession,
  edrSensors: EdrSensor[],
  lastScanSecondsAgo: number
): DerivedPeerTelemetry {
  const osLower = session.deviceOs.toLowerCase();
  const isMac = osLower.includes('mac') || osLower.includes('darwin');
  const isWin = osLower.includes('win');
  const isBsd = osLower.includes('openbsd') || osLower.includes('freebsd');

  const firmwareVersion = isMac
    ? 'Apple iBoot 10151.140.19 (Secure Enclave)'
    : isWin
    ? session.postureState.tpmVerified
      ? 'UEFI 2.8.4-Signed (Intel BootGuard v3)'
      : 'UEFI 2.5.1-Unsigned (BootGuard Bypass)'
    : isBsd
    ? 'Coreboot 4.22 + Heads Measured Boot'
    : session.postureState.tpmVerified
    ? 'UEFI 2.8.2-Signed (AMD PSP / TPM 2.0)'
    : 'UEFI 2.4.0-Legacy (No Secure Boot)';

  const secureBootState: DerivedPeerTelemetry['secureBootState'] = !session.postureState.tpmVerified
    ? session.sessionStatus === 'QUARANTINED'
      ? 'TAMPERED'
      : 'DISABLED'
    : 'ENFORCED';

  const tpmPcrDigest = session.postureState.tpmVerified
    ? `PCR0:7:a9f3...${session.deviceId.slice(-4).toLowerCase()} (Attested)`
    : 'PCR0:7:MISMATCH (Quote Rejected)';

  const cves = session.postureState.knownCvesCount;
  const patchLagDays = cves === 0 ? 0 : cves <= 2 ? 12 : 38;
  const patchStatus: DerivedPeerTelemetry['patchStatus'] =
    cves === 0 ? 'CURRENT' : cves <= 2 ? 'LAGGING' : 'OVERDUE';

  const osPatchLevel = isMac
    ? cves === 0
      ? '15.2 (24C101 · Rapid Security Response OK)'
      : '14.5 (23F79 · 2 Security Updates Pending)'
    : isWin
    ? cves === 0
      ? '24H2 Build 26100.2605 (KB5048667)'
      : '22H2 Build 19045.4170 (Cumulative Patch Overdue)'
    : isBsd
    ? '7.6-stable (syspatch 001–014 applied)'
    : cves === 0
    ? 'Kernel 6.11.9-hardened (Lockdown=integrity)'
    : 'Kernel 6.6.14-generic (CVE Patches Pending)';

  const diskCipher = session.postureState.diskEncrypted
    ? isMac
      ? 'FileVault 2 (APFS AES-256-XTS)'
      : isWin
      ? 'BitLocker TPM+PIN (XTS-AES-256)'
      : 'LUKS2 Argon2id + AES-256-XTS'
    : 'UNENCRYPTED VOLUME (Policy Violation)';

  const matchedSensor = edrSensors.find((s) =>
    s.hostname.toLowerCase().includes(session.deviceId.toLowerCase().slice(0, 5))
  );
  const edrEngineVersion = matchedSensor
    ? `${matchedSensor.kernelEngine} (${matchedSensor.os}) · ${matchedSensor.agentVersion}`
    : isMac
    ? 'AegisCore EndpointSecurity.kext · v4.9.2'
    : isWin
    ? 'AegisCore Kernel Minifilter · v4.9.2'
    : 'AegisCore eBPF LSM Sensor · v4.9.2';

  const edrSensorStatus: DerivedPeerTelemetry['edrSensorStatus'] = !session.postureState.edrActive
    ? 'OFFLINE'
    : session.postureState.edrAnomalyScore > 30
    ? 'DEGRADED'
    : 'HEALTHY';

  const edrHeartbeat =
    edrSensorStatus === 'OFFLINE'
      ? 'No heartbeat (> 4m)'
      : `${lastScanSecondsAgo}s ago · Signed Telemetry`;

  const gateVerdict: DerivedPeerTelemetry['gateVerdict'] =
    session.sessionStatus === 'QUARANTINED'
      ? 'BLOCKED'
      : session.sessionStatus === 'POSTURE_DRIFT'
      ? 'POSTURE_DRIFT'
      : session.sessionStatus === 'STEP_UP_REQUIRED'
      ? 'STEP_UP_REQUIRED'
      : 'PERMITTED';

  const checks: DerivedPeerTelemetry['checks'] = [
    {
      id: 'firmware',
      label: 'Firmware & UEFI Secure Boot',
      measured: `${secureBootState} · ${firmwareVersion.split('(')[0].trim()}`,
      baseline: 'Signed UEFI + TPM 2.0 Quote',
      status: session.postureState.tpmVerified ? 'PASS' : 'FAIL',
    },
    {
      id: 'os_patches',
      label: 'OS Patch Compliance & CVE Exposure',
      measured: `${cves} Known CVEs · ${patchLagDays}d patch lag`,
      baseline: '0 Critical CVEs · <= 7d lag',
      status: cves === 0 ? 'PASS' : cves <= 2 ? 'WARN' : 'FAIL',
    },
    {
      id: 'disk_encryption',
      label: 'Full-Disk Hardware Encryption',
      measured: session.postureState.diskEncrypted ? diskCipher : 'Unencrypted',
      baseline: 'AES-256-XTS Required',
      status: session.postureState.diskEncrypted ? 'PASS' : 'FAIL',
    },
    {
      id: 'edr_agent',
      label: 'EDR Kernel Agent & Anomaly Threshold',
      measured: `${edrSensorStatus} · Anomaly ${session.postureState.edrAnomalyScore}/100`,
      baseline: 'Active Agent · Score <= 25',
      status:
        session.postureState.edrActive && session.postureState.edrAnomalyScore <= 25
          ? 'PASS'
          : session.postureState.edrActive && session.postureState.edrAnomalyScore <= 45
          ? 'WARN'
          : 'FAIL',
    },
    {
      id: 'tunnel_crypto',
      label: 'ZTNA Transport Encryption',
      measured: session.tunnelEncryption,
      baseline: 'WireGuard + ML-KEM-768 PQC',
      status: session.tunnelEncryption.includes('ML-KEM') ? 'PASS' : 'WARN',
    },
  ];

  const failingBlockers = checks
    .filter((c) => c.status === 'FAIL')
    .map((c) => c.label);

  return {
    firmwareVersion,
    secureBootState,
    tpmPcrDigest,
    osPatchLevel,
    patchLagDays,
    patchStatus,
    diskCipher,
    edrEngineVersion,
    edrHeartbeat,
    edrSensorStatus,
    gateVerdict,
    failingBlockers,
    checks,
  };
}

export const ZtnaDeviceHealthDrawer: React.FC<ZtnaDeviceHealthDrawerProps> = ({
  isOpen,
  onClose,
  sessions,
  edrSensors,
  initialSessionId,
  onGrantAccess,
  onChallengeMfa,
  onUpgradeToPqc,
  onQuarantineDevice,
}) => {
  const [selectedSessionId, setSelectedSessionId] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'READY' | 'ATTENTION' | 'BLOCKED'>('ALL');
  const [isScanning, setIsScanning] = useState(false);
  const [liveAttestationEnabled, setLiveAttestationEnabled] = useState(true);
  const [lastScanSecondsAgo, setLastScanSecondsAgo] = useState<number>(2);
  const [lastScanTimestamp, setLastScanTimestamp] = useState<string>(
    () => new Date().toISOString().slice(11, 19) + ' UTC'
  );

  useEffect(() => {
    if (!isOpen) return;
    if (initialSessionId && sessions.some((s) => s.sessionId === initialSessionId)) {
      setSelectedSessionId(initialSessionId);
    } else if (
      !selectedSessionId ||
      !sessions.some((s) => s.sessionId === selectedSessionId)
    ) {
      const attentionPeer = sessions.find((s) => s.sessionStatus !== 'AUTHENTICATED');
      setSelectedSessionId(attentionPeer?.sessionId || sessions[0]?.sessionId || '');
    }
  }, [isOpen, initialSessionId, sessions, selectedSessionId]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // Real-time posture attestation heartbeat ticker & 15s automatic sweep
  useEffect(() => {
    if (!isOpen || !liveAttestationEnabled) return;
    const interval = window.setInterval(() => {
      setLastScanSecondsAgo((prev) => {
        if (prev >= 14) {
          setLastScanTimestamp(new Date().toISOString().slice(11, 19) + ' UTC');
          return 1;
        }
        return prev + 1;
      });
    }, 1000);
    return () => window.clearInterval(interval);
  }, [isOpen, liveAttestationEnabled]);

  const filteredPeers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sessions.filter((s) => {
      const matchesSearch =
        !q ||
        s.displayName.toLowerCase().includes(q) ||
        s.userEmail.toLowerCase().includes(q) ||
        s.deviceId.toLowerCase().includes(q) ||
        s.deviceOs.toLowerCase().includes(q) ||
        s.clientIp.includes(q);

      const matchesFilter =
        statusFilter === 'ALL' ||
        (statusFilter === 'READY' && s.sessionStatus === 'AUTHENTICATED') ||
        (statusFilter === 'ATTENTION' &&
          (s.sessionStatus === 'POSTURE_DRIFT' || s.sessionStatus === 'STEP_UP_REQUIRED')) ||
        (statusFilter === 'BLOCKED' && s.sessionStatus === 'QUARANTINED');

      return matchesSearch && matchesFilter;
    });
  }, [sessions, searchQuery, statusFilter]);

  const activeSession = useMemo(() => {
    return (
      sessions.find((s) => s.sessionId === selectedSessionId) ||
      filteredPeers[0] ||
      sessions[0] ||
      null
    );
  }, [sessions, selectedSessionId, filteredPeers]);

  const telemetry = useMemo(() => {
    if (!activeSession) return null;
    return derivePeerTelemetry(activeSession, edrSensors, lastScanSecondsAgo);
  }, [activeSession, edrSensors, lastScanSecondsAgo]);

  const summaryCounts = useMemo(() => {
    const ready = sessions.filter((s) => s.sessionStatus === 'AUTHENTICATED').length;
    const attention = sessions.filter(
      (s) => s.sessionStatus === 'POSTURE_DRIFT' || s.sessionStatus === 'STEP_UP_REQUIRED'
    ).length;
    const blocked = sessions.filter((s) => s.sessionStatus === 'QUARANTINED').length;
    return { ready, attention, blocked };
  }, [sessions]);

  const handleRunPostureRescan = useCallback(() => {
    setIsScanning(true);
    window.setTimeout(() => {
      setIsScanning(false);
      setLastScanSecondsAgo(0);
      setLastScanTimestamp(new Date().toISOString().slice(11, 19) + ' UTC');
    }, 450);
  }, []);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/75 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="ZTNA Device Health Telemetry Drawer"
      onClick={onClose}
    >
      <div
        className="w-full max-w-5xl h-full bg-slate-900 border-l border-slate-800 shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Drawer Header */}
        <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400 flex items-center justify-center shrink-0">
              <Fingerprint className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h2 className="text-base font-bold text-slate-100 truncate">
                Device Health Telemetry — Pre-Access Posture Gate
              </h2>
              <p className="text-xs text-slate-400 mt-0.5 truncate">
                Real-time UEFI firmware, OS patch compliance, disk encryption, and EDR attestation evaluated for every ZTNA peer before granting enclave access.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setLiveAttestationEnabled((v) => !v)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              {liveAttestationEnabled ? (
                <Pause className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <Play className="w-3.5 h-3.5 text-amber-400" />
              )}
              <span>{liveAttestationEnabled ? 'Live Feed' : 'Paused'}</span>
            </button>
            <button
              type="button"
              onClick={handleRunPostureRescan}
              disabled={isScanning}
              className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono font-semibold text-cyan-300 flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
              <span>{isScanning ? 'Attesting...' : 'Re-Run Posture Check'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Device Health Telemetry drawer"
              className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-100 transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Summary Strip (clean unboxed typographic metadata) */}
        <div className="px-5 py-2.5 bg-slate-900/95 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 font-mono text-xs shrink-0">
          <div className="flex flex-wrap items-center gap-4 tabular-nums">
            <span className="text-slate-400">
              Connected Peers: <strong className="text-slate-100">{sessions.length}</strong>
            </span>
            <span className="text-emerald-400 flex items-center gap-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Permitted: {summaryCounts.ready}</span>
            </span>
            <span className="text-amber-400 flex items-center gap-1">
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>Drift / Step-Up: {summaryCounts.attention}</span>
            </span>
            <span className="text-red-400 flex items-center gap-1">
              <ShieldOff className="w-3.5 h-3.5" />
              <span>Blocked: {summaryCounts.blocked}</span>
            </span>
          </div>
          <span className="text-[11px] text-slate-400 tabular-nums">
            Last Sweep: <strong className="text-slate-200">{lastScanTimestamp}</strong> ({lastScanSecondsAgo}s ago)
          </span>
        </div>

        {/* Main 2-Pane Body */}
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 overflow-hidden">
          {/* Left Pane: Connected Peer List */}
          <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col min-h-0 bg-slate-950/60">
            <div className="p-3 border-b border-slate-800 space-y-2 shrink-0">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter peer, device ID, OS, IP..."
                  className="w-full pl-8 pr-3 py-1.5 bg-slate-900 border border-slate-800 rounded-md text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="grid grid-cols-4 gap-1 font-mono text-[10px]">
                {(
                  [
                    { id: 'ALL', label: 'All' },
                    { id: 'READY', label: 'Permitted' },
                    { id: 'ATTENTION', label: 'Drift' },
                    { id: 'BLOCKED', label: 'Blocked' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setStatusFilter(tab.id)}
                    className={`py-1 rounded border transition-colors cursor-pointer whitespace-nowrap ${
                      statusFilter === tab.id
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-slate-800/80">
              {filteredPeers.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500 font-mono">
                  No ZTNA peers match the current filter.
                </div>
              ) : (
                filteredPeers.map((peer) => {
                  const isSelected = activeSession?.sessionId === peer.sessionId;
                  const statusTone =
                    peer.sessionStatus === 'AUTHENTICATED'
                      ? 'text-emerald-400'
                      : peer.sessionStatus === 'QUARANTINED'
                      ? 'text-red-400'
                      : 'text-amber-300';

                  return (
                    <button
                      key={peer.sessionId}
                      type="button"
                      onClick={() => setSelectedSessionId(peer.sessionId)}
                      className={`w-full text-left px-3.5 py-3 transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-cyan-950/40 ring-1 ring-inset ring-cyan-500/40'
                          : 'hover:bg-slate-900/70'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-100 truncate">
                          {peer.displayName}
                        </span>
                        <span className={`text-[10px] font-mono font-bold shrink-0 ${statusTone}`}>
                          {peer.sessionStatus === 'AUTHENTICATED'
                            ? 'Permitted'
                            : peer.sessionStatus === 'QUARANTINED'
                            ? 'Blocked'
                            : peer.sessionStatus === 'STEP_UP_REQUIRED'
                            ? 'Step-Up'
                            : 'Drift'}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2 mt-1 text-[11px] font-mono text-slate-400">
                        <span className="truncate flex items-center gap-1">
                          <Laptop className="w-3 h-3 text-slate-500 shrink-0" />
                          <span>{peer.deviceId}</span>
                        </span>
                        <span className="tabular-nums shrink-0 text-slate-300">
                          Trust {peer.trustScore}%
                        </span>
                      </div>

                      <div className="mt-1.5 flex items-center justify-between gap-2 text-[10px] font-mono text-slate-500">
                        <span className="truncate">{peer.deviceOs}</span>
                        <span className="shrink-0 tabular-nums">{peer.clientIp}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* Right Pane: Selected Peer Posture Telemetry */}
          <div className="lg:col-span-8 flex flex-col min-h-0 overflow-hidden bg-slate-900">
            {activeSession && telemetry ? (
              <>
                <div className="flex-1 overflow-y-auto p-5 space-y-4">
                  {/* Peer Identity & Pre-Access Gate Verdict Banner */}
                  <div
                    className={`rounded-xl border p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                      telemetry.gateVerdict === 'PERMITTED'
                        ? 'bg-emerald-950/25 border-emerald-800/70'
                        : telemetry.gateVerdict === 'BLOCKED'
                        ? 'bg-red-950/30 border-red-800/80'
                        : 'bg-amber-950/25 border-amber-800/70'
                    }`}
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        {telemetry.gateVerdict === 'PERMITTED' ? (
                          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                        ) : telemetry.gateVerdict === 'BLOCKED' ? (
                          <ShieldOff className="w-4 h-4 text-red-400 shrink-0" />
                        ) : (
                          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
                        )}
                        <span className="text-xs font-mono font-bold text-slate-100">
                          {telemetry.gateVerdict === 'PERMITTED'
                            ? 'Pre-Access Gate: Access Granted'
                            : telemetry.gateVerdict === 'BLOCKED'
                            ? 'Pre-Access Gate: Quarantined & Blocked'
                            : telemetry.gateVerdict === 'STEP_UP_REQUIRED'
                            ? 'Pre-Access Gate: Held Pending FIDO2 Step-Up'
                            : 'Pre-Access Gate: Posture Drift Detected'}
                        </span>
                      </div>
                      <div className="text-xs text-slate-300 font-mono">
                        {activeSession.displayName} ({activeSession.userEmail}) · Target:{' '}
                        <span className="text-cyan-300">{activeSession.targetApp}</span> ·{' '}
                        {activeSession.enclave}
                      </div>
                      <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                        Peer ID: {activeSession.deviceId} · Session: {activeSession.sessionId} · IP:{' '}
                        {activeSession.clientIp} ({activeSession.geoCountry})
                      </div>
                      {telemetry.failingBlockers.length > 0 && (
                        <div className="text-[11px] font-mono text-red-300 pt-1">
                          Pre-Access Blockers: {telemetry.failingBlockers.join(' · ')}
                        </div>
                      )}
                    </div>

                    <div className="text-left sm:text-right font-mono shrink-0">
                      <span className="text-[10px] text-slate-400 block">
                        Composite Trust Score
                      </span>
                      <div
                        className={`text-2xl font-bold tabular-nums ${
                          activeSession.trustScore >= 85
                            ? 'text-emerald-400'
                            : activeSession.trustScore >= 55
                            ? 'text-amber-300'
                            : 'text-red-400'
                        }`}
                      >
                        {activeSession.trustScore} / 100
                      </div>
                    </div>
                  </div>

                  {/* 4 Real-Time Device Telemetry Sections */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-xs">
                    {/* 1. Firmware & Hardware Root of Trust */}
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-bold text-slate-300 flex items-center gap-1.5">
                          <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                          <span>Firmware &amp; Measured Boot</span>
                        </span>
                        <span
                          className={`text-[11px] font-bold ${
                            telemetry.secureBootState === 'ENFORCED'
                              ? 'text-emerald-400'
                              : 'text-red-400'
                          }`}
                        >
                          {telemetry.secureBootState}
                        </span>
                      </div>
                      <div className="text-slate-100 font-semibold text-xs">
                        {telemetry.firmwareVersion}
                      </div>
                      <div className="text-[11px] text-slate-400 break-all">
                        TPM Quote: <span className="text-slate-300">{telemetry.tpmPcrDigest}</span>
                      </div>
                    </div>

                    {/* 2. OS Kernel & Patch Compliance */}
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-bold text-slate-300 flex items-center gap-1.5">
                          <Laptop className="w-3.5 h-3.5 text-cyan-400" />
                          <span>OS Patch Telemetry</span>
                        </span>
                        <span
                          className={`text-[11px] font-bold ${
                            telemetry.patchStatus === 'CURRENT'
                              ? 'text-emerald-400'
                              : telemetry.patchStatus === 'LAGGING'
                              ? 'text-amber-300'
                              : 'text-red-400'
                          }`}
                        >
                          {telemetry.patchStatus}
                        </span>
                      </div>
                      <div className="text-slate-100 font-semibold text-xs">
                        {activeSession.deviceOs}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {telemetry.osPatchLevel}
                      </div>
                      <div className="text-[11px] text-slate-400 tabular-nums">
                        Unpatched CVEs:{' '}
                        <strong
                          className={
                            activeSession.postureState.knownCvesCount > 0
                              ? 'text-red-400'
                              : 'text-emerald-400'
                          }
                        >
                          {activeSession.postureState.knownCvesCount}
                        </strong>{' '}
                        · Patch Lag: <strong className="text-slate-200">{telemetry.patchLagDays}d</strong>
                      </div>
                    </div>

                    {/* 3. EDR Kernel Agent Status */}
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-bold text-slate-300 flex items-center gap-1.5">
                          <Activity className="w-3.5 h-3.5 text-cyan-400" />
                          <span>EDR Agent Telemetry</span>
                        </span>
                        <span
                          className={`text-[11px] font-bold ${
                            telemetry.edrSensorStatus === 'HEALTHY'
                              ? 'text-emerald-400'
                              : telemetry.edrSensorStatus === 'DEGRADED'
                              ? 'text-amber-300'
                              : 'text-red-400'
                          }`}
                        >
                          {telemetry.edrSensorStatus}
                        </span>
                      </div>
                      <div className="text-slate-100 font-semibold text-xs">
                        {telemetry.edrEngineVersion}
                      </div>
                      <div className="text-[11px] text-slate-400 tabular-nums">
                        Heartbeat: <span className="text-slate-300">{telemetry.edrHeartbeat}</span>
                      </div>
                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[11px] tabular-nums">
                          <span className="text-slate-400">Behavioral Anomaly Score</span>
                          <span
                            className={
                              activeSession.postureState.edrAnomalyScore > 30
                                ? 'text-red-400 font-bold'
                                : 'text-emerald-400 font-bold'
                            }
                          >
                            {activeSession.postureState.edrAnomalyScore} / 100
                          </span>
                        </div>
                        <div className="w-full h-1.5 bg-slate-800 rounded overflow-hidden">
                          <div
                            className={`h-full transition-all ${
                              activeSession.postureState.edrAnomalyScore > 30
                                ? 'bg-red-500'
                                : activeSession.postureState.edrAnomalyScore > 15
                                ? 'bg-amber-400'
                                : 'bg-emerald-400'
                            }`}
                            style={{
                              width: `${Math.min(100, Math.max(4, activeSession.postureState.edrAnomalyScore))}%`,
                            }}
                          />
                        </div>
                      </div>
                    </div>

                    {/* 4. Storage Encryption & ZTNA Tunnel */}
                    <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-bold text-slate-300 flex items-center gap-1.5">
                          <HardDrive className="w-3.5 h-3.5 text-cyan-400" />
                          <span>Disk &amp; Tunnel Posture</span>
                        </span>
                        <span
                          className={`text-[11px] font-bold ${
                            activeSession.postureState.diskEncrypted
                              ? 'text-emerald-400'
                              : 'text-red-400'
                          }`}
                        >
                          {activeSession.postureState.diskEncrypted ? 'ENCRYPTED' : 'EXPOSED'}
                        </span>
                      </div>
                      <div className="text-slate-100 font-semibold text-xs">
                        {telemetry.diskCipher}
                      </div>
                      <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                        <Lock className="w-3 h-3 text-cyan-400 shrink-0" />
                        <span className="truncate">{activeSession.tunnelEncryption}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 tabular-nums">
                        Connected: {activeSession.connectedSince} · Traffic:{' '}
                        {activeSession.bytesTransferred}
                      </div>
                    </div>
                  </div>

                  {/* Pre-Access Policy Attestation Matrix */}
                  <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between">
                      <h3 className="text-xs font-mono font-bold text-slate-200">
                        Pre-Access Posture Check Matrix (Evaluated Before Admission)
                      </h3>
                      <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                        {telemetry.checks.filter((c) => c.status === 'PASS').length}/
                        {telemetry.checks.length} Controls Passed
                      </span>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left font-mono text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 text-[10px] text-slate-500 bg-slate-900/50">
                            <th className="px-4 py-2">Posture Control</th>
                            <th className="px-4 py-2">Observed Telemetry</th>
                            <th className="px-4 py-2">Enclave Requirement</th>
                            <th className="px-4 py-2 text-right">Verdict</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {telemetry.checks.map((check) => (
                            <tr key={check.id} className="hover:bg-slate-900/40">
                              <td className="px-4 py-2.5 text-slate-200 font-semibold">
                                {check.label}
                              </td>
                              <td className="px-4 py-2.5 text-slate-300 tabular-nums">{check.measured}</td>
                              <td className="px-4 py-2.5 text-slate-400">{check.baseline}</td>
                              <td className="px-4 py-2.5 text-right">
                                <span
                                  className={`inline-flex items-center gap-1 text-[11px] font-bold ${
                                    check.status === 'PASS'
                                      ? 'text-emerald-400'
                                      : check.status === 'WARN'
                                      ? 'text-amber-300'
                                      : 'text-red-400'
                                  }`}
                                >
                                  {check.status === 'PASS' ? (
                                    <CheckCircle2 className="w-3.5 h-3.5" />
                                  ) : (
                                    <AlertTriangle className="w-3.5 h-3.5" />
                                  )}
                                  <span>{check.status}</span>
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>

                {/* Drawer Footer: Pre-Access Gate Controls */}
                <div className="px-5 py-3.5 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2.5 shrink-0 font-mono text-xs">
                  <span className="text-[11px] text-slate-400">
                    Policy Target:{' '}
                    <strong className="text-slate-200">{activeSession.deviceId}</strong>
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onGrantAccess(activeSession.sessionId)}
                      className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/50 text-emerald-200 font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>
                        {telemetry.failingBlockers.length > 0
                          ? 'Remediate Posture & Grant Access'
                          : 'Verify & Grant Access'}
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onChallengeMfa(activeSession.sessionId, activeSession.userEmail)
                      }
                      className="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/50 text-amber-200 font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Key className="w-3.5 h-3.5" />
                      <span>Step-Up MFA</span>
                    </button>
                    {!activeSession.tunnelEncryption.includes('ML-KEM') && (
                      <button
                        type="button"
                        onClick={() =>
                          onUpgradeToPqc(activeSession.sessionId, activeSession.userEmail)
                        }
                        className="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/50 text-cyan-200 font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                      >
                        <Zap className="w-3.5 h-3.5" />
                        <span>Enforce ML-KEM-768</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        onQuarantineDevice(
                          activeSession.sessionId,
                          activeSession.clientIp,
                          activeSession.userEmail
                        )
                      }
                      className="px-3 py-1.5 rounded-lg bg-red-500/20 hover:bg-red-500/30 border border-red-500/50 text-red-200 font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <ShieldOff className="w-3.5 h-3.5" />
                      <span>Quarantine Peer</span>
                    </button>
                  </div>
                </div>
              </>
            ) : (
              <div className="flex-1 flex items-center justify-center p-8 text-xs font-mono text-slate-500">
                Select a connected ZTNA peer to inspect pre-access device health telemetry.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
