import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Clock,
  Download,
  GitBranch,
  History,
  Plus,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import { EdrSensor, FirewallNode } from '../types/security';
import {
  ArchitectureVersionSnapshot,
  generateArtexOperationalHandbookPdf,
} from '../utils/artexOperationalHandbookPdf';

export const INITIAL_ARCHITECTURE_SNAPSHOTS: ArchitectureVersionSnapshot[] = [
  {
    id: 'snap-342',
    versionTag: 'ARCH-v3.4.2',
    title: 'ARTEX Coverage Delta Hardening & Operational Topology v2',
    timestampUtc: '2026-12-07T04:12:00Z',
    author: 'SOC Architect · M. Vance',
    validator: 'Lead Auditor · E. Lindholm',
    category: 'ARTEX Framework',
    validationStatus: 'Validated',
    sha256Seal: 'sha256:9f4a2e81b7d03c55a198f32e6c01a8e4d7b21f0c821a',
    artexAlignmentPct: 95,
    enforcingFirewallsCount: 5,
    activeFirewallRules: 1272,
    edrPolicyCoveragePct: 96,
    rtoSlaLabel: '1.6s – 3.8s',
    artexPrimitivesTouched: [
      'ARTEX-DC-01',
      'ARTEX-DC-02',
      'ARTEX-DC-03',
      'ARTEX-DC-04',
      'ARTEX-DC-05',
      'ARTEX-DC-06',
    ],
    summary:
      'Deployed live Coverage Delta radar drill-down auditing across all firewalls and EDR sensors, plus the 4-tier D3 Operational Topology Map linking perimeter gateways to Open-Source HSM (Nitrokey NetHSM / CrypTech).',
    configChanges: [
      {
        scope: 'ARTEX Control',
        changeType: 'ADDED',
        detail: 'Enabled Coverage Delta drill-down drawer mapping missing firewall rules, EDR policies & sysctl settings per primitive.',
      },
      {
        scope: 'Firewall Rule',
        changeType: 'HARDENED',
        detail: 'Synchronized OpenBSD PF <bruteforce> and Linux XDP @c2_blacklist sets for automated burst & scanner UA rejection.',
      },
      {
        scope: 'EDR Policy',
        changeType: 'HARDENED',
        detail: 'Promoted eBPF LSM memfd_create and ptrace anti-injection hooks to strict enforcing mode on production K8s nodes.',
      },
    ],
  },
  {
    id: 'snap-340',
    versionTag: 'ARCH-v3.4.0',
    title: 'ARTEX Defensive Framework & Efficacy-Ranked SOAR Repository',
    timestampUtc: '2026-12-07T03:48:00Z',
    author: 'SOC Automation · K. Sato',
    validator: 'Lead Auditor · E. Lindholm',
    category: 'ARTEX Framework',
    validationStatus: 'Validated',
    sha256Seal: 'sha256:6b8c41f2d904a71e3f22b19d8a55c701e9a4f3107e9b',
    artexAlignmentPct: 91,
    enforcingFirewallsCount: 5,
    activeFirewallRules: 1244,
    edrPolicyCoveragePct: 92,
    rtoSlaLabel: '1.9s – 4.2s',
    artexPrimitivesTouched: ['ARTEX-DC-01', 'ARTEX-DC-02', 'ARTEX-DC-03', 'ARTEX-DC-05'],
    summary:
      'Integrated the 6 defensive ARTEX control primitives into the Active Threat Feed, incident Mitigation tab, D3 Radar Chart, and SOAR Playbook Repository with Automated Efficacy Score ranking.',
    configChanges: [
      {
        scope: 'ARTEX Control',
        changeType: 'ADDED',
        detail: 'Correlated live IPv4, Domain, SHA-256, and Open-Source HSM IOCs to ARTEX-DC-01..DC-06 threat control categories.',
      },
      {
        scope: 'ARTEX Control',
        changeType: 'ADDED',
        detail: 'Added ARTEX Playbook Repository ranking Boundary Defense, Internal Segmentation, Runtime Containment & Custody playbooks.',
      },
    ],
  },
  {
    id: 'snap-334',
    versionTag: 'ARCH-v3.3.4',
    title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) EU-PQC-HA01 Cluster & SBOM Dependency Graph',
    timestampUtc: '2026-12-06T22:15:00Z',
    author: 'Crypto Engineering · A. Moreau',
    validator: 'CISO Governance · R. Al-Mansoor',
    category: 'Crypto & RPKI',
    validationStatus: 'Validated',
    sha256Seal: 'sha256:4d19e77a0c23f68b9012d44e1f89c3b2a7e50d913c4f',
    artexAlignmentPct: 88,
    enforcingFirewallsCount: 5,
    activeFirewallRules: 1218,
    edrPolicyCoveragePct: 89,
    rtoSlaLabel: '2.4s – 4.5s',
    artexPrimitivesTouched: ['ARTEX-DC-04'],
    summary:
      'Onboarded 4-node European Open-Source HSM (Nitrokey NetHSM / CrypTech) HA quorum (Paris/Frankfurt/Amsterdam/Luxembourg) with PED tamper history, ML-KEM-1024 latency SLA tracking, and CycloneDX 1.5 SBOM vulnerability path.',
    configChanges: [
      {
        scope: 'Crypto / HSM',
        changeType: 'ADDED',
        detail: 'Provisioned EU-PQC-HA01 partition replication with 2.50 ms ML-KEM-1024 wrapping SLA and PED tamper sensor telemetry.',
      },
      {
        scope: 'Firewall Rule',
        changeType: 'MODIFIED',
        detail: 'Isolated VLAN-9 TCP/1792 NTLS ingress to dedicated HSM management zone.',
      },
    ],
  },
  {
    id: 'snap-328',
    versionTag: 'ARCH-v3.2.8',
    title: 'Regional RPKI Trust Matrix & ZTNA ML-KEM-768 Posture Gate',
    timestampUtc: '2026-12-06T16:40:00Z',
    author: 'NetSec Engineering · D. Kowalski',
    validator: 'Lead Auditor · E. Lindholm',
    category: 'Crypto & RPKI',
    validationStatus: 'Validated',
    sha256Seal: 'sha256:2e08c91f44b7a3d2098e5c1b77a3f60d81c29b4410aa',
    artexAlignmentPct: 84,
    enforcingFirewallsCount: 5,
    activeFirewallRules: 1180,
    edrPolicyCoveragePct: 86,
    rtoSlaLabel: '3.2s – 5.0s',
    artexPrimitivesTouched: ['ARTEX-DC-05', 'ARTEX-DC-06'],
    summary:
      'Activated APAC/EMEA/AMER RPKI ROA validation monitors with automated upstream route-map rejection and pre-access ZTNA device posture telemetry checks.',
    configChanges: [
      {
        scope: 'Routing / RPKI',
        changeType: 'ADDED',
        detail: 'Deployed regional RPKI validators and one-click RPKI-STRICT upstream route-map rejection via Firewall Fleet.',
      },
      {
        scope: 'EDR Policy',
        changeType: 'MODIFIED',
        detail: 'Bound ZTNA ML-KEM-768 tunnel admission to live firmware, OS patch, and EDR online status checks.',
      },
    ],
  },
  {
    id: 'snap-310',
    versionTag: 'ARCH-v3.1.0',
    title: 'QuantumGate v3.0 Multi-OS HA & Dual Persistence Foundation',
    timestampUtc: '2026-12-05T09:00:00Z',
    author: 'Platform Core · M. Vance',
    validator: 'CISO Governance · R. Al-Mansoor',
    category: 'Fleet Config',
    validationStatus: 'Validated',
    sha256Seal: 'sha256:1a7f50c8e219b4d6380a9c2f51d7e834b6a02c1955ef',
    artexAlignmentPct: 79,
    enforcingFirewallsCount: 4,
    activeFirewallRules: 1096,
    edrPolicyCoveragePct: 82,
    rtoSlaLabel: '< 1.2s CARP / 450ms BFD',
    artexPrimitivesTouched: ['ARTEX-DC-01', 'ARTEX-DC-03'],
    summary:
      'Validated baseline combining OpenBSD PF CARP/pfsync, FreeBSD IPFW Dummynet, Linux eBPF XDP offload, VMware NSX-T 4.2, PostgreSQL 16 + Firestore dual persistence, and GraphQL gateway.',
    configChanges: [
      {
        scope: 'Firewall Rule',
        changeType: 'ADDED',
        detail: 'Established multi-OS perimeter enforcement across OpenBSD 7.6, FreeBSD 14.1, Linux 6.11 XDP & PAN-OS 11.2.',
      },
      {
        scope: 'EDR Policy',
        changeType: 'ADDED',
        detail: 'Baseline kernel sensor telemetry enrolled across sovereign Linux & BSD worker clusters.',
      },
    ],
  },
];

interface SystemArchitectureVersionHistoryPanelProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  snapshots: ArchitectureVersionSnapshot[];
  activeSnapshotId: string;
  onSelectActiveSnapshot: (snapshot: ArchitectureVersionSnapshot) => void;
  onRevertToSnapshot: (target: ArchitectureVersionSnapshot) => void;
  onCaptureNewSnapshot: (title: string, summary: string) => void;
}

export const SystemArchitectureVersionHistoryPanel: React.FC<
  SystemArchitectureVersionHistoryPanelProps
> = ({
  firewalls,
  edrSensors,
  snapshots,
  activeSnapshotId,
  onRevertToSnapshot,
  onCaptureNewSnapshot,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<
    'All' | ArchitectureVersionSnapshot['category']
  >('All');
  const [inspectedId, setInspectedId] = useState<string>(activeSnapshotId);
  const [pendingRevertId, setPendingRevertId] = useState<string | null>(null);
  const [isCapturing, setIsCapturing] = useState(false);
  const [newSnapTitle, setNewSnapTitle] = useState('');
  const [newSnapSummary, setNewSnapSummary] = useState('');
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const activeSnapshot = useMemo(
    () => snapshots.find((s) => s.id === activeSnapshotId) || snapshots[0],
    [snapshots, activeSnapshotId]
  );

  const filteredSnapshots = useMemo(() => {
    if (categoryFilter === 'All') return snapshots;
    return snapshots.filter((s) => s.category === categoryFilter);
  }, [snapshots, categoryFilter]);

  const inspectedSnapshot = useMemo(
    () =>
      snapshots.find((s) => s.id === inspectedId) ||
      filteredSnapshots[0] ||
      activeSnapshot,
    [snapshots, inspectedId, filteredSnapshots, activeSnapshot]
  );

  const notify = (msg: string) => {
    setStatusNotice(msg);
    setTimeout(() => {
      setStatusNotice((prev) => (prev === msg ? null : prev));
    }, 4500);
  };

  const handleConfirmRevert = (target: ArchitectureVersionSnapshot) => {
    onRevertToSnapshot(target);
    setPendingRevertId(null);
    notify(
      `Reverted active architecture to validated state ${target.versionTag} (${target.sha256Seal.slice(
        0,
        18
      )}…) and recorded rollback audit entry.`
    );
  };

  const handleSaveSnapshot = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanTitle = newSnapTitle.trim() || 'SOC Auditor Validated ARTEX Baseline Checkpoint';
    const cleanSummary =
      newSnapSummary.trim() ||
      'Captured live multi-OS firewall ruleset, EDR prevention policy matrix, and ARTEX control primitive alignment state.';
    onCaptureNewSnapshot(cleanTitle, cleanSummary);
    setNewSnapTitle('');
    setNewSnapSummary('');
    setIsCapturing(false);
    notify(`Captured new validated snapshot: "${cleanTitle}".`);
  };

  const handleGenerateHandbook = () => {
    const res = generateArtexOperationalHandbookPdf({
      firewalls,
      edrSensors,
      snapshots,
      activeSnapshot,
    });
    notify(
      `Generated ${res.filename} (${res.pageCount} pages with vector topology, radar diagrams & coverage benchmarks).`
    );
  };

  const alignmentDelta =
    inspectedSnapshot && activeSnapshot
      ? inspectedSnapshot.artexAlignmentPct - activeSnapshot.artexAlignmentPct
      : 0;
  const rulesDelta =
    inspectedSnapshot && activeSnapshot
      ? inspectedSnapshot.activeFirewallRules - activeSnapshot.activeFirewallRules
      : 0;

  return (
    <section
      aria-label="System Architecture Version History"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
            <span className="text-emerald-400 font-sans font-semibold">
              Immutable SOC Audit Timeline
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{snapshots.length} Validated Snapshots</span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300 font-semibold">
              Active State: {activeSnapshot?.versionTag}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              ARTEX Alignment {activeSnapshot?.artexAlignmentPct}%
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <History className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>System Architecture Version History &amp; Rollback Ledger</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Snapshot-based timeline of ARTEX defensive framework adjustments and multi-OS fleet
            configuration changes. Inspect diffs against the active deployment, revert to previous
            validated architectural states, or export the complete ARTEX Operational Handbook PDF.
          </p>
        </div>

        {/* Action Toolbar */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsCapturing((v) => !v)}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>Capture Snapshot</span>
          </button>

          <button
            type="button"
            onClick={handleGenerateHandbook}
            className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
          >
            <BookOpen className="w-3.5 h-3.5 shrink-0" />
            <span>Download ARTEX Operational Handbook (PDF)</span>
          </button>
        </div>
      </div>

      {/* Inline Status Feedback Banner */}
      {statusNotice && (
        <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusNotice}</span>
        </div>
      )}

      {/* Inline Capture Snapshot Form */}
      {isCapturing && (
        <form
          onSubmit={handleSaveSnapshot}
          className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-3"
        >
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-100">
              Capture New Validated Architectural Snapshot
            </span>
            <button
              type="button"
              onClick={() => setIsCapturing(false)}
              className="text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              type="text"
              value={newSnapTitle}
              onChange={(e) => setNewSnapTitle(e.target.value)}
              placeholder="Snapshot title (e.g., ARTEX-DC-04 Open-Source HSM (NetHSM / SoftHSMv2) Pinning Update)"
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
            <input
              type="text"
              value={newSnapSummary}
              onChange={(e) => setNewSnapSummary(e.target.value)}
              placeholder="Change summary for SOC audit log..."
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="submit"
              className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold transition-colors cursor-pointer"
            >
              Seal &amp; Store Snapshot
            </button>
          </div>
        </form>
      )}

      {/* Category Filter Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex flex-wrap items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-xs">
          {(['All', 'ARTEX Framework', 'Fleet Config', 'Crypto & RPKI'] as const).map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                categoryFilter === cat
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {cat === 'All' ? `All Snapshots (${snapshots.length})` : cat}
            </button>
          ))}
        </div>

        <span className="text-[11px] font-mono text-slate-400">
          Select any snapshot below to inspect diff or revert
        </span>
      </div>

      {/* Main 2-Column Layout: Timeline Rail (Left) + Snapshot Diff & Revert Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: Snapshot Timeline */}
        <div className="xl:col-span-5 bg-slate-950/60 border border-slate-800 rounded-xl divide-y divide-slate-800/80 overflow-hidden">
          {filteredSnapshots.map((snap) => {
            const isActive = snap.id === activeSnapshotId;
            const isSelected = inspectedSnapshot?.id === snap.id;

            return (
              <button
                key={snap.id}
                type="button"
                onClick={() => {
                  setInspectedId(snap.id);
                  setPendingRevertId(null);
                }}
                className={`w-full text-left p-4 transition-colors cursor-pointer space-y-1.5 ${
                  isSelected ? 'bg-slate-800/70' : 'hover:bg-slate-900/70'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <div className="flex items-center gap-2 min-w-0">
                    <GitBranch
                      className={`w-3.5 h-3.5 shrink-0 ${
                        isActive ? 'text-emerald-400' : 'text-cyan-400'
                      }`}
                    />
                    <span className="font-bold text-slate-100">{snap.versionTag}</span>
                    {isActive && (
                      <span className="text-[10px] font-sans font-semibold text-emerald-400 inline-flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3 shrink-0" />
                        <span>Active</span>
                      </span>
                    )}
                    {snap.validationStatus === 'Rollback Snapshot' && !isActive && (
                      <span className="text-[10px] font-sans text-amber-300">Rollback</span>
                    )}
                  </div>
                  <span className="text-[11px] text-slate-400 tabular-nums shrink-0">
                    ARTEX {snap.artexAlignmentPct}%
                  </span>
                </div>

                <div className="text-xs font-semibold text-slate-200 leading-snug">
                  {snap.title}
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
                  <span className="inline-flex items-center gap-1 tabular-nums">
                    <Clock className="w-3 h-3 text-slate-500" />
                    <span>{snap.timestampUtc.replace('T', ' ').slice(0, 16)}Z</span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{snap.category}</span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Right: Snapshot Diff Inspector & Validated Revert Controls */}
        {inspectedSnapshot && (
          <div className="xl:col-span-7 bg-slate-950/60 border border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-4">
            <div className="space-y-4">
              {/* Top Metadata & Revert Action */}
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-3 border-b border-slate-800">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                    <span className="text-cyan-300 font-bold">{inspectedSnapshot.versionTag}</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-emerald-400 font-sans font-semibold inline-flex items-center gap-1">
                      <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                      <span>{inspectedSnapshot.validationStatus}</span>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{inspectedSnapshot.validator}</span>
                  </div>
                  <h3 className="text-base font-bold text-slate-100">{inspectedSnapshot.title}</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {inspectedSnapshot.summary}
                  </p>
                </div>

                {inspectedSnapshot.id !== activeSnapshotId ? (
                  <button
                    type="button"
                    onClick={() => setPendingRevertId(inspectedSnapshot.id)}
                    className="px-3.5 py-2 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/50 text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                    <span>Revert to Validated State</span>
                  </button>
                ) : (
                  <span className="text-xs font-mono text-emerald-400 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 pt-1">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>Currently Active State</span>
                  </span>
                )}
              </div>

              {/* Inline Rollback Confirmation Bar (Zero window.confirm!) */}
              {pendingRevertId === inspectedSnapshot.id && (
                <div className="p-3.5 rounded-lg bg-amber-950/40 border border-amber-700/70 space-y-2.5">
                  <div className="flex items-start gap-2 text-xs text-amber-200">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <div>
                      <span className="font-semibold">
                        Confirm SOC Architectural Rollback to {inspectedSnapshot.versionTag}:
                      </span>{' '}
                      This restores validated ruleset baseline ({inspectedSnapshot.activeFirewallRules}{' '}
                      rules, ARTEX alignment {inspectedSnapshot.artexAlignmentPct}%) and appends a
                      cryptographically sealed rollback checkpoint to the audit ledger.
                    </div>
                  </div>
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setPendingRevertId(null)}
                      className="px-3 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300 cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => handleConfirmRevert(inspectedSnapshot)}
                      className="px-3.5 py-1.5 rounded-md bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold cursor-pointer"
                    >
                      Confirm Revert to {inspectedSnapshot.versionTag}
                    </button>
                  </div>
                </div>
              )}

              {/* Quantitative Snapshot Metrics & Diff vs. Active */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] font-sans text-slate-400">ARTEX Alignment</div>
                  <div className="text-base font-bold text-slate-100 tabular-nums mt-0.5">
                    {inspectedSnapshot.artexAlignmentPct}%
                  </div>
                  <div
                    className={`text-[10px] tabular-nums mt-0.5 ${
                      alignmentDelta === 0
                        ? 'text-slate-500'
                        : alignmentDelta > 0
                        ? 'text-emerald-400'
                        : 'text-amber-300'
                    }`}
                  >
                    {alignmentDelta === 0
                      ? 'Matches active'
                      : `${alignmentDelta > 0 ? '+' : ''}${alignmentDelta}% vs active`}
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] font-sans text-slate-400">Firewall Rules</div>
                  <div className="text-base font-bold text-cyan-300 tabular-nums mt-0.5">
                    {inspectedSnapshot.activeFirewallRules.toLocaleString()}
                  </div>
                  <div className="text-[10px] text-slate-400 tabular-nums mt-0.5">
                    {rulesDelta === 0
                      ? '0 rule delta'
                      : `${rulesDelta > 0 ? '+' : ''}${rulesDelta} rules vs active`}
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] font-sans text-slate-400">EDR Policy Coverage</div>
                  <div className="text-base font-bold text-emerald-400 tabular-nums mt-0.5">
                    {inspectedSnapshot.edrPolicyCoveragePct}%
                  </div>
                  <div className="text-[10px] text-slate-400 mt-0.5">
                    {inspectedSnapshot.enforcingFirewallsCount} Enforcing FWs
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] font-sans text-slate-400">Containment RTO</div>
                  <div className="text-sm font-bold text-slate-100 tabular-nums mt-1">
                    {inspectedSnapshot.rtoSlaLabel}
                  </div>
                  <div className="text-[10px] text-slate-400 mt-0.5 truncate">
                    {inspectedSnapshot.artexPrimitivesTouched.length} Primitives
                  </div>
                </div>
              </div>

              {/* Structured Configuration Change Manifest */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-200">
                    Recorded ARTEX &amp; Fleet Configuration Changes
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {inspectedSnapshot.artexPrimitivesTouched.join(' · ')}
                  </span>
                </div>

                <div className="space-y-1.5">
                  {inspectedSnapshot.configChanges.map((chg, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 rounded-lg bg-slate-900 border border-slate-800/90 text-xs flex items-start gap-2.5"
                    >
                      <span
                        className={`font-mono text-[10px] font-bold shrink-0 mt-0.5 ${
                          chg.changeType === 'ADDED'
                            ? 'text-emerald-400'
                            : chg.changeType === 'HARDENED'
                            ? 'text-cyan-300'
                            : chg.changeType === 'REVERTED'
                            ? 'text-amber-300'
                            : 'text-slate-300'
                        }`}
                      >
                        [{chg.changeType}]
                      </span>
                      <div className="min-w-0 flex-1">
                        <span className="font-semibold text-slate-200">{chg.scope}: </span>
                        <span className="text-slate-300">{chg.detail}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Cryptographic Seal Footer */}
            <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
              <span className="truncate">
                Seal: <strong className="text-slate-300">{inspectedSnapshot.sha256Seal}</strong>
              </span>
              <button
                type="button"
                onClick={handleGenerateHandbook}
                className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Handbook PDF</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
