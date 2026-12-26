import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { FirewallNode } from '../types/security';
import { RuleSyncStatus } from './FirewallRuleUsageChart';

interface MultiOsFleetSyncStatusBarProps {
  firewalls: FirewallNode[];
  nodeSyncStates: Record<string, { state: RuleSyncStatus; lastSyncedAt: string; latencyMs: number }>;
  onTriggerNodeRuleSync: (fwId: string) => void;
  onSimulateDriftForOs?: (osKey: CoreKernelOsKey) => void;
  onSelectOsFilter?: (osType: string) => void;
}

export type CoreKernelOsKey = 'openbsd_pf' | 'freebsd_ipfw' | 'linux_nftables';

interface KernelFamilySpec {
  key: CoreKernelOsKey;
  label: string;
  engineCmd: string;
  fleetShareCount: number;
  checksumPrefix: string;
}

const CORE_KERNEL_FAMILIES: KernelFamilySpec[] = [
  {
    key: 'openbsd_pf',
    label: 'OpenBSD PF',
    engineCmd: 'pfctl -a aegis_sync -f /etc/pf.conf',
    fleetShareCount: 4820,
    checksumPrefix: 'pf-9f3a',
  },
  {
    key: 'freebsd_ipfw',
    label: 'FreeBSD IPFW',
    engineCmd: 'ipfw table 1 atomic swap && dummynet',
    fleetShareCount: 3910,
    checksumPrefix: 'ipfw-7c2d',
  },
  {
    key: 'linux_nftables',
    label: 'Linux nftables',
    engineCmd: 'nft -f /etc/nftables.d/aegis.nft',
    fleetShareCount: 6282,
    checksumPrefix: 'nft-4e8b',
  },
];

export const MultiOsFleetSyncStatusBar: React.FC<MultiOsFleetSyncStatusBarProps> = ({
  firewalls,
  nodeSyncStates,
  onTriggerNodeRuleSync,
  onSimulateDriftForOs,
  onSelectOsFilter,
}) => {
  const [familySyncOverlay, setFamilySyncOverlay] = useState<
    Record<
      CoreKernelOsKey,
      {
        status: RuleSyncStatus;
        progressPct: number;
        revision: number;
        lastSyncedUtc: string;
        commitLatencyMs: number;
      }
    >
  >({
    openbsd_pf: {
      status: 'synced',
      progressPct: 100,
      revision: 418,
      lastSyncedUtc: 'Verified UTC',
      commitLatencyMs: 1.8,
    },
    freebsd_ipfw: {
      status: 'drift',
      progressPct: 86,
      revision: 417,
      lastSyncedUtc: '1 table diff staged',
      commitLatencyMs: 2.3,
    },
    linux_nftables: {
      status: 'synced',
      progressPct: 100,
      revision: 418,
      lastSyncedUtc: 'Verified UTC',
      commitLatencyMs: 1.1,
    },
  });

  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const derivedFamilies = useMemo(() => {
    return CORE_KERNEL_FAMILIES.map((spec) => {
      const matchingNodes = firewalls.filter((fw) => fw.type === spec.key);
      const overlay = familySyncOverlay[spec.key];

      const anyNodeSyncing = matchingNodes.some(
        (fw) => nodeSyncStates[fw.id]?.state === 'syncing'
      );
      const anyNodeDrift = matchingNodes.some(
        (fw) => nodeSyncStates[fw.id]?.state === 'drift'
      );

      let effectiveStatus: RuleSyncStatus = overlay.status;
      if (anyNodeSyncing) {
        effectiveStatus = 'syncing';
      } else if (overlay.status === 'synced' && anyNodeDrift) {
        effectiveStatus = 'drift';
      }

      const syncedNodeCount =
        effectiveStatus === 'synced'
          ? spec.fleetShareCount
          : effectiveStatus === 'syncing'
          ? Math.round((spec.fleetShareCount * overlay.progressPct) / 100)
          : Math.max(0, spec.fleetShareCount - 14);

      return {
        ...spec,
        matchingNodes,
        effectiveStatus,
        progressPct: effectiveStatus === 'synced' ? 100 : overlay.progressPct,
        revision: overlay.revision,
        lastSyncedUtc: overlay.lastSyncedUtc,
        commitLatencyMs: overlay.commitLatencyMs,
        syncedNodeCount,
      };
    });
  }, [firewalls, nodeSyncStates, familySyncOverlay]);

  const runSyncForFamily = (osKey: CoreKernelOsKey, delayOffsetMs = 0) => {
    const startTimer = window.setTimeout(() => {
      // Also trigger node-level sync for all matching core firewalls
      firewalls
        .filter((fw) => fw.type === osKey)
        .forEach((fw) => onTriggerNodeRuleSync(fw.id));

      setFamilySyncOverlay((prev) => ({
        ...prev,
        [osKey]: {
          ...prev[osKey],
          status: 'syncing',
          progressPct: 32,
          lastSyncedUtc: 'Compiling atomic ruleset…',
        },
      }));

      const midTimer = window.setTimeout(() => {
        setFamilySyncOverlay((prev) => ({
          ...prev,
          [osKey]: {
            ...prev[osKey],
            status: 'syncing',
            progressPct: 76,
            lastSyncedUtc: 'Committing kernel tables…',
          },
        }));
      }, 420);

      const doneTimer = window.setTimeout(() => {
        const utc = `${new Date().toISOString().slice(11, 19)} UTC`;
        setFamilySyncOverlay((prev) => ({
          ...prev,
          [osKey]: {
            status: 'synced',
            progressPct: 100,
            revision: prev[osKey].revision + 1,
            lastSyncedUtc: utc,
            commitLatencyMs:
              osKey === 'linux_nftables' ? 0.9 : osKey === 'openbsd_pf' ? 1.6 : 2.1,
          },
        }));
      }, 980);

      timersRef.current.push(midTimer, doneTimer);
    }, delayOffsetMs);

    timersRef.current.push(startTimer);
  };

  const handleSyncAllThreeOs = () => {
    runSyncForFamily('openbsd_pf', 0);
    runSyncForFamily('freebsd_ipfw', 140);
    runSyncForFamily('linux_nftables', 280);
  };

  const handleSimulateDrift = () => {
    setFamilySyncOverlay((prev) => ({
      openbsd_pf: {
        ...prev.openbsd_pf,
        status: 'drift',
        progressPct: 91,
        lastSyncedUtc: '2 anchor diffs pending',
      },
      freebsd_ipfw: {
        ...prev.freebsd_ipfw,
        status: 'drift',
        progressPct: 84,
        lastSyncedUtc: '3 table(1) diffs pending',
      },
      linux_nftables: {
        ...prev.linux_nftables,
        status: 'drift',
        progressPct: 89,
        lastSyncedUtc: '2 nft set diffs pending',
      },
    }));
    onSimulateDriftForOs?.('openbsd_pf');
  };

  const anySyncing = derivedFamilies.some((f) => f.effectiveStatus === 'syncing');
  const driftFamiliesCount = derivedFamilies.filter((f) => f.effectiveStatus === 'drift').length;

  return (
    <section
      aria-label="Multi-OS Firewall Fleet Rule Synchronization"
      className="rounded-xl border border-slate-800 bg-slate-900/75 p-4 space-y-3.5"
    >
      {/* Top Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800/90">
        <div className="flex items-start sm:items-center gap-2.5 min-w-0">
          <Server className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5 sm:mt-0" />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-xs sm:text-sm font-semibold text-slate-100">
                Fleet-Wide Multi-OS Rule Synchronization
              </h2>
              <span
                key={`overall-${anySyncing ? 'syncing' : driftFamiliesCount > 0 ? 'drift' : 'synced'}`}
                className={`fw-sync-badge inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-mono font-semibold whitespace-nowrap ${
                  anySyncing
                    ? 'fw-sync-badge-syncing bg-cyan-950/75 text-cyan-300 border-cyan-700'
                    : driftFamiliesCount > 0
                    ? 'fw-sync-badge-drift bg-amber-950/70 text-amber-300 border-amber-700'
                    : 'fw-sync-badge-synced bg-emerald-950/70 text-emerald-300 border-emerald-700'
                }`}
              >
                {anySyncing ? (
                  <>
                    <RefreshCw className="w-3 h-3 animate-spin" />
                    <span>Synchronizing Kernel Dataplanes</span>
                  </>
                ) : driftFamiliesCount > 0 ? (
                  <>
                    <AlertTriangle className="w-3 h-3" />
                    <span>{driftFamiliesCount} OS Plane Drift Detected</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-3 h-3" />
                    <span>All 3 OS Planes Synchronized</span>
                  </>
                )}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Atomic policy propagation and live commit status across OpenBSD PF, FreeBSD IPFW, and Linux nftables fleets.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleSimulateDrift}
            disabled={anySyncing}
            className="px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 disabled:opacity-50 text-[11px] font-medium text-slate-300 whitespace-nowrap cursor-pointer transition-colors"
          >
            Simulate Policy Drift
          </button>
          <button
            type="button"
            onClick={handleSyncAllThreeOs}
            disabled={anySyncing}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white whitespace-nowrap cursor-pointer transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${anySyncing ? 'animate-spin' : ''}`} />
            <span>{anySyncing ? 'Syncing Fleet…' : 'Sync All 3 OS Planes'}</span>
          </button>
        </div>
      </div>

      {/* 3-Column Kernel Dataplane Live Status Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {derivedFamilies.map((fam) => {
          const isSyncing = fam.effectiveStatus === 'syncing';
          const isDrift = fam.effectiveStatus === 'drift';

          return (
            <div
              key={fam.key}
              className={`rounded-lg border p-3.5 space-y-2.5 transition-all duration-300 ${
                isSyncing
                  ? 'border-cyan-500/60 bg-cyan-950/15'
                  : isDrift
                  ? 'border-amber-500/50 bg-amber-950/15'
                  : 'border-slate-800 bg-slate-950/75 hover:border-slate-700'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <button
                  type="button"
                  onClick={() => onSelectOsFilter?.(fam.key)}
                  className="text-left group cursor-pointer min-w-0"
                  title={`Filter firewall fleet by ${fam.label}`}
                >
                  <div className="text-xs font-bold text-slate-100 group-hover:text-cyan-300 transition-colors">
                    {fam.label}
                  </div>
                  <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5 flex items-center gap-1">
                    <Terminal className="w-3 h-3 text-slate-500 shrink-0" />
                    <span className="truncate">{fam.engineCmd}</span>
                  </div>
                </button>

                {/* Live Animated Transition Status Badge */}
                <span
                  key={`${fam.key}-${fam.effectiveStatus}-${fam.revision}`}
                  className={`fw-sync-badge inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold whitespace-nowrap shrink-0 ${
                    isSyncing
                      ? 'fw-sync-badge-syncing bg-cyan-950/80 text-cyan-300 border-cyan-600/80'
                      : isDrift
                      ? 'fw-sync-badge-drift bg-amber-950/80 text-amber-300 border-amber-600/80'
                      : 'fw-sync-badge-synced bg-emerald-950/80 text-emerald-300 border-emerald-700/80'
                  }`}
                >
                  {isSyncing ? (
                    <>
                      <RefreshCw className="w-3 h-3 animate-spin" />
                      <span>SYNCING {fam.progressPct}%</span>
                    </>
                  ) : isDrift ? (
                    <>
                      <AlertTriangle className="w-3 h-3" />
                      <span>DRIFT</span>
                    </>
                  ) : (
                    <>
                      <CheckCircle2 className="w-3 h-3" />
                      <span>SYNCED</span>
                    </>
                  )}
                </span>
              </div>

              {/* Smooth Transition Progress Bar */}
              <div className="h-1.5 w-full rounded-full bg-slate-800/90 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-500 ease-out ${
                    isSyncing
                      ? 'bg-cyan-400'
                      : isDrift
                      ? 'bg-amber-400'
                      : 'bg-emerald-500'
                  }`}
                  style={{ width: `${fam.progressPct}%` }}
                />
              </div>

              {/* Telemetry Metadata & Individual Push Button */}
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                <div className="flex items-center gap-2 min-w-0 tabular-nums">
                  <span className="text-slate-200 font-semibold">
                    {fam.syncedNodeCount.toLocaleString()}/{fam.fleetShareCount.toLocaleString()}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    rev.{fam.revision} ({fam.checksumPrefix})
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-0.5 text-cyan-300">
                    <Activity className="w-3 h-3" />
                    {fam.commitLatencyMs.toFixed(1)}ms
                  </span>
                </div>

                <button
                  type="button"
                  onClick={() => runSyncForFamily(fam.key)}
                  disabled={isSyncing}
                  className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 hover:border-cyan-500/60 disabled:opacity-50 text-[10px] font-semibold text-cyan-300 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
                >
                  {isSyncing ? 'Pushing…' : 'Sync'}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};
