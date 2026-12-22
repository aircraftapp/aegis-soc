import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  Check,
  CheckCircle2,
  Copy,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { FirewallNode } from '../types/security';
import { useI18n } from '../i18n/translations';

interface CarpGroupState {
  id: string;
  iface: string;
  zone: string;
  vip: string;
  vhid: number;
  carpdev: string;
  role: 'MASTER' | 'BACKUP' | 'TRANSITIONING';
  advbase: number;
  advskew: number;
  peerName: string;
  peerRole: 'MASTER' | 'BACKUP';
  authAlg: string;
}

interface FailoverEventEntry {
  id: string;
  timestamp: string;
  action: string;
  detail: string;
  convergenceMs: number;
}

interface OpenBsdCarpHaPanelProps {
  firewall: FirewallNode;
  onEmitCliOutput?: (output: string) => void;
  onTriggerRuleSync?: (fwId: string) => void;
}

const buildInitialCarpGroups = (fw: FirewallNode): CarpGroupState[] => {
  const peerLabel = `${fw.name.replace(/-01$/i, '')}-standby-02`;
  return [
    {
      id: 'carp0',
      iface: 'carp0',
      zone: 'WAN Perimeter VIP',
      vip: '198.51.100.1/24',
      vhid: 1,
      carpdev: 'ix0',
      role: 'MASTER',
      advbase: 1,
      advskew: 0,
      peerName: peerLabel,
      peerRole: 'BACKUP',
      authAlg: 'HMAC-SHA256',
    },
    {
      id: 'carp1',
      iface: 'carp1',
      zone: 'Internal DMZ Gateway',
      vip: '10.10.0.1/24',
      vhid: 2,
      carpdev: 'ix1',
      role: 'MASTER',
      advbase: 1,
      advskew: 0,
      peerName: peerLabel,
      peerRole: 'BACKUP',
      authAlg: 'HMAC-SHA256',
    },
    {
      id: 'carp2',
      iface: 'carp2',
      zone: 'MPLS PE rdomain 10 VIP',
      vip: '10.40.10.1/24',
      vhid: 10,
      carpdev: 'mpe0',
      role: 'MASTER',
      advbase: 1,
      advskew: 0,
      peerName: peerLabel,
      peerRole: 'BACKUP',
      authAlg: 'HMAC-SHA256',
    },
  ];
};

export const OpenBsdCarpHaPanel: React.FC<OpenBsdCarpHaPanelProps> = ({
  firewall,
  onEmitCliOutput,
  onTriggerRuleSync,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [carpGroups, setCarpGroups] = useState<CarpGroupState[]>(() =>
    buildInitialCarpGroups(firewall)
  );
  const [preemptEnabled, setPreemptEnabled] = useState<boolean>(true);
  const [demoteCounter, setDemoteCounter] = useState<number>(0);
  const [pfsyncStates, setPfsyncStates] = useState<number>(48912);
  const [pfsyncRttMs, setPfsyncRttMs] = useState<number>(1.4);
  const [pfsyncSyncing, setPfsyncSyncing] = useState<boolean>(false);
  const [lastPfsyncUtc, setLastPfsyncUtc] = useState<string>('Synced (Live)');
  const [isFailingOver, setIsFailingOver] = useState<boolean>(false);
  const [copiedCmd, setCopiedCmd] = useState<boolean>(false);
  const [events, setEvents] = useState<FailoverEventEntry[]>([
    {
      id: 'ev-init',
      timestamp: '00:00:00Z',
      action: 'CARP Cluster Verified',
      detail: `pfsync0 mirroring 48,912 states over VLAN 4090 (IPsec ESP AES-256-GCM) · net.inet.carp.preempt=1`,
      convergenceMs: 14,
    },
  ]);

  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    setCarpGroups(buildInitialCarpGroups(firewall));
    setDemoteCounter(0);
    setIsFailingOver(false);
  }, [firewall]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((t) => window.clearTimeout(t));
    };
  }, []);

  const primaryMasterCount = carpGroups.filter((g) => g.role === 'MASTER').length;
  const isNodePrimaryMaster = primaryMasterCount > 0;

  const handleBulkPfsync = () => {
    setPfsyncSyncing(true);
    const tid = window.setTimeout(() => {
      const utc = new Date().toISOString().slice(11, 19) + 'Z';
      const updatedStates = 48700 + Math.floor(Math.random() * 620);
      const updatedRtt = Number((1.1 + Math.random() * 0.6).toFixed(2));
      setPfsyncStates(updatedStates);
      setPfsyncRttMs(updatedRtt);
      setLastPfsyncUtc(utc);
      setPfsyncSyncing(false);
      setEvents((prev) => [
        {
          id: `sync-${Date.now()}`,
          timestamp: utc,
          action: 'pfsync0 Bulk Reconciliation',
          detail: `${updatedStates.toLocaleString()} TCP/UDP states mirrored across syncdev ix2 (0 dropped · ${updatedRtt} ms RTT)`,
          convergenceMs: Math.round(updatedRtt * 10),
        },
        ...prev.slice(0, 4),
      ]);
      onTriggerRuleSync?.(firewall.id);
      onEmitCliOutput?.(
        `root@${firewall.name}:~# ifconfig pfsync0\npfsync0: flags=41<UP,RUNNING> mtu 1500\n\tpfsync: syncdev: ix2 syncpeer: 172.31.254.2 maxupd: 128 defer: on\n\tgroups: carp pfsync\n\tsynced states: ${updatedStates.toLocaleString()} (0 errors, ${updatedRtt} ms RTT)`
      );
    }, 640);
    timersRef.current.push(tid);
  };

  const triggerFailover = (targetGroupId?: string) => {
    if (isFailingOver) return;
    setIsFailingOver(true);

    const atomicAll = !targetGroupId || preemptEnabled;
    const demotingToBackup = targetGroupId
      ? carpGroups.find((g) => g.id === targetGroupId)?.role === 'MASTER'
      : isNodePrimaryMaster;

    setCarpGroups((prev) =>
      prev.map((g) =>
        atomicAll || g.id === targetGroupId ? { ...g, role: 'TRANSITIONING' } : g
      )
    );

    const tid = window.setTimeout(() => {
      const utc = new Date().toISOString().slice(11, 19) + 'Z';
      const failoverMs = demotingToBackup ? 840 : 690;

      setCarpGroups((prev) =>
        prev.map((g) => {
          if (!atomicAll && g.id !== targetGroupId) return g;
          if (demotingToBackup) {
            return {
              ...g,
              role: 'BACKUP',
              advskew: 200,
              peerRole: 'MASTER',
            };
          }
          return {
            ...g,
            role: 'MASTER',
            advskew: 0,
            peerRole: 'BACKUP',
          };
        })
      );

      const nextDemote = atomicAll ? (demotingToBackup ? 128 : 0) : demoteCounter;
      setDemoteCounter(nextDemote);
      setLastPfsyncUtc(utc);
      setIsFailingOver(false);

      const scopeText = atomicAll
        ? 'All CARP groups (preempt=1)'
        : `${targetGroupId} (vhid ${carpGroups.find((g) => g.id === targetGroupId)?.vhid ?? 1})`;

      const actionLabel = demotingToBackup
        ? `Graceful Failover -> BACKUP (${scopeText})`
        : `Failback Reclaim -> MASTER (${scopeText})`;

      setEvents((prev) => [
        {
          id: `fo-${Date.now()}`,
          timestamp: utc,
          action: actionLabel,
          detail: demotingToBackup
            ? `carpdemote +128 applied · Peer promoted to MASTER in ${failoverMs} ms · ${pfsyncStates.toLocaleString()} states preserved`
            : `-carpdemote cleared · ${firewall.name} reclaimed MASTER in ${failoverMs} ms · 0 active TCP flows dropped`,
          convergenceMs: failoverMs,
        },
        ...prev.slice(0, 4),
      ]);

      onTriggerRuleSync?.(firewall.id);
      onEmitCliOutput?.(
        demotingToBackup
          ? `root@${firewall.name}:~# ifconfig -g carp carpdemote 128 && ifconfig carp0\ncarp0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tcarp: BACKUP carpdev ix0 vhid 1 advbase 1 advskew 200\n\tgroups: carp (demote count: ${nextDemote})\n\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255\n[OK] Standby peer promoted to MASTER in ${failoverMs}ms · pfsync0 states preserved`
          : `root@${firewall.name}:~# ifconfig -g carp -carpdemote 128 && ifconfig carp0\ncarp0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tcarp: MASTER carpdev ix0 vhid 1 advbase 1 advskew 0\n\tgroups: carp (demote count: ${nextDemote})\n\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255\n[OK] Primary ${firewall.name} reclaimed MASTER in ${failoverMs}ms`
      );
    }, 820);

    timersRef.current.push(tid);
  };

  const synthesizedCli = isNodePrimaryMaster
    ? `# Demote primary & trigger zero-drop CARP failover\nifconfig -g carp carpdemote 128\nsysctl net.inet.carp.preempt=${preemptEnabled ? 1 : 0}\nifconfig carp0 && ifconfig pfsync0`
    : `# Reclaim MASTER role after maintenance\nifconfig -g carp -carpdemote 128\nsysctl net.inet.carp.preempt=${preemptEnabled ? 1 : 0}\nifconfig carp0 && ifconfig pfsync0`;

  const handleCopyCli = () => {
    navigator.clipboard.writeText(synthesizedCli);
    setCopiedCmd(true);
    window.setTimeout(() => setCopiedCmd(false), 1800);
  };

  return (
    <div
      className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 space-y-4"
      data-testid="openbsd-carp-ha-panel"
    >
      {/* Header & Master/Backup Failover Trigger Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2 flex-wrap">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
            <h3 className="text-xs sm:text-sm font-bold text-slate-100">
              {isFr
                ? 'Haute Disponibilité CARP VIP & Synchronisation pfsync(4)'
                : 'OpenBSD CARP Virtual IP Sync & Master/Backup Failover Control'}
            </h3>
            <span
              className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold whitespace-nowrap ${
                isFailingOver
                  ? 'bg-amber-950/70 border-amber-600 text-amber-300'
                  : isNodePrimaryMaster
                    ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                    : 'bg-slate-900 border-slate-700 text-amber-300'
              }`}
            >
              {isFailingOver
                ? isFr
                  ? 'BASCULE EN COURS…'
                  : 'FAILING OVER…'
                : isNodePrimaryMaster
                  ? `CARP MASTER (${primaryMasterCount}/${carpGroups.length} VIPs)`
                  : 'CARP BACKUP (PEER MASTER)'}
            </span>
          </div>
          <p className="text-[11px] font-mono text-slate-400 tabular-nums">
            IP Proto 112 (CARP) · IP Proto 240 (pfsync0 VLAN 4090) · demote: {demoteCounter} · preempt:{' '}
            {preemptEnabled ? '1' : '0'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setPreemptEnabled((v) => !v)}
            className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-mono transition-colors whitespace-nowrap cursor-pointer ${
              preemptEnabled
                ? 'bg-cyan-950/50 border-cyan-700/70 text-cyan-200'
                : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
            }`}
            title="Toggle sysctl net.inet.carp.preempt atomic failover"
          >
            preempt={preemptEnabled ? '1' : '0'}
          </button>

          <button
            type="button"
            onClick={handleBulkPfsync}
            disabled={pfsyncSyncing}
            className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-medium text-cyan-300 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${pfsyncSyncing ? 'animate-spin' : ''}`} />
            <span>{isFr ? 'Resync pfsync0' : 'Resync pfsync0'}</span>
          </button>

          <button
            type="button"
            onClick={() => triggerFailover()}
            disabled={isFailingOver}
            data-testid="carp-failover-trigger-btn"
            className={`px-3 py-1.5 rounded-lg text-[11px] font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60 ${
              isNodePrimaryMaster
                ? 'bg-amber-500 hover:bg-amber-400 text-slate-950'
                : 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
            }`}
          >
            <ArrowLeftRight className="w-3.5 h-3.5" />
            <span>
              {isNodePrimaryMaster
                ? isFr
                  ? 'Basculer vers Backup'
                  : 'Trigger Failover -> Backup'
                : isFr
                  ? 'Reprendre Master'
                  : 'Reclaim Primary Master'}
            </span>
          </button>
        </div>
      </div>

      {/* pfsync0 State Table Synchronization Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs tabular-nums">
        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">pfsync0 State Mirror</div>
          <div className="text-sm font-bold text-emerald-300 mt-0.5">
            {pfsyncStates.toLocaleString()} states
          </div>
          <div className="text-[10px] text-slate-500">0 dropped · defer: on</div>
        </div>

        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">Sync Peer Link</div>
          <div className="text-sm font-bold text-cyan-300 mt-0.5">172.31.254.2</div>
          <div className="text-[10px] text-slate-500">ix2 · VLAN 4090 IPsec ESP</div>
        </div>

        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">Mirror RTT / RTO</div>
          <div className="text-sm font-bold text-slate-100 mt-0.5">{pfsyncRttMs} ms</div>
          <div className="text-[10px] text-slate-500">Failover SLA &lt; 1.2 s</div>
        </div>

        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">Last State Sync</div>
          <div className="text-sm font-bold text-slate-100 mt-0.5">{lastPfsyncUtc}</div>
          <div className="text-[10px] text-slate-500">maxupd: 128</div>
        </div>
      </div>

      {/* CARP Virtual IP (VHID) Synchronization Widgets */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {carpGroups.map((grp) => {
          const isMaster = grp.role === 'MASTER';
          const isTrans = grp.role === 'TRANSITIONING';
          return (
            <div
              key={grp.id}
              className={`p-3 rounded-lg border space-y-2 transition-colors ${
                isTrans
                  ? 'bg-amber-950/25 border-amber-600/70'
                  : isMaster
                    ? 'bg-slate-900/90 border-emerald-800/70'
                    : 'bg-slate-900/70 border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="font-mono text-xs font-bold text-slate-100 flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{grp.iface}</span>
                  <span className="text-[10px] text-slate-400 font-normal">vhid {grp.vhid}</span>
                </div>
                <span
                  className={`text-[10px] font-mono font-bold ${
                    isTrans
                      ? 'text-amber-300'
                      : isMaster
                        ? 'text-emerald-400'
                        : 'text-amber-300'
                  }`}
                >
                  {isTrans ? 'SWITCHING…' : grp.role}
                </span>
              </div>

              <div className="space-y-0.5 font-mono text-[11px] tabular-nums">
                <div className="text-cyan-300 font-semibold">{grp.vip}</div>
                <div className="text-slate-400 text-[10px]">
                  {grp.zone} · dev {grp.carpdev}
                </div>
                <div className="text-slate-500 text-[10px]">
                  advbase {grp.advbase} · advskew {grp.advskew} · {grp.authAlg}
                </div>
                <div className="text-slate-400 text-[10px] pt-1 border-t border-slate-800/80 flex items-center justify-between">
                  <span className="truncate">Peer: {grp.peerRole}</span>
                  <button
                    type="button"
                    disabled={isFailingOver}
                    onClick={() => triggerFailover(grp.id)}
                    className="text-cyan-300 hover:text-cyan-200 underline cursor-pointer disabled:opacity-50 shrink-0 ml-1"
                  >
                    {isMaster ? 'Demote' : 'Promote'}
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Compact Audit Log + Synthesized OpenBSD CLI Control Snippet */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 pt-1">
        <div className="xl:col-span-7 bg-slate-900/70 border border-slate-800 rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span className="font-semibold text-slate-200 inline-flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-emerald-400" />
              {isFr ? 'Journal des bascules CARP / pfsync' : 'CARP / pfsync Failover Audit Log'}
            </span>
            <span>{events.length} events</span>
          </div>
          <div className="space-y-1.5 max-h-28 overflow-y-auto pr-1">
            {events.map((ev) => (
              <div
                key={ev.id}
                className="text-[11px] font-mono bg-slate-950 border border-slate-800/80 rounded px-2.5 py-1.5 flex items-start justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="text-slate-200 font-semibold truncate">{ev.action}</div>
                  <div className="text-[10px] text-slate-400 leading-snug">{ev.detail}</div>
                </div>
                <span className="text-[10px] text-emerald-400 tabular-nums shrink-0">
                  {ev.timestamp}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="xl:col-span-5 bg-slate-900/70 border border-slate-800 rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-200 font-semibold inline-flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              OpenBSD CARP CLI
            </span>
            <button
              type="button"
              onClick={handleCopyCli}
              className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
            >
              {copiedCmd ? (
                <Check className="w-3 h-3 text-emerald-400" />
              ) : (
                <Copy className="w-3 h-3" />
              )}
              <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
          <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-cyan-300 overflow-x-auto leading-relaxed">
            {synthesizedCli}
          </pre>
        </div>
      </div>
    </div>
  );
};
