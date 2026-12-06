import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  BellOff,
  Check,
  CheckCircle2,
  Copy,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
  Zap,
} from 'lucide-react';
import {
  HaSubsystemId,
  OpenStackHaSnapshot,
  openstackHaAlertService,
} from '../services/openstackHaAlertService';

type AlertLogFilter = 'ALL' | 'UNACKED' | 'RESOLVED';

function playAlertTone(severity: 'CRITICAL' | 'WARNING') {
  if (typeof window === 'undefined') return;
  const AudioCtx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) return;
  try {
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = severity === 'CRITICAL' ? 'sawtooth' : 'triangle';
    osc.frequency.setValueAtTime(severity === 'CRITICAL' ? 740 : 520, ctx.currentTime);
    gain.gain.setValueAtTime(0.05, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.22);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.24);
  } catch {
    // Ignore audio context autoplay restrictions
  }
}

export const OpenStackHighAvailabilityAlerting: React.FC = () => {
  const [snapshot, setSnapshot] = useState<OpenStackHaSnapshot>(() =>
    openstackHaAlertService.getSnapshot()
  );
  const [isMonitoring, setIsMonitoring] = useState<boolean>(true);
  const [audioEnabled, setAudioEnabled] = useState<boolean>(false);
  const [alertFilter, setAlertFilter] = useState<AlertLogFilter>('ALL');
  const [copiedAlertId, setCopiedAlertId] = useState<string | null>(null);
  const prevTopAlertIdRef = useRef<string | null>(null);

  useEffect(() => {
    return openstackHaAlertService.subscribe((next) => {
      setSnapshot(next);
      const newest = next.alerts[0];
      if (
        newest &&
        newest.id !== prevTopAlertIdRef.current &&
        newest.severity !== 'RESOLVED'
      ) {
        prevTopAlertIdRef.current = newest.id;
        if (audioEnabled) {
          playAlertTone(newest.severity);
        }
      }
    });
  }, [audioEnabled]);

  useEffect(() => {
    if (!isMonitoring) return;
    const timer = window.setInterval(() => {
      openstackHaAlertService.heartbeatTick();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [isMonitoring]);

  const activeBanners = useMemo(
    () =>
      snapshot.alerts.filter(
        (a) => !a.dismissedBanner && (a.severity === 'CRITICAL' || a.severity === 'WARNING')
      ),
    [snapshot.alerts]
  );

  const unackedCount = useMemo(
    () => snapshot.alerts.filter((a) => !a.acknowledged && a.severity !== 'RESOLVED').length,
    [snapshot.alerts]
  );

  const healthyCount = useMemo(
    () => snapshot.subsystems.filter((s) => s.status === 'HEALTHY').length,
    [snapshot.subsystems]
  );

  const filteredAlerts = useMemo(() => {
    if (alertFilter === 'UNACKED') {
      return snapshot.alerts.filter((a) => !a.acknowledged && a.severity !== 'RESOLVED');
    }
    if (alertFilter === 'RESOLVED') {
      return snapshot.alerts.filter((a) => a.severity === 'RESOLVED' || a.acknowledged);
    }
    return snapshot.alerts;
  }, [snapshot.alerts, alertFilter]);

  const handleCopyCli = (alertId: string, cli: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(cli);
    }
    setCopiedAlertId(alertId);
    window.setTimeout(() => setCopiedAlertId((curr) => (curr === alertId ? null : curr)), 1800);
  };

  const triggerFaultForSubsystem = (id: HaSubsystemId) => {
    if (id === 'mariadb_galera') openstackHaAlertService.injectFault('galera_quorum_loss');
    else if (id === 'rabbitmq_quorum') openstackHaAlertService.injectFault('rabbitmq_split_brain');
    else if (id === 'pacemaker_vip') openstackHaAlertService.injectFault('pacemaker_node_loss');
    else openstackHaAlertService.injectFault('ovn_raft_degraded');
  };

  return (
    <section
      aria-label="OpenStack High Availability Alerting"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Floating Immediate Notification Toast Stack (Visible Regardless of Dashboard Scroll) */}
      {activeBanners.length > 0 && (
        <div
          role="status"
          aria-live="assertive"
          className="fixed top-16 right-4 z-50 w-[min(26rem,calc(100vw-2rem))] space-y-2 pointer-events-auto"
        >
          {activeBanners.slice(0, 2).map((toast) => {
            const isCritical = toast.severity === 'CRITICAL';
            return (
              <div
                key={`toast-${toast.id}`}
                className={`rounded-lg border px-3.5 py-2.5 shadow-xl backdrop-blur-sm text-xs ${
                  isCritical
                    ? 'bg-slate-950/95 border-rose-500/80 text-rose-100'
                    : 'bg-slate-950/95 border-amber-500/80 text-amber-100'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2 min-w-0">
                    {isCritical ? (
                      <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    )}
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-mono text-[10.5px] font-bold flex items-center gap-1.5">
                        <span className={isCritical ? 'text-rose-300' : 'text-amber-300'}>
                          OPENSTACK HA {toast.severity}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="tabular-nums text-slate-400">{toast.triggeredAtZ}</span>
                      </div>
                      <div className="font-semibold text-slate-50 truncate">{toast.title}</div>
                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() =>
                            openstackHaAlertService.remediateSubsystem(toast.subsystemId)
                          }
                          className={`px-2 py-0.5 rounded font-semibold text-[11px] cursor-pointer whitespace-nowrap ${
                            isCritical
                              ? 'bg-rose-400 hover:bg-rose-300 text-slate-950'
                              : 'bg-amber-400 hover:bg-amber-300 text-slate-950'
                          }`}
                        >
                          Execute HA Recovery
                        </button>
                        <button
                          type="button"
                          onClick={() => openstackHaAlertService.dismissBanner(toast.id)}
                          className="text-[11px] font-mono text-slate-400 hover:text-slate-200 cursor-pointer"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    aria-label={`Close alert toast ${toast.id}`}
                    onClick={() => openstackHaAlertService.dismissBanner(toast.id)}
                    className="p-1 rounded text-slate-400 hover:text-slate-100 cursor-pointer shrink-0"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Immediate Inline Notification Stack (Fires Instantly When Redundancy Drops) */}
      {activeBanners.length > 0 && (
        <div role="alert" aria-live="assertive" className="space-y-2.5">
          {activeBanners.map((alert) => {
            const isCritical = alert.severity === 'CRITICAL';
            return (
              <div
                key={alert.id}
                className={`rounded-lg border px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs ${
                  isCritical
                    ? 'bg-rose-950/35 border-rose-700/70 text-rose-100'
                    : 'bg-amber-950/30 border-amber-700/70 text-amber-100'
                }`}
              >
                <div className="flex items-start gap-2.5">
                  {isCritical ? (
                    <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span
                        className={
                          isCritical
                            ? 'text-rose-300 font-bold'
                            : 'text-amber-300 font-bold'
                        }
                      >
                        IMMEDIATE HA ALERT · {alert.severity}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{alert.triggeredAtZ}</span>
                      <span aria-hidden="true">·</span>
                      <span>{alert.id}</span>
                    </div>
                    <div className="font-semibold text-sm text-slate-50">{alert.title}</div>
                    <p className="text-xs opacity-90 leading-relaxed">{alert.detail}</p>
                    <div className="text-[11px] font-mono opacity-80">
                      Impacted APIs: {alert.impactedApis.join(' · ')}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => openstackHaAlertService.remediateSubsystem(alert.subsystemId)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap ${
                      isCritical
                        ? 'bg-rose-400 hover:bg-rose-300 text-slate-950'
                        : 'bg-amber-400 hover:bg-amber-300 text-slate-950'
                    }`}
                  >
                    <Wrench className="w-3.5 h-3.5" />
                    <span>Execute HA Recovery</span>
                  </button>
                  {!alert.acknowledged && (
                    <button
                      type="button"
                      onClick={() => openstackHaAlertService.acknowledgeAlert(alert.id)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-700 text-slate-100 font-mono text-[11px] transition-colors cursor-pointer whitespace-nowrap"
                    >
                      Acknowledge
                    </button>
                  )}
                  <button
                    type="button"
                    aria-label={`Dismiss notification ${alert.id}`}
                    onClick={() => openstackHaAlertService.dismissBanner(alert.id)}
                    className="p-1.5 rounded-lg bg-slate-950/60 hover:bg-slate-900 border border-slate-700/80 text-slate-300 transition-colors cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                snapshot.overallState === 'HA_NOMINAL'
                  ? 'text-emerald-300 font-semibold'
                  : snapshot.overallState === 'HA_DEGRADED'
                  ? 'text-amber-300 font-semibold'
                  : 'text-rose-300 font-semibold'
              }
            >
              {snapshot.overallState === 'HA_NOMINAL'
                ? 'HA Quorum Nominal (3-Node Control Plane)'
                : snapshot.overallState === 'HA_DEGRADED'
                ? 'Controller Redundancy Degraded'
                : 'CRITICAL — Quorum Loss Detected'}
            </span>
            <span aria-hidden="true">·</span>
            <span>MariaDB Galera · RabbitMQ · Pacemaker VIP · OVN Raft</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Last Probe {snapshot.lastEvaluatedZ}</span>
          </div>

          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            {snapshot.overallState === 'HA_NOMINAL' ? (
              <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
            )}
            <span>OpenStack High Availability Alerting Service</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Real-time quorum watcher for multi-controller OpenStack clusters. Fires immediate
            operator notifications when MariaDB Galera loses primary quorum, RabbitMQ partitions,
            Pacemaker fences a controller VIP, or OVN Raft consensus degrades.
          </p>
        </div>

        {/* Service Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsMonitoring((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isMonitoring ? (
              <>
                <Pause className="w-3.5 h-3.5 text-amber-400" />
                <span>Pause Watcher</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-400" />
                <span>Resume Watcher</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => setAudioEnabled((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-mono transition-colors cursor-pointer whitespace-nowrap ${
              audioEnabled
                ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300'
            }`}
          >
            {audioEnabled ? (
              <>
                <Bell className="w-3.5 h-3.5 text-cyan-300" />
                <span>Audio Chime On</span>
              </>
            ) : (
              <>
                <BellOff className="w-3.5 h-3.5 text-slate-400" />
                <span>Audio Muted</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => openstackHaAlertService.injectFault('galera_quorum_loss')}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-rose-950/50 border border-slate-700 hover:border-rose-600/60 text-xs font-mono text-rose-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Test Galera Quorum Loss</span>
          </button>

          <button
            type="button"
            onClick={() => openstackHaAlertService.injectFault('rabbitmq_split_brain')}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-amber-950/50 border border-slate-700 hover:border-amber-600/60 text-xs font-mono text-amber-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Test RabbitMQ Partition</span>
          </button>

          {healthyCount < snapshot.subsystems.length && (
            <button
              type="button"
              onClick={() => openstackHaAlertService.remediateAll()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Restore Full HA Quorum</span>
            </button>
          )}
        </div>
      </div>

      {/* 4-Column Hairline KPI Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950/50 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 font-mono">
        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Quorum Subsystems Healthy</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              healthyCount === snapshot.subsystems.length
                ? 'text-emerald-300'
                : 'text-rose-300'
            }`}
          >
            {healthyCount} / {snapshot.subsystems.length}
          </div>
          <div className="text-[11px] text-slate-500">N+1 controller redundancy target</div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Unacknowledged Alerts</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              unackedCount > 0 ? 'text-rose-300' : 'text-slate-100'
            }`}
          >
            {unackedCount}
          </div>
          <div className="text-[11px] text-slate-500">Immediate banner &amp; audit dispatch</div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Galera Primary Quorum</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              snapshot.subsystems[0]?.status === 'HEALTHY'
                ? 'text-emerald-300'
                : 'text-rose-300'
            }`}
          >
            {snapshot.subsystems[0]?.nodesOnline}/{snapshot.subsystems[0]?.nodesTotal} Nodes
          </div>
          <div className="text-[11px] text-slate-500">Minimum quorum: 2/3 controllers</div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">RabbitMQ Broker Health</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              snapshot.subsystems[1]?.status === 'HEALTHY'
                ? 'text-cyan-300'
                : 'text-amber-300'
            }`}
          >
            {snapshot.subsystems[1]?.status === 'HEALTHY' ? 'Synced (3/3)' : 'Partitioned'}
          </div>
          <div className="text-[11px] text-slate-500">Nova · Neutron · Cinder RPC bus</div>
        </div>
      </div>

      {/* Main Grid: Control-Plane Redundancy Table + Dispatch Alert Log */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 7 Cols: Subsystem Quorum Matrix */}
        <div className="xl:col-span-7 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              Controller Redundancy &amp; Consensus Watchers
            </h3>
            <span className="text-[11px] font-mono text-slate-400">
              3-Node HA Plane (ctrl-01 · ctrl-02 · ctrl-03)
            </span>
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/60">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <tr>
                  <th className="py-2.5 px-3">Subsystem</th>
                  <th className="py-2.5 px-3">Quorum</th>
                  <th className="py-2.5 px-3">Primary / Metric</th>
                  <th className="py-2.5 px-3">State</th>
                  <th className="py-2.5 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {snapshot.subsystems.map((sub) => {
                  const statusColor =
                    sub.status === 'HEALTHY'
                      ? 'text-emerald-300'
                      : sub.status === 'DEGRADED'
                      ? 'text-amber-300'
                      : 'text-rose-300';

                  return (
                    <tr key={sub.id} className="hover:bg-slate-900/50">
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-slate-100">{sub.name}</div>
                        <div className="text-[11px] text-slate-500">{sub.clusterRole}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums">
                        <div
                          className={`font-bold ${
                            sub.nodesOnline < sub.quorumMinimum
                              ? 'text-rose-300'
                              : sub.nodesOnline < sub.nodesTotal
                              ? 'text-amber-300'
                              : 'text-emerald-300'
                          }`}
                        >
                          {sub.nodesOnline} / {sub.nodesTotal}
                        </div>
                        <div className="text-[10.5px] text-slate-500">
                          min {sub.quorumMinimum}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px]">
                        <div className="text-slate-200">{sub.leaderNode}</div>
                        <div className="text-slate-400">{sub.replicationMetricValue}</div>
                      </td>
                      <td className={`py-2.5 px-3 font-mono font-semibold text-[11px] ${statusColor}`}>
                        <div className="inline-flex items-center gap-1">
                          {sub.status === 'HEALTHY' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>{sub.status}</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        {sub.status === 'HEALTHY' ? (
                          <button
                            type="button"
                            onClick={() => triggerFaultForSubsystem(sub.id)}
                            className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 hover:text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
                          >
                            Inject Fault
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => openstackHaAlertService.remediateSubsystem(sub.id)}
                            className="px-2 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/50 text-[11px] font-mono font-semibold text-emerald-200 transition-colors cursor-pointer whitespace-nowrap"
                          >
                            Recover
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right 5 Cols: Real-Time HA Alert Dispatch Feed */}
        <div className="xl:col-span-5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              HA Alert Dispatch Log (UTC / Zulu)
            </h3>

            <div
              role="group"
              aria-label="Filter OpenStack HA alert log"
              className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
            >
              {(
                [
                  { id: 'ALL', label: `All (${snapshot.alerts.length})` },
                  { id: 'UNACKED', label: `Active (${unackedCount})` },
                  { id: 'RESOLVED', label: 'Resolved' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setAlertFilter(tab.id)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    alertFilter === tab.id
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="border border-slate-800 rounded-lg bg-slate-950/60 divide-y divide-slate-800/80 max-h-[275px] overflow-y-auto">
            {filteredAlerts.length === 0 ? (
              <div className="py-10 px-4 text-center space-y-2">
                <div className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-300 font-semibold">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span>Zero Controller Redundancy Alerts</span>
                </div>
                <p className="text-xs text-slate-400 max-w-xs mx-auto">
                  All OpenStack HA consensus monitors are synced. Use a fault button above to verify
                  immediate quorum-loss notification dispatch.
                </p>
              </div>
            ) : (
              filteredAlerts.map((alert) => {
                const sevClass =
                  alert.severity === 'CRITICAL'
                    ? 'text-rose-300'
                    : alert.severity === 'WARNING'
                    ? 'text-amber-300'
                    : 'text-emerald-300';

                return (
                  <div key={alert.id} className="p-3 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <div className="flex items-center gap-1.5">
                        <span className={`font-bold ${sevClass}`}>{alert.severity}</span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-slate-400 tabular-nums">{alert.triggeredAtZ}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCopyCli(alert.id, alert.remediationCli)}
                        className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer"
                      >
                        {copiedAlertId === alert.id ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-400" />
                            <span className="text-emerald-300">CLI Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>Copy CLI</span>
                          </>
                        )}
                      </button>
                    </div>
                    <div className="font-semibold text-slate-100">{alert.title}</div>
                    <p className="text-[11.5px] text-slate-400 leading-relaxed">{alert.detail}</p>
                    <code className="block px-2 py-1 rounded bg-slate-900 border border-slate-800 text-[10.5px] font-mono text-slate-300 break-all">
                      {alert.remediationCli}
                    </code>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
