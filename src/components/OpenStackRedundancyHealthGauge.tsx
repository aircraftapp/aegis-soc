import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Gauge,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from 'recharts';
import {
  OpenStackHaSnapshot,
  openstackHaAlertService,
} from '../services/openstackHaAlertService';

interface GaugeSpec {
  id: string;
  label: string;
  subtitle: string;
  scorePct: number;
  quorumText: string;
  statusText: string;
  metricDetail: string;
  tone: 'emerald' | 'amber' | 'rose';
}

function getToneHex(tone: GaugeSpec['tone']): string {
  if (tone === 'rose') return '#f43f5e';
  if (tone === 'amber') return '#f59e0b';
  return '#10b981';
}

function getToneTextClass(tone: GaugeSpec['tone']): string {
  if (tone === 'rose') return 'text-rose-300';
  if (tone === 'amber') return 'text-amber-300';
  return 'text-emerald-300';
}

export const OpenStackRedundancyHealthGauge: React.FC = () => {
  const [haSnapshot, setHaSnapshot] = useState<OpenStackHaSnapshot>(() =>
    openstackHaAlertService.getSnapshot()
  );

  useEffect(() => {
    return openstackHaAlertService.subscribe(setHaSnapshot);
  }, []);

  const galera = haSnapshot.subsystems.find((s) => s.id === 'mariadb_galera');
  const rabbitmq = haSnapshot.subsystems.find((s) => s.id === 'rabbitmq_quorum');

  const galeraPct = galera
    ? galera.status === 'QUORUM_LOST'
      ? Math.round((galera.nodesOnline / galera.nodesTotal) * 100)
      : galera.status === 'DEGRADED'
      ? 67
      : 100
    : 100;

  const rabbitmqPct = rabbitmq
    ? rabbitmq.status === 'QUORUM_LOST'
      ? 25
      : rabbitmq.status === 'DEGRADED'
      ? 62
      : 100
    : 100;

  const compositePct = Math.round((galeraPct + rabbitmqPct) / 2);

  const compositeTone: GaugeSpec['tone'] =
    galera?.status === 'QUORUM_LOST' || rabbitmq?.status === 'QUORUM_LOST' || compositePct < 55
      ? 'rose'
      : galera?.status === 'DEGRADED' || rabbitmq?.status === 'DEGRADED' || compositePct < 90
      ? 'amber'
      : 'emerald';

  const gauges: GaugeSpec[] = [
    {
      id: 'composite',
      label: 'Controller Redundancy Health',
      subtitle: 'Composite Galera + RabbitMQ Quorum',
      scorePct: compositePct,
      quorumText:
        compositeTone === 'emerald'
          ? 'N+1 HA Nominal'
          : compositeTone === 'amber'
          ? 'N+0 Margin Risk'
          : 'Quorum Critical',
      statusText:
        compositeTone === 'emerald'
          ? 'STABLE'
          : compositeTone === 'amber'
          ? 'DEGRADED'
          : 'CRITICAL',
      metricDetail: `Evaluated ${haSnapshot.lastEvaluatedZ} · 3-node triad`,
      tone: compositeTone,
    },
    {
      id: 'galera',
      label: 'MariaDB Galera Quorum',
      subtitle: galera?.leaderNode ?? 'ctrl-01 (Primary)',
      scorePct: galeraPct,
      quorumText: `${galera?.nodesOnline ?? 3}/${galera?.nodesTotal ?? 3} Nodes Online`,
      statusText: galera?.status ?? 'HEALTHY',
      metricDetail: galera?.replicationMetricValue ?? '0.002 (Synced)',
      tone:
        galera?.status === 'QUORUM_LOST'
          ? 'rose'
          : galera?.status === 'DEGRADED'
          ? 'amber'
          : 'emerald',
    },
    {
      id: 'rabbitmq',
      label: 'RabbitMQ Cluster Stability',
      subtitle: rabbitmq?.leaderNode ?? 'rabbit@ctrl-02',
      scorePct: rabbitmqPct,
      quorumText: `${rabbitmq?.nodesOnline ?? 3}/${rabbitmq?.nodesTotal ?? 3} Brokers Synced`,
      statusText: rabbitmq?.status ?? 'HEALTHY',
      metricDetail: rabbitmq?.replicationMetricValue ?? '0 partitions · 14 msgs',
      tone:
        rabbitmq?.status === 'QUORUM_LOST'
          ? 'rose'
          : rabbitmq?.status === 'DEGRADED'
          ? 'amber'
          : 'emerald',
    },
  ];

  const hasDegradation = compositeTone !== 'emerald';

  return (
    <div className="p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={`font-semibold ${getToneTextClass(compositeTone)}`}>
              {compositeTone === 'emerald'
                ? 'Control-Plane Quorum Verified'
                : compositeTone === 'amber'
                ? 'Redundancy Degraded — Action Required'
                : 'CRITICAL — Controller Quorum Lost'}
            </span>
            <span aria-hidden="true">·</span>
            <span>MariaDB Galera (wsrep)</span>
            <span aria-hidden="true">·</span>
            <span>RabbitMQ Quorum Queues</span>
          </div>
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Gauge className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Redundancy Health Gauge — MariaDB Galera &amp; RabbitMQ Quorum</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => openstackHaAlertService.injectFault('galera_quorum_loss')}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-rose-950/50 border border-slate-700 hover:border-rose-600/60 text-[11px] font-mono text-rose-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3" />
            <span>Test Galera Drop</span>
          </button>
          <button
            type="button"
            onClick={() => openstackHaAlertService.injectFault('rabbitmq_split_brain')}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-amber-950/50 border border-slate-700 hover:border-amber-600/60 text-[11px] font-mono text-amber-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3" />
            <span>Test RabbitMQ Split</span>
          </button>
          {hasDegradation && (
            <button
              type="button"
              onClick={() => openstackHaAlertService.remediateAll()}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold text-[11px] transition-colors cursor-pointer whitespace-nowrap"
            >
              <Wrench className="w-3 h-3" />
              <span>Restore Quorum</span>
            </button>
          )}
        </div>
      </div>

      {/* 3 Semi-Circular Recharts Gauges */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {gauges.map((g) => {
          const fillHex = getToneHex(g.tone);
          const data = [
            { name: 'Healthy Quorum', value: g.scorePct },
            { name: 'Redundancy Deficit', value: Math.max(0, 100 - g.scorePct) },
          ];
          const IconComp =
            g.id === 'galera'
              ? Database
              : g.id === 'rabbitmq'
              ? MessageSquare
              : g.tone === 'emerald'
              ? ShieldCheck
              : ShieldAlert;

          return (
            <div
              key={g.id}
              className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800/90 flex flex-col justify-between gap-2"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-100 flex items-center gap-1.5">
                    <IconComp className={`w-3.5 h-3.5 shrink-0 ${getToneTextClass(g.tone)}`} />
                    <span className="truncate">{g.label}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                    {g.subtitle}
                  </div>
                </div>
                <span
                  className={`text-[10.5px] font-mono font-bold shrink-0 inline-flex items-center gap-1 ${getToneTextClass(
                    g.tone
                  )}`}
                >
                  {g.tone === 'emerald' ? (
                    <CheckCircle2 className="w-3 h-3 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3 h-3 shrink-0" />
                  )}
                  <span>{g.statusText}</span>
                </span>
              </div>

              {/* Semi-Circular Recharts Pie Gauge */}
              <div className="relative h-[120px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={data}
                      dataKey="value"
                      cx="50%"
                      cy="84%"
                      startAngle={180}
                      endAngle={0}
                      innerRadius="66%"
                      outerRadius="96%"
                      paddingAngle={1}
                      stroke="none"
                      isAnimationActive={true}
                    >
                      <Cell fill={fillHex} />
                      <Cell fill="#1e293b" />
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        fontSize: '11px',
                      }}
                      formatter={(val) => [`${Number(val ?? 0)}%`, g.label]}
                    />
                  </PieChart>
                </ResponsiveContainer>

                <div className="absolute inset-x-0 bottom-2 text-center pointer-events-none font-mono">
                  <div className={`text-xl font-bold tabular-nums leading-none ${getToneTextClass(g.tone)}`}>
                    {g.scorePct}%
                  </div>
                  <div className="text-[10.5px] text-slate-400 mt-1 tabular-nums">
                    {g.quorumText}
                  </div>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 truncate">
                {g.metricDetail}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
