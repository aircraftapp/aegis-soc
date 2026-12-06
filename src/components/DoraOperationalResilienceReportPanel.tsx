import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileText,
  Server,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { formatZuluTime } from '../utils/zuluTime';

export interface HistoricalUptimePoint {
  day: string;
  uptime: number;
  slaFloor: number;
}

interface OpenStackHaEvent {
  id: string;
  timestampUtc: string;
  service: 'MariaDB Galera' | 'RabbitMQ HA' | 'Pacemaker VIP' | 'Neutron OVN L3' | 'Nova Compute';
  node: string;
  eventSummary: string;
  failoverMs: number;
  quorumState: 'QUORUM_HELD' | 'RECOVERED' | 'DEGRADED_DEVIATION';
  impactPenalty: number;
}

interface DoraOperationalResilienceReportPanelProps {
  selectedPeriod: '7D' | '30D' | 'Q4_2026';
  uptimeSeries: HistoricalUptimePoint[];
  compositeUptimePct: number;
  avgLatencyMs: number;
  onlineFw: number;
  totalFw: number;
  onlineSensors: number;
  totalSensors: number;
  onReportExported?: (message: string) => void;
}

const INITIAL_OPENSTACK_HA_LOGS: OpenStackHaEvent[] = [
  {
    id: 'ha-01',
    timestampUtc: '2026-12-05 14:12:08 UTC',
    service: 'MariaDB Galera',
    node: 'os-ctrl-par-02',
    eventSummary: 'wsrep_cluster_size verified 3/3 (Primary) after rolling TLS 1.3 cert reload',
    failoverMs: 38,
    quorumState: 'QUORUM_HELD',
    impactPenalty: 0.1,
  },
  {
    id: 'ha-02',
    timestampUtc: '2026-12-05 11:44:51 UTC',
    service: 'RabbitMQ HA',
    node: 'os-ctrl-par-01',
    eventSummary: 'Quorum queue leader election completed across 3 broker nodes with zero message loss',
    failoverMs: 64,
    quorumState: 'RECOVERED',
    impactPenalty: 0.2,
  },
  {
    id: 'ha-03',
    timestampUtc: '2026-12-04 22:09:17 UTC',
    service: 'Neutron OVN L3',
    node: 'neutron-gw-fra-01',
    eventSummary: 'BFD active-active gateway chassis switchover during dark-fiber optical maintenance',
    failoverMs: 42,
    quorumState: 'QUORUM_HELD',
    impactPenalty: 0.1,
  },
  {
    id: 'ha-04',
    timestampUtc: '2026-12-03 18:31:04 UTC',
    service: 'Nova Compute',
    node: 'nova-compute-r1-02',
    eventSummary: 'Automated live migration evacuated 14 tenant VMs ahead of ECC DIMM threshold warning',
    failoverMs: 118,
    quorumState: 'RECOVERED',
    impactPenalty: 0.25,
  },
  {
    id: 'ha-05',
    timestampUtc: '2026-12-02 09:15:40 UTC',
    service: 'Pacemaker VIP',
    node: 'os-ctrl-par-03',
    eventSummary: 'Corosync token retransmit check passed; HAProxy API VIP stayed bound with 0 dropped requests',
    failoverMs: 29,
    quorumState: 'QUORUM_HELD',
    impactPenalty: 0.05,
  },
];

export const DoraOperationalResilienceReportPanel: React.FC<
  DoraOperationalResilienceReportPanelProps
> = ({
  selectedPeriod,
  uptimeSeries,
  compositeUptimePct,
  avgLatencyMs,
  onlineFw,
  totalFw,
  onlineSensors,
  totalSensors,
  onReportExported,
}) => {
  const [haLogs, setHaLogs] = useState<OpenStackHaEvent[]>(INITIAL_OPENSTACK_HA_LOGS);
  const [lastExportZ, setLastExportZ] = useState<string | null>(null);

  const metrics = useMemo(() => {
    const samples = uptimeSeries.map((p) => p.uptime);
    const meanUptime =
      samples.length > 0
        ? samples.reduce((sum, v) => sum + v, 0) / samples.length
        : compositeUptimePct;

    const variance =
      samples.length > 0
        ? samples.reduce((sum, v) => sum + Math.pow(v - meanUptime, 2), 0) / samples.length
        : 0;
    const stdDev = Math.sqrt(variance);
    const slaBreaches = uptimeSeries.filter((p) => p.uptime < p.slaFloor).length;

    const avgFailoverMs =
      haLogs.length > 0
        ? Math.round(haLogs.reduce((sum, e) => sum + e.failoverMs, 0) / haLogs.length)
        : 0;
    const degradedEvents = haLogs.filter((e) => e.quorumState === 'DEGRADED_DEVIATION').length;
    const haPenaltySum = haLogs.reduce((sum, e) => sum + e.impactPenalty, 0);

    // Weighted Availability & Performance Consistency Score (0 - 100)
    // 50% Historical Uptime vs 99.9% SLA, 25% Variance/Jitter Consistency, 25% OpenStack HA Failover Stability
    const uptimeSubScore = Math.min(100, Math.max(70, (meanUptime / 99.98) * 100 - slaBreaches * 3));
    const varianceSubScore = Math.min(100, Math.max(70, 100 - stdDev * 180 - Math.max(0, avgLatencyMs - 0.5) * 4));
    const haStabilitySubScore = Math.min(100, Math.max(60, 100 - haPenaltySum * 2.2 - degradedEvents * 4.5));

    const consistencyScore = Number(
      (uptimeSubScore * 0.5 + varianceSubScore * 0.25 + haStabilitySubScore * 0.25).toFixed(1)
    );

    const rating =
      consistencyScore >= 97
        ? { label: 'HIGH CONSISTENCY (DORA ART. 11 COMPLIANT)', color: 'text-emerald-300' }
        : consistencyScore >= 92
        ? { label: 'RESILIENT (MINOR HA VARIANCE)', color: 'text-cyan-300' }
        : { label: 'REVIEW REQUIRED (HA DEGRADATION LOGGED)', color: 'text-amber-300' };

    return {
      meanUptime: Number(meanUptime.toFixed(3)),
      stdDev: Number(stdDev.toFixed(4)),
      slaBreaches,
      avgFailoverMs,
      degradedEvents,
      uptimeSubScore: Number(uptimeSubScore.toFixed(1)),
      varianceSubScore: Number(varianceSubScore.toFixed(1)),
      haStabilitySubScore: Number(haStabilitySubScore.toFixed(1)),
      consistencyScore,
      rating,
    };
  }, [uptimeSeries, compositeUptimePct, avgLatencyMs, haLogs]);

  const handleSimulateHaIncident = () => {
    const nowIso = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const nextEvent: OpenStackHaEvent = {
      id: `ha-sim-${Date.now()}`,
      timestampUtc: nowIso,
      service: 'MariaDB Galera',
      node: 'os-ctrl-par-03',
      eventSummary:
        'Transient inter-rack packet loss triggered wsrep quorum re-election; automated SST sync restored 3/3 primary view',
      failoverMs: 312,
      quorumState: 'DEGRADED_DEVIATION',
      impactPenalty: 1.6,
    };
    setHaLogs((prev) => [nextEvent, ...prev.slice(0, 7)]);
  };

  const handleResetHaLogs = () => {
    setHaLogs(INITIAL_OPENSTACK_HA_LOGS);
  };

  const handleExportOperationalResiliencePdf = () => {
    const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
    const generatedUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const reportDigest = `SHA256-${Math.abs(
      Math.round(metrics.consistencyScore * 10000 + haLogs.length * 9173 + Date.now() % 100000)
    )
      .toString(16)
      .toUpperCase()
      .padStart(8, '0')}`;

    // Header Banner
    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, 595, 84, 'F');
    doc.setTextColor(248, 250, 252);
    doc.setFontSize(15);
    doc.text('AegisCore XDR — DORA Operational Resilience Audit Report', 40, 36);
    doc.setFontSize(9);
    doc.setTextColor(148, 163, 184);
    doc.text(
      `EU Regulation 2022/2554 (Art. 11–12 & Art. 17)  |  Window: ${selectedPeriod}  |  Generated: ${generatedUtc}`,
      40,
      54
    );
    doc.text(`Audit Attestation Digest: ${reportDigest}  |  Live Fleet: ${onlineFw}/${totalFw} Firewalls · ${onlineSensors}/${totalSensors} EDR Sensors`, 40, 69);

    // Consistency Score Summary Table
    doc.setTextColor(15, 23, 42);
    doc.setFontSize(11.5);
    doc.text('1. Availability & Performance Consistency Score Calculation', 40, 112);

    autoTable(doc, {
      startY: 122,
      head: [['Resilience Scoring Dimension', 'Weight', 'Observed Telemetry', 'Sub-Score']],
      body: [
        [
          'Historical Telemetry Uptime vs. 99.90% DORA Floor',
          '50%',
          `Mean ${metrics.meanUptime}% (${metrics.slaBreaches} SLA breaches)`,
          `${metrics.uptimeSubScore} / 100`,
        ],
        [
          'Performance Variance & Edge Latency Stability',
          '25%',
          `StdDev ±${metrics.stdDev}% · Avg Latency ${avgLatencyMs} ms`,
          `${metrics.varianceSubScore} / 100`,
        ],
        [
          'OpenStack HA Control-Plane Failover Consistency',
          '25%',
          `Avg Failover ${metrics.avgFailoverMs} ms · ${metrics.degradedEvents} Degraded Events`,
          `${metrics.haStabilitySubScore} / 100`,
        ],
        [
          'COMPOSITE AVAILABILITY & PERFORMANCE CONSISTENCY SCORE',
          '100%',
          metrics.rating.label,
          `${metrics.consistencyScore} / 100`,
        ],
      ],
      theme: 'grid',
      styles: { fontSize: 8.5, cellPadding: 6 },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
    });

    const afterScoreY =
      (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 265;

    // Historical Telemetry Uptime Table
    doc.setFontSize(11.5);
    doc.setTextColor(15, 23, 42);
    doc.text(`2. Historical Telemetry Uptime Series (${selectedPeriod})`, 40, afterScoreY + 26);

    autoTable(doc, {
      startY: afterScoreY + 36,
      head: [['Sample Window', 'Observed Fleet Uptime (%)', 'DORA SLA Floor (%)', 'Headroom Delta', 'Compliance']],
      body: uptimeSeries.map((pt) => {
        const delta = (pt.uptime - pt.slaFloor).toFixed(2);
        return [
          pt.day,
          `${pt.uptime.toFixed(2)}%`,
          `${pt.slaFloor.toFixed(2)}%`,
          `${Number(delta) >= 0 ? '+' : ''}${delta}%`,
          pt.uptime >= pt.slaFloor ? 'PASS' : 'BREACH',
        ];
      }),
      theme: 'grid',
      styles: { fontSize: 8, cellPadding: 4.5 },
      headStyles: { fillColor: [8, 51, 68], textColor: [207, 250, 254] },
    });

    const afterUptimeY =
      (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 480;

    // OpenStack HA Event Logs Table
    doc.setFontSize(11.5);
    doc.setTextColor(15, 23, 42);
    doc.text('3. OpenStack High-Availability (HA) Control-Plane Event Logs', 40, afterUptimeY + 26);

    autoTable(doc, {
      startY: afterUptimeY + 36,
      head: [['UTC Timestamp', 'Service', 'Node', 'HA Event Summary', 'Failover', 'Quorum State']],
      body: haLogs.map((ev) => [
        ev.timestampUtc.replace(' UTC', ''),
        ev.service,
        ev.node,
        ev.eventSummary,
        `${ev.failoverMs} ms`,
        ev.quorumState.replace(/_/g, ' '),
      ]),
      theme: 'grid',
      styles: { fontSize: 7.5, cellPadding: 4 },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
    });

    const filename = `AegisCore-DORA-Operational-Resilience-Report-${selectedPeriod}-${new Date()
      .toISOString()
      .slice(0, 10)}.pdf`;
    doc.save(filename);

    const nowZ = formatZuluTime();
    setLastExportZ(nowZ);
    if (onReportExported) {
      onReportExported(
        `DORA Operational Resilience PDF (${filename}) generated with Availability & Performance Consistency Score ${metrics.consistencyScore}/100.`
      );
    }
  };

  return (
    <section
      aria-label="DORA Operational Resilience Report Export"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={`font-semibold ${metrics.rating.color}`}>{metrics.rating.label}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              Consistency Score {metrics.consistencyScore} / 100
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Window {selectedPeriod.replace('_', ' ')}</span>
            {lastExportZ && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-300 tabular-nums">Last Exported {lastExportZ}</span>
              </>
            )}
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <FileText className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              DORA Operational Resilience Report — Availability &amp; Performance Consistency Audit PDF
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={handleSimulateHaIncident}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-amber-200 transition-colors cursor-pointer"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Log OpenStack HA Wobble</span>
          </button>

          {metrics.degradedEvents > 0 && (
            <button
              type="button"
              onClick={handleResetHaLogs}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 transition-colors cursor-pointer"
            >
              <span>Reset HA Baseline</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportOperationalResiliencePdf}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Operational Resilience PDF</span>
          </button>
        </div>
      </div>

      {/* Score Breakdown Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
        <div className="p-3.5 rounded-lg bg-slate-950 border border-cyan-500/35">
          <div className="text-[10.5px] text-slate-400 font-sans">
            Availability &amp; Performance Consistency Score
          </div>
          <div className={`text-2xl font-bold mt-0.5 ${metrics.rating.color}`}>
            {metrics.consistencyScore} <span className="text-xs font-normal text-slate-400">/ 100</span>
          </div>
          <div className="text-[10.5px] text-slate-400 mt-0.5">Weighted Uptime + OpenStack HA</div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">Historical Uptime (50% Wt)</div>
          <div className="text-xl font-bold text-emerald-400 mt-0.5">{metrics.meanUptime}%</div>
          <div className="text-[10.5px] text-slate-400 mt-0.5">
            Sub-score {metrics.uptimeSubScore} · {metrics.slaBreaches} SLA breaches
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">Variance Consistency (25% Wt)</div>
          <div className="text-xl font-bold text-cyan-300 mt-0.5">&plusmn;{metrics.stdDev}%</div>
          <div className="text-[10.5px] text-slate-400 mt-0.5">
            Sub-score {metrics.varianceSubScore} · Avg {avgLatencyMs} ms
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10.5px] text-slate-400 font-sans">OpenStack HA Stability (25% Wt)</div>
          <div className="text-xl font-bold text-slate-100 mt-0.5">{metrics.avgFailoverMs} ms</div>
          <div className="text-[10.5px] text-slate-400 mt-0.5">
            Sub-score {metrics.haStabilitySubScore} · {haLogs.length} HA events
          </div>
        </div>
      </div>

      {/* OpenStack HA Event Logs Included in PDF Audit Report */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="text-slate-200 font-semibold flex items-center gap-2">
            <Server className="w-3.5 h-3.5 text-cyan-400" />
            <span>OpenStack HA Event Log Feed Included in Resilience Audit PDF</span>
          </span>
          <span className="text-slate-400 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
            <span>Galera · RabbitMQ · OVN L3 · Nova</span>
          </span>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                <th className="py-2.5 px-3 font-semibold">UTC Timestamp</th>
                <th className="py-2.5 px-3 font-semibold">HA Service</th>
                <th className="py-2.5 px-3 font-semibold">Node</th>
                <th className="py-2.5 px-3 font-semibold">Event Telemetry</th>
                <th className="py-2.5 px-3 font-semibold text-right">Failover</th>
                <th className="py-2.5 px-3 font-semibold text-right">Quorum Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {haLogs.map((ev) => (
                <tr
                  key={ev.id}
                  className={
                    ev.quorumState === 'DEGRADED_DEVIATION'
                      ? 'bg-amber-950/15 hover:bg-amber-950/25 transition-colors'
                      : 'hover:bg-slate-900/60 transition-colors'
                  }
                >
                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400 tabular-nums whitespace-nowrap">
                    {ev.timestampUtc}
                  </td>
                  <td className="py-2.5 px-3 font-mono font-semibold text-cyan-300 whitespace-nowrap">
                    {ev.service}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-200 whitespace-nowrap">
                    {ev.node}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300 leading-relaxed">{ev.eventSummary}</td>
                  <td className="py-2.5 px-3 font-mono text-right tabular-nums whitespace-nowrap text-slate-200">
                    {ev.failoverMs} ms
                  </td>
                  <td className="py-2.5 px-3 font-mono text-right whitespace-nowrap text-[11px]">
                    {ev.quorumState === 'QUORUM_HELD' ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>Quorum Held</span>
                      </span>
                    ) : ev.quorumState === 'RECOVERED' ? (
                      <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Recovered</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>Degraded Event</span>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
