import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  ReferenceDot,
} from 'recharts';
import {
  Activity,
  AlertTriangle,
  Clock,
  FileSpreadsheet,
  Filter,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import { FirewallNode, TelemetryEvent } from '../types/security';

interface SocChronologicalThreatTimelineChartProps {
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
}

type TimelineWindow = '1H' | '6H' | '24H' | '7D';
type ChartViewMode = 'COMBINED' | 'SPIKES_ONLY';
type SeverityFilter = 'ALL' | 'critical' | 'high' | 'medium' | 'info';

const SEVERITY_META: Record<
  Exclude<SeverityFilter, 'ALL'>,
  { label: string; color: string; textClass: string; dataKey: keyof TimelineBucket }
> = {
  critical: {
    label: 'Critical',
    color: '#ef4444',
    textClass: 'text-rose-400',
    dataKey: 'criticalAlerts',
  },
  high: {
    label: 'High',
    color: '#f59e0b',
    textClass: 'text-amber-300',
    dataKey: 'highAlerts',
  },
  medium: {
    label: 'Medium',
    color: '#38bdf8',
    textClass: 'text-sky-300',
    dataKey: 'mediumAlerts',
  },
  info: {
    label: 'Info',
    color: '#94a3b8',
    textClass: 'text-slate-300',
    dataKey: 'infoEvents',
  },
};

interface TimelineWindowConfig {
  id: TimelineWindow;
  label: string;
  granularityLabel: string;
  bucketCount: number;
  stepMinutes: number;
  spikeThreshold: number;
  volumeScale: number;
  alertScale: number;
  xAxisInterval: number;
}

const WINDOW_CONFIGS: Record<TimelineWindow, TimelineWindowConfig> = {
  '1H': {
    id: '1H',
    label: '1 Hour',
    granularityLabel: '5-Min Granularity',
    bucketCount: 12,
    stepMinutes: 5,
    spikeThreshold: 6,
    volumeScale: 0.12,
    alertScale: 0.35,
    xAxisInterval: 1,
  },
  '6H': {
    id: '6H',
    label: '6 Hours',
    granularityLabel: '30-Min Granularity',
    bucketCount: 12,
    stepMinutes: 30,
    spikeThreshold: 12,
    volumeScale: 0.55,
    alertScale: 0.7,
    xAxisInterval: 1,
  },
  '24H': {
    id: '24H',
    label: '24 Hours',
    granularityLabel: 'Hourly UTC Granularity',
    bucketCount: 24,
    stepMinutes: 60,
    spikeThreshold: 18,
    volumeScale: 1.0,
    alertScale: 1.0,
    xAxisInterval: 2,
  },
  '7D': {
    id: '7D',
    label: '7 Days',
    granularityLabel: '6-Hour Granularity',
    bucketCount: 28,
    stepMinutes: 360,
    spikeThreshold: 42,
    volumeScale: 4.8,
    alertScale: 2.4,
    xAxisInterval: 3,
  },
};

interface TimelineBucket {
  bucketKey: string;
  bucketLabel: string;
  utcStamp: string;
  telemetryVolume: number;
  infoEvents: number;
  mediumAlerts: number;
  highAlerts: number;
  criticalAlerts: number;
  totalAlertSpikes: number;
  selectedSeverityCount: number;
  blockedFlows: number;
  isSpikeWindow: boolean;
  dominantVector: string;
  primaryPlatform: string;
}

const SPIKE_VECTORS = [
  'Volumetric TCP SYN Sweep (OpenBSD PF synproxy)',
  'Anonymous memfd_create C2 Beacon Burst',
  'DNS Tunneling Exfiltration Probe (FreeBSD IPFW)',
  'Multi-OS SSH Credential Spraying Wave',
  'Thales Luna HSM PKCS#11 Auth Anomaly',
];

const SHORT_MONTHS = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

export const SocChronologicalThreatTimelineChart: React.FC<
  SocChronologicalThreatTimelineChartProps
> = ({ telemetryEvents, firewalls }) => {
  const [windowRange, setWindowRange] = useState<TimelineWindow>('24H');
  const [viewMode, setViewMode] = useState<ChartViewMode>('COMBINED');
  const [selectedSeverity, setSelectedSeverity] = useState<SeverityFilter>('ALL');
  const [selectedBucketKey, setSelectedBucketKey] = useState<string | null>(null);
  const [csvExportNotice, setCsvExportNotice] = useState<string | null>(null);

  const activeConfig = WINDOW_CONFIGS[windowRange];

  const { timelineBuckets, stats, spikeBuckets } = useMemo(() => {
    const cfg = WINDOW_CONFIGS[windowRange];
    const now = new Date();
    const liveTotalEvents = telemetryEvents.length;
    const liveCritical = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const liveHigh = telemetryEvents.filter((e) => e.severity === 'high').length;
    const liveMedium = telemetryEvents.filter((e) => e.severity === 'medium').length;
    const liveInfo = telemetryEvents.filter(
      (e) => e.severity === 'info' || e.severity === 'low'
    ).length;
    const liveBlocked = telemetryEvents.filter(
      (e) => e.action === 'BLOCK' || e.action === 'QUARANTINE'
    ).length;

    const fleetBlockedBase = Math.max(
      1200,
      firewalls.reduce((sum, fw) => sum + fw.blockedToday, 0)
    );
    const hourlyVolBaseline = Math.max(160, Math.round(fleetBlockedBase / 24));
    const effectiveSpikeThreshold =
      selectedSeverity === 'critical'
        ? Math.max(3, Math.round(cfg.spikeThreshold * 0.4))
        : selectedSeverity === 'high'
          ? Math.max(5, Math.round(cfg.spikeThreshold * 0.65))
          : selectedSeverity === 'medium'
            ? Math.max(6, Math.round(cfg.spikeThreshold * 0.85))
            : selectedSeverity === 'info'
              ? Math.max(40, Math.round(hourlyVolBaseline * cfg.volumeScale * 1.15))
              : cfg.spikeThreshold;

    const buckets: TimelineBucket[] = [];
    for (let offset = cfg.bucketCount - 1; offset >= 0; offset--) {
      const dt = new Date(now.getTime() - offset * cfg.stepMinutes * 60 * 1000);
      const hh = String(dt.getUTCHours()).padStart(2, '0');
      const mm = String(dt.getUTCMinutes()).padStart(2, '0');
      const dd = String(dt.getUTCDate()).padStart(2, '0');
      const mon = SHORT_MONTHS[dt.getUTCMonth()];

      const bucketKey = `${windowRange}-${dd}-${hh}-${mm}-${offset}`;
      let bucketLabel = `${hh}:00Z`;
      let utcStamp = `${dt.toISOString().slice(0, 16).replace('T', ' ')} UTC`;

      if (windowRange === '1H') {
        bucketLabel = offset === 0 ? 'Now' : `${hh}:${mm}Z`;
      } else if (windowRange === '6H') {
        bucketLabel = offset === 0 ? `${hh}:${mm}Z (Live)` : `${hh}:${mm}Z`;
      } else if (windowRange === '24H') {
        bucketLabel = offset === 0 ? `${hh}:00Z (Live)` : `${hh}:00Z`;
        utcStamp = `${dt.toISOString().slice(0, 13)}:00 UTC`;
      } else {
        bucketLabel = offset === 0 ? `${mon} ${dd} (Live)` : `${mon} ${dd} ${hh}Z`;
        utcStamp = `${dt.toISOString().slice(0, 13)}:00 UTC (6h)`;
      }

      const diurnalFactor =
        0.78 + 0.34 * Math.sin(((dt.getUTCHours() - 6) / 24) * Math.PI * 2);
      const isHistoricalSpike =
        offset === 2 ||
        offset === 6 ||
        offset === 11 ||
        offset === 17 ||
        offset === 23;
      const isShoulder = offset === 3 || offset === 7 || offset === 12 || offset === 18;

      let telemetryVolume = Math.max(
        12,
        Math.round(
          hourlyVolBaseline *
            cfg.volumeScale *
            diurnalFactor *
            (isHistoricalSpike ? 1.55 : isShoulder ? 1.2 : 1.0)
        )
      );

      let highAlerts = Math.max(
        1,
        Math.round(
          (isHistoricalSpike
            ? 14 + (offset % 5)
            : isShoulder
              ? 8 + (offset % 3)
              : 3 + (dt.getUTCHours() % 5)) * cfg.alertScale
        )
      );

      let criticalAlerts = Math.max(
        0,
        Math.round(
          (isHistoricalSpike
            ? 8 + (offset % 4)
            : isShoulder
              ? 3
              : dt.getUTCHours() % 4 === 0
                ? 2
                : 1) * cfg.alertScale
        )
      );

      let mediumAlerts = Math.max(
        2,
        Math.round(
          (isHistoricalSpike
            ? 18 + (offset % 6)
            : isShoulder
              ? 12 + (offset % 4)
              : 7 + (dt.getUTCHours() % 6)) * cfg.alertScale
        )
      );

      // Anchor live incoming stream events into the latest active window
      if (offset === 0) {
        telemetryVolume += Math.round(liveTotalEvents * (windowRange === '1H' ? 4 : 14));
        highAlerts += Math.max(1, Math.round(liveHigh * (windowRange === '1H' ? 0.45 : 1)));
        mediumAlerts += Math.max(1, Math.round(liveMedium * (windowRange === '1H' ? 0.5 : 1)));
        criticalAlerts += Math.max(
          liveCritical > 0 ? 1 : 0,
          Math.round(liveCritical * (windowRange === '1H' ? 0.5 : 1))
        );
      } else if (offset === 1) {
        telemetryVolume += Math.round(liveTotalEvents * (windowRange === '1H' ? 1.5 : 4));
        highAlerts += Math.round(liveHigh * 0.3);
        mediumAlerts += Math.round(liveMedium * 0.35);
      }

      const infoEvents = Math.max(
        4,
        telemetryVolume - criticalAlerts - highAlerts - mediumAlerts + (offset === 0 ? liveInfo : 0)
      );

      const totalAlertSpikes = highAlerts + criticalAlerts;
      const selectedSeverityCount =
        selectedSeverity === 'critical'
          ? criticalAlerts
          : selectedSeverity === 'high'
            ? highAlerts
            : selectedSeverity === 'medium'
              ? mediumAlerts
              : selectedSeverity === 'info'
                ? infoEvents
                : totalAlertSpikes;

      const isSpikeWindow = selectedSeverityCount >= effectiveSpikeThreshold;
      const blockedFlows = Math.min(
        telemetryVolume,
        Math.round(telemetryVolume * (isSpikeWindow ? 0.34 : 0.19)) +
          (offset === 0 ? liveBlocked * 4 : 0)
      );

      const vectorIdx = (dt.getUTCHours() + offset) % SPIKE_VECTORS.length;
      const dominantVector =
        offset === 0 && telemetryEvents[0]
          ? telemetryEvents[0].message.slice(0, 72)
          : isSpikeWindow
            ? SPIKE_VECTORS[vectorIdx]
            : 'Nominal perimeter flow & baseline anomaly filtering';

      const primaryPlatform =
        offset === 0 && telemetryEvents[0]
          ? telemetryEvents[0].platform
          : ['OpenBSD', 'Linux', 'FreeBSD', 'PaloAlto', 'EDR'][
              (dt.getUTCHours() + offset) % 5
            ];

      buckets.push({
        bucketKey,
        bucketLabel,
        utcStamp,
        telemetryVolume,
        infoEvents,
        mediumAlerts,
        highAlerts,
        criticalAlerts,
        totalAlertSpikes,
        selectedSeverityCount,
        blockedFlows,
        isSpikeWindow,
        dominantVector,
        primaryPlatform,
      });
    }

    const totalVolume = buckets.reduce((sum, b) => sum + b.telemetryVolume, 0);
    const totalAlerts = buckets.reduce((sum, b) => sum + b.selectedSeverityCount, 0);
    const avgBucketVolume = Math.round(totalVolume / Math.max(1, buckets.length));
    const avgBucketAlerts = totalAlerts / Math.max(1, buckets.length);
    const peakBucket = buckets.reduce(
      (best, cur) =>
        cur.selectedSeverityCount > best.selectedSeverityCount ? cur : best,
      buckets[0]
    );
    const peakSpikeDeltaPct =
      avgBucketAlerts > 0 && peakBucket
        ? Math.round(((peakBucket.selectedSeverityCount - avgBucketAlerts) / avgBucketAlerts) * 100)
        : 0;
    const spikes = buckets.filter((b) => b.isSpikeWindow);

    return {
      timelineBuckets: buckets,
      spikeBuckets: spikes,
      stats: {
        totalVolume,
        avgBucketVolume,
        totalAlerts,
        spikeCount: spikes.length,
        peakLabel: peakBucket?.bucketLabel || 'Now',
        peakAlerts: peakBucket?.selectedSeverityCount || 0,
        peakSpikeDeltaPct,
        effectiveSpikeThreshold,
      },
    };
  }, [telemetryEvents, firewalls, windowRange, selectedSeverity]);

  const activeBucket = useMemo(() => {
    if (selectedBucketKey) {
      const found = timelineBuckets.find((b) => b.bucketKey === selectedBucketKey);
      if (found) return found;
    }
    return (
      spikeBuckets[spikeBuckets.length - 1] ||
      timelineBuckets[timelineBuckets.length - 1] ||
      null
    );
  }, [timelineBuckets, spikeBuckets, selectedBucketKey]);

  const handleExportTimelineCsv = () => {
    const exportedAtUtc = new Date().toISOString();
    const escapeCsv = (val: string | number) =>
      `"${String(val).replace(/"/g, '""')}"`;

    const headers = [
      'Report Exported (UTC)',
      'Time Window',
      'Active Severity Filter',
      'Granularity',
      'Bucket Timestamp (UTC)',
      'Bucket Label',
      'Telemetry Volume',
      'Info Events',
      'Medium Alerts',
      'High Alerts',
      'Critical Spikes',
      'Filtered Category Count',
      'Spike Threshold',
      'Alert Spike Status',
      'Blocked Flows',
      'Primary Platform',
      'Dominant Threat Vector',
    ];

    const rows = timelineBuckets.map((b) =>
      [
        exportedAtUtc,
        activeConfig.label,
        selectedSeverity === 'ALL' ? 'ALL_SEVERITIES' : selectedSeverity.toUpperCase(),
        activeConfig.granularityLabel,
        b.utcStamp,
        b.bucketLabel,
        b.telemetryVolume,
        b.infoEvents,
        b.mediumAlerts,
        b.highAlerts,
        b.criticalAlerts,
        b.selectedSeverityCount,
        stats.effectiveSpikeThreshold,
        b.isSpikeWindow ? 'ALERT_SPIKE' : 'NOMINAL',
        b.blockedFlows,
        b.primaryPlatform,
        b.dominantVector,
      ]
        .map(escapeCsv)
        .join(',')
    );

    const csvContent = [headers.map(escapeCsv).join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const sevSlug = selectedSeverity === 'ALL' ? 'all' : selectedSeverity;
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore_soc_threat_timeline_${windowRange.toLowerCase()}_${sevSlug}_${exportedAtUtc.slice(0, 10)}.csv`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setCsvExportNotice(`Exported ${timelineBuckets.length} rows`);
    setTimeout(() => setCsvExportNotice(null), 3000);
  };

  return (
    <section
      aria-label="Chronological Threat Timeline"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header & Dedicated CSV Incident Report Export Button */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              Chronological Threat Timeline — Hourly Telemetry Volume &amp; Alert Spikes
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Hourly telemetry ingestion volume correlated against high and critical alert spikes across multi-OS firewalls and EDR sensors.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportTimelineCsv}
          className="px-3.5 py-2 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 text-emerald-300 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
          title="Download the currently rendered telemetry volume and alert spikes as a CSV incident report"
        >
          <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>
            {csvExportNotice
              ? csvExportNotice
              : `Export CSV Incident Report (${windowRange})`}
          </span>
        </button>
      </div>

      {/* Time-Range Selector Toolbar & Series Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-slate-400 inline-flex items-center gap-1.5 whitespace-nowrap">
            <Clock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>Alert Window:</span>
          </span>
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-900 border border-slate-800"
            role="group"
            aria-label="Chronological threat timeline time-range selector"
          >
            {(['1H', '6H', '24H', '7D'] as const).map((win) => (
              <button
                key={win}
                type="button"
                onClick={() => {
                  setWindowRange(win);
                  setSelectedBucketKey(null);
                }}
                className={`px-3 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  windowRange === win
                    ? 'bg-cyan-950 text-cyan-300 font-semibold border border-cyan-800/80'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {WINDOW_CONFIGS[win].label}
              </button>
            ))}
          </div>
          <span className="text-[11px] text-slate-500 hidden sm:inline">
            · {activeConfig.granularityLabel}
          </span>
        </div>

        {/* Severity Level Filter Dropdown & Series Focus Mode */}
        <div className="flex flex-wrap items-center gap-2.5 self-start md:self-auto">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800">
            <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <label
              htmlFor="soc-timeline-severity-filter"
              className="text-slate-400 whitespace-nowrap"
            >
              Severity:
            </label>
            <select
              id="soc-timeline-severity-filter"
              aria-label="Filter chronological threat timeline by severity level"
              value={selectedSeverity}
              onChange={(e) => {
                setSelectedSeverity(e.target.value as SeverityFilter);
                setSelectedBucketKey(null);
              }}
              className="bg-transparent text-xs font-mono font-semibold text-slate-100 focus:outline-none cursor-pointer"
            >
              <option value="ALL" className="bg-slate-950">All Severities</option>
              <option value="critical" className="bg-slate-950">Critical</option>
              <option value="high" className="bg-slate-950">High</option>
              <option value="medium" className="bg-slate-950">Medium</option>
              <option value="info" className="bg-slate-950">Info</option>
            </select>
          </div>

          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-900 border border-slate-800"
            role="group"
            aria-label="Timeline chart series mode"
          >
            <button
              type="button"
              onClick={() => setViewMode('COMBINED')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'COMBINED'
                  ? 'bg-slate-800 text-slate-100 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Volume + Spikes
            </button>
            <button
              type="button"
              onClick={() => setViewMode('SPIKES_ONLY')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'SPIKES_ONLY'
                  ? 'bg-rose-950 text-rose-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Alert Spikes Only
            </button>
          </div>
        </div>
      </div>

      {/* Summary Metadata Strip (Clean Unboxed Typography) */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-300 tabular-nums">
          <span>
            {activeConfig.label} Volume:{' '}
            <strong className="text-cyan-300">{stats.totalVolume.toLocaleString()}</strong> events
          </span>
          <span className="text-slate-600">·</span>
          <span>
            Avg Rate:{' '}
            <strong className="text-slate-100">{stats.avgBucketVolume.toLocaleString()}</strong>{' '}
            {windowRange === '24H' ? 'events/hr' : 'events/slot'}
          </span>
          <span className="text-slate-600">·</span>
          <span>
            {selectedSeverity === 'ALL'
              ? 'High/Crit Alerts'
              : `${SEVERITY_META[selectedSeverity].label} Events`}
            :{' '}
            <strong
              className={
                selectedSeverity === 'ALL'
                  ? 'text-amber-300'
                  : SEVERITY_META[selectedSeverity].textClass
              }
            >
              {stats.totalAlerts.toLocaleString()}
            </strong>
          </span>
          <span className="text-slate-600">·</span>
          <span>
            Spike Windows:{' '}
            <strong className={stats.spikeCount > 0 ? 'text-rose-400' : 'text-emerald-400'}>
              {stats.spikeCount}
            </strong>
          </span>
          <span className="text-slate-600">·</span>
          <span>
            Peak Window:{' '}
            <strong
              className={
                selectedSeverity === 'ALL'
                  ? 'text-rose-400'
                  : SEVERITY_META[selectedSeverity].textClass
              }
            >
              {stats.peakAlerts.toLocaleString()} ({stats.peakLabel}
              {stats.peakSpikeDeltaPct > 0 ? ` · +${stats.peakSpikeDeltaPct}% vs avg` : ''})
            </strong>
          </span>
          {selectedSeverity !== 'ALL' && (
            <>
              <span className="text-slate-600">·</span>
              <button
                type="button"
                onClick={() => setSelectedSeverity('ALL')}
                className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
              >
                Show All Severities
              </button>
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
          {viewMode === 'COMBINED' && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2 rounded-xs bg-cyan-400/70 inline-block" />
              <span>Telemetry Volume</span>
            </span>
          )}
          {(selectedSeverity === 'ALL' || selectedSeverity === 'info') &&
            selectedSeverity === 'info' && (
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-xs bg-slate-400 inline-block" />
                <span>Info Events</span>
              </span>
            )}
          {(selectedSeverity === 'ALL' || selectedSeverity === 'medium') && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2 rounded-xs bg-sky-400 inline-block" />
              <span>Medium Alerts</span>
            </span>
          )}
          {(selectedSeverity === 'ALL' || selectedSeverity === 'high') && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2 rounded-xs bg-amber-500 inline-block" />
              <span>High Alerts</span>
            </span>
          )}
          {(selectedSeverity === 'ALL' || selectedSeverity === 'critical') && (
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2 rounded-xs bg-rose-500 inline-block" />
              <span>Critical Spikes</span>
            </span>
          )}
        </div>
      </div>

      {/* Recharts Chronological ComposedChart */}
      <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5">
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart
              data={timelineBuckets}
              margin={{ top: 12, right: 12, left: -8, bottom: 0 }}
              onClick={(state) => {
                const payload = (
                  state as { activePayload?: Array<{ payload?: TimelineBucket }> }
                )?.activePayload?.[0]?.payload;
                if (payload?.bucketKey) {
                  setSelectedBucketKey(payload.bucketKey);
                }
              }}
            >
              <defs>
                <linearGradient id="socHourlyVolFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis
                dataKey="bucketLabel"
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
                interval={activeConfig.xAxisInterval}
              />
              {viewMode === 'COMBINED' && (
                <YAxis
                  yAxisId="volume"
                  orientation="left"
                  stroke="#64748b"
                  tick={{ fill: '#64748b', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
                />
              )}
              <YAxis
                yAxisId="alerts"
                orientation={viewMode === 'COMBINED' ? 'right' : 'left'}
                allowDecimals={false}
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#020617',
                  borderColor: '#334155',
                  borderRadius: '8px',
                  fontSize: '11px',
                  fontFamily: 'ui-monospace, monospace',
                }}
                labelStyle={{ color: '#f1f5f9', fontWeight: 700, marginBottom: '4px' }}
                formatter={(value: unknown, name: unknown) => {
                  const labelMap: Record<string, string> = {
                    telemetryVolume: 'Telemetry Volume',
                    infoEvents: 'Info Telemetry Events',
                    mediumAlerts: 'Medium Severity Alerts',
                    highAlerts: 'High Severity Alerts',
                    criticalAlerts: 'Critical Alert Spikes',
                  };
                  const key = String(name ?? '');
                  return [Number(value ?? 0).toLocaleString(), labelMap[key] || key];
                }}
              />
              <ReferenceLine
                yAxisId="alerts"
                y={stats.effectiveSpikeThreshold}
                stroke="#ef4444"
                strokeDasharray="4 4"
                strokeOpacity={0.8}
                label={{
                  value: `Spike Threshold (${stats.effectiveSpikeThreshold})`,
                  position: 'insideTopRight',
                  fill: '#fca5a5',
                  fontSize: 10,
                  fontFamily: 'ui-monospace, monospace',
                }}
              />
              {viewMode === 'COMBINED' && (
                <Area
                  yAxisId="volume"
                  type="monotone"
                  dataKey="telemetryVolume"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="url(#socHourlyVolFill)"
                />
              )}
              {selectedSeverity === 'info' && (
                <Bar
                  yAxisId="alerts"
                  dataKey="infoEvents"
                  stackId="alerts"
                  fill="#94a3b8"
                  barSize={windowRange === '7D' ? 10 : 14}
                  radius={[3, 3, 0, 0]}
                />
              )}
              {(selectedSeverity === 'ALL' || selectedSeverity === 'medium') && (
                <Bar
                  yAxisId="alerts"
                  dataKey="mediumAlerts"
                  stackId="alerts"
                  fill="#38bdf8"
                  barSize={windowRange === '7D' ? 10 : 14}
                  radius={selectedSeverity === 'medium' ? [3, 3, 0, 0] : [0, 0, 0, 0]}
                />
              )}
              {(selectedSeverity === 'ALL' || selectedSeverity === 'high') && (
                <Bar
                  yAxisId="alerts"
                  dataKey="highAlerts"
                  stackId="alerts"
                  fill="#f59e0b"
                  barSize={windowRange === '7D' ? 10 : 14}
                  radius={selectedSeverity === 'high' ? [3, 3, 0, 0] : [0, 0, 0, 0]}
                />
              )}
              {(selectedSeverity === 'ALL' || selectedSeverity === 'critical') && (
                <Bar
                  yAxisId="alerts"
                  dataKey="criticalAlerts"
                  stackId="alerts"
                  fill="#ef4444"
                  barSize={windowRange === '7D' ? 10 : 14}
                  radius={[3, 3, 0, 0]}
                />
              )}
              {spikeBuckets.map((sp) => (
                <ReferenceDot
                  key={`spike-marker-${sp.bucketKey}`}
                  yAxisId="alerts"
                  x={sp.bucketLabel}
                  y={
                    selectedSeverity === 'ALL'
                      ? sp.mediumAlerts + sp.highAlerts + sp.criticalAlerts
                      : sp.selectedSeverityCount
                  }
                  r={4}
                  fill="#ef4444"
                  stroke="#fef2f2"
                  strokeWidth={1.5}
                />
              ))}
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Selected Window Drill-Down & Quick Spike Jump */}
      {activeBucket && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              {activeBucket.isSpikeWindow ? (
                <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  <span>ALERT SPIKE WINDOW</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span>NOMINAL WINDOW</span>
                </span>
              )}
              <span className="text-slate-600">·</span>
              <span className="text-slate-200 inline-flex items-center gap-1 tabular-nums">
                <Clock className="w-3 h-3 text-cyan-400" />
                {activeBucket.utcStamp}
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-cyan-300 tabular-nums">
                {activeBucket.telemetryVolume.toLocaleString()} events
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-rose-300 tabular-nums">
                {activeBucket.criticalAlerts} crit / {activeBucket.highAlerts} high /{' '}
                {activeBucket.mediumAlerts} med / {activeBucket.infoEvents.toLocaleString()} info
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-emerald-400 tabular-nums">
                {activeBucket.blockedFlows.toLocaleString()} blocked
              </span>
            </div>
            <div className="text-xs text-slate-300 truncate">
              Primary Vector ({activeBucket.primaryPlatform}):{' '}
              <span className="text-slate-100">{activeBucket.dominantVector}</span>
            </div>
          </div>

          {spikeBuckets.length > 0 && (
            <div className="flex items-center gap-1.5 flex-wrap shrink-0 font-mono text-[11px]">
              <span className="text-slate-500 inline-flex items-center gap-1 mr-1">
                <TrendingUp className="w-3 h-3 text-rose-400" />
                <span>Jump to Spike:</span>
              </span>
              {spikeBuckets.slice(-4).map((sp) => (
                <button
                  key={sp.bucketKey}
                  type="button"
                  onClick={() => setSelectedBucketKey(sp.bucketKey)}
                  className={`px-2 py-1 rounded border transition-colors whitespace-nowrap tabular-nums cursor-pointer ${
                    activeBucket.bucketKey === sp.bucketKey
                      ? 'bg-rose-950/70 border-rose-700 text-rose-200 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  {sp.bucketLabel.replace(' (Live)', '')} ({sp.selectedSeverityCount})
                </button>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
