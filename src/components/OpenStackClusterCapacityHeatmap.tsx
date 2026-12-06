import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Grid,
  Pause,
  Play,
  Server,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  ResponsiveContainer,
  ScatterChart,
  Scatter,
  XAxis,
  YAxis,
  ZAxis,
  Tooltip,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

type AvailabilityZoneFilter = 'ALL' | 'AZ-1' | 'AZ-2';

interface ComputeNodeMeta {
  index: number;
  host: string;
  az: 'AZ-1' | 'AZ-2';
  profile: string;
  activeVms: number;
}

interface ContentionCellDatum {
  x: number; // Compute node column index
  y: number; // Resource dimension row index
  host: string;
  az: 'AZ-1' | 'AZ-2';
  profile: string;
  activeVms: number;
  dimension: string;
  contentionPct: number;
  level: 'NOMINAL' | 'ELEVATED' | 'CONTENDED';
}

const COMPUTE_NODES: ComputeNodeMeta[] = [
  { index: 0, host: 'cmp-01', az: 'AZ-1', profile: '5G UPF · SR-IOV', activeVms: 28 },
  { index: 1, host: 'cmp-02', az: 'AZ-1', profile: 'IMS VoNR · DPDK', activeVms: 34 },
  { index: 2, host: 'cmp-03', az: 'AZ-1', profile: 'Banking SIIV', activeVms: 41 },
  { index: 3, host: 'cmp-04', az: 'AZ-1', profile: 'General Tenant', activeVms: 36 },
  { index: 4, host: 'cmp-05', az: 'AZ-2', profile: '5G SMF · HugePages', activeVms: 29 },
  { index: 5, host: 'cmp-06', az: 'AZ-2', profile: 'AI Inference GPU', activeVms: 22 },
  { index: 6, host: 'cmp-07', az: 'AZ-2', profile: 'SOC / OpenCTI', activeVms: 31 },
  { index: 7, host: 'cmp-08', az: 'AZ-2', profile: 'Edge DMZ VNFs', activeVms: 26 },
];

const RESOURCE_DIMENSIONS = [
  'vCPU Contention',
  'RAM Pressure',
  'NUMA / HugePages',
  'NVMe Ephemeral',
  'NIC / SR-IOV Queue',
];

function getContentionFill(pct: number): string {
  if (pct >= 88) return '#e11d48'; // rose-600
  if (pct >= 78) return '#f59e0b'; // amber-500
  if (pct >= 62) return '#0891b2'; // cyan-600
  return '#059669'; // emerald-600
}

function classifyContention(pct: number): ContentionCellDatum['level'] {
  if (pct >= 85) return 'CONTENDED';
  if (pct >= 72) return 'ELEVATED';
  return 'NOMINAL';
}

function buildHeatmapData(
  nodes: ComputeNodeMeta[],
  noisyNeighborHost: string | null,
  evacuatedHosts: string[]
): ContentionCellDatum[] {
  const cells: ContentionCellDatum[] = [];
  nodes.forEach((node, colIdx) => {
    const isHot = noisyNeighborHost === node.host && !evacuatedHosts.includes(node.host);
    const isEvacuated = evacuatedHosts.includes(node.host);

    RESOURCE_DIMENSIONS.forEach((dim, rowIdx) => {
      const seed = ((node.index * 13 + rowIdx * 17) % 34) + 34;
      const noise = Math.round((Math.random() - 0.5) * 6);
      const surge = isHot ? (rowIdx <= 2 ? 32 : 24) : isEvacuated ? -14 : 0;
      const contentionPct = Math.min(97, Math.max(18, seed + noise + surge));

      cells.push({
        x: colIdx,
        y: rowIdx,
        host: node.host,
        az: node.az,
        profile: node.profile,
        activeVms: isEvacuated ? Math.max(10, node.activeVms - 12) : node.activeVms,
        dimension: dim,
        contentionPct,
        level: classifyContention(contentionPct),
      });
    });
  });
  return cells;
}

interface CustomCellShapeProps {
  cx?: number;
  cy?: number;
  payload?: ContentionCellDatum;
  cellWidth: number;
  cellHeight: number;
  selectedHost: string;
  onSelectHost: (host: string) => void;
}

const HeatmapCellShape: React.FC<CustomCellShapeProps> = ({
  cx = 0,
  cy = 0,
  payload,
  cellWidth,
  cellHeight,
  selectedHost,
  onSelectHost,
}) => {
  if (!payload) return null;
  const fill = getContentionFill(payload.contentionPct);
  const isSelected = payload.host === selectedHost;
  const w = Math.max(36, cellWidth);
  const h = Math.max(28, cellHeight);

  return (
    <g
      transform={`translate(${cx - w / 2}, ${cy - h / 2})`}
      onClick={() => onSelectHost(payload.host)}
      style={{ cursor: 'pointer' }}
    >
      <rect
        width={w}
        height={h}
        rx={5}
        fill={fill}
        fillOpacity={payload.contentionPct >= 85 ? 0.88 : 0.62}
        stroke={isSelected ? '#38bdf8' : '#0f172a'}
        strokeWidth={isSelected ? 2 : 1.5}
      />
      <text
        x={w / 2}
        y={h / 2 + 4}
        textAnchor="middle"
        fill="#f8fafc"
        fontSize={11}
        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
        fontWeight={700}
      >
        {payload.contentionPct}%
      </text>
    </g>
  );
};

export const OpenStackClusterCapacityHeatmap: React.FC = () => {
  const [azFilter, setAzFilter] = useState<AvailabilityZoneFilter>('ALL');
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [noisyNeighborHost, setNoisyNeighborHost] = useState<string | null>('cmp-03');
  const [evacuatedHosts, setEvacuatedHosts] = useState<string[]>([]);
  const [selectedHost, setSelectedHost] = useState<string>('cmp-03');
  const [migrationNotice, setMigrationNotice] = useState<string | null>(null);
  const [lastUpdatedZ, setLastUpdatedZ] = useState<string>(() => formatZuluTime());

  const visibleNodes = useMemo(
    () =>
      azFilter === 'ALL'
        ? COMPUTE_NODES
        : COMPUTE_NODES.filter((n) => n.az === azFilter),
    [azFilter]
  );

  const [cells, setCells] = useState<ContentionCellDatum[]>(() =>
    buildHeatmapData(COMPUTE_NODES, 'cmp-03', [])
  );

  useEffect(() => {
    setCells(buildHeatmapData(visibleNodes, noisyNeighborHost, evacuatedHosts));
    setLastUpdatedZ(formatZuluTime());
    if (!visibleNodes.some((n) => n.host === selectedHost) && visibleNodes[0]) {
      setSelectedHost(visibleNodes[0].host);
    }
  }, [visibleNodes, noisyNeighborHost, evacuatedHosts]);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setCells(buildHeatmapData(visibleNodes, noisyNeighborHost, evacuatedHosts));
      setLastUpdatedZ(formatZuluTime());
    }, 3500);
    return () => window.clearInterval(timer);
  }, [isStreaming, visibleNodes, noisyNeighborHost, evacuatedHosts]);

  const summary = useMemo(() => {
    const contendedCells = cells.filter((c) => c.contentionPct >= 85);
    const contendedHosts = Array.from(new Set(contendedCells.map((c) => c.host)));
    const peakCell = cells.reduce<ContentionCellDatum | null>(
      (max, curr) => (!max || curr.contentionPct > max.contentionPct ? curr : max),
      null
    );
    const meanPct =
      cells.length > 0
        ? Math.round(cells.reduce((sum, c) => sum + c.contentionPct, 0) / cells.length)
        : 0;
    return {
      contendedHosts,
      peakCell,
      meanPct,
      headroomPct: Math.max(0, 100 - meanPct),
    };
  }, [cells]);

  const selectedHostCells = useMemo(
    () => cells.filter((c) => c.host === selectedHost),
    [cells, selectedHost]
  );

  const selectedHostPeak = useMemo(
    () =>
      selectedHostCells.reduce<ContentionCellDatum | null>(
        (max, c) => (!max || c.contentionPct > max.contentionPct ? c : max),
        null
      ),
    [selectedHostCells]
  );

  const handleInjectSpike = () => {
    const pool = visibleNodes.map((n) => n.host);
    const next = pool[(pool.indexOf(noisyNeighborHost ?? '') + 1) % Math.max(1, pool.length)];
    setEvacuatedHosts((prev) => prev.filter((h) => h !== next));
    setNoisyNeighborHost(next);
    setSelectedHost(next);
    setMigrationNotice(null);
  };

  const handleLiveMigrateHost = (host: string) => {
    setEvacuatedHosts((prev) => (prev.includes(host) ? prev : [...prev, host]));
    if (noisyNeighborHost === host) {
      setNoisyNeighborHost(null);
    }
    setMigrationNotice(
      `[${formatZuluTime()}] Executed Nova live-migration evacuation from ${host} across sibling AZ hosts — resource contention normalized <70%.`
    );
  };

  return (
    <section
      aria-label="OpenStack Cluster Capacity Heatmap"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                summary.contendedHosts.length > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {summary.contendedHosts.length > 0
                ? `${summary.contendedHosts.length} Compute Node Contended (>=85%)`
                : 'All Compute Nodes Balanced'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{visibleNodes.length} Nova Hypervisors</span>
            <span aria-hidden="true">·</span>
            <span>5 Contention Vectors</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">UTC {lastUpdatedZ}</span>
          </div>

          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Grid className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>OpenStack Cluster Capacity Heatmap</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Real-time Recharts contention grid plotting vCPU, RAM, NUMA/HugePages, NVMe Ephemeral
            Disk, and NIC/SR-IOV queue pressure across OpenStack Nova compute nodes to isolate
            noisy-neighbor hotspots before scheduling stalls occur.
          </p>
        </div>

        {/* Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Filter compute nodes by Availability Zone"
            className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              [
                { id: 'ALL', label: 'All AZs (8)' },
                { id: 'AZ-1', label: 'AZ-1 (4)' },
                { id: 'AZ-2', label: 'AZ-2 (4)' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setAzFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  azFilter === tab.id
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
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3.5 h-3.5 text-amber-400" />
                <span>Pause</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-400" />
                <span>Resume</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleInjectSpike}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-xs font-mono text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            <span>Simulate Contention Spike</span>
          </button>
        </div>
      </div>

      {migrationNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-4 py-2.5 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{migrationNotice}</span>
        </div>
      )}

      {/* 4-Column Hairline KPI Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950/50 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 font-mono">
        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Active Compute Nodes</div>
          <div className="text-lg font-bold text-slate-100 tabular-nums">
            {visibleNodes.length} / {COMPUTE_NODES.length}
          </div>
          <div className="text-[11px] text-slate-500">Nova KVM · SR-IOV · OVS-DPDK</div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Peak Contention Cell</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              (summary.peakCell?.contentionPct ?? 0) >= 85
                ? 'text-rose-300'
                : 'text-emerald-300'
            }`}
          >
            {summary.peakCell ? `${summary.peakCell.contentionPct}%` : '—'}
          </div>
          <div className="text-[11px] text-slate-500 truncate">
            {summary.peakCell
              ? `${summary.peakCell.host} · ${summary.peakCell.dimension}`
              : 'Nominal'}
          </div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Contended Hypervisors</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              summary.contendedHosts.length > 0 ? 'text-amber-300' : 'text-emerald-300'
            }`}
          >
            {summary.contendedHosts.length}
          </div>
          <div className="text-[11px] text-slate-500 truncate">
            {summary.contendedHosts.length > 0
              ? summary.contendedHosts.join(', ')
              : 'Zero nodes above 85%'}
          </div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Mean Cluster Headroom</div>
          <div className="text-lg font-bold text-cyan-300 tabular-nums">
            {summary.headroomPct}%
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            Mean load {summary.meanPct}% across grid
          </div>
        </div>
      </div>

      {/* Main Grid: Recharts Heatmap + Selected Compute Node Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 8 Cols: Recharts ScatterChart Heatmap Grid */}
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <span className="text-slate-200 font-semibold">
              Compute Node × Resource Contention Grid (Click any host cell)
            </span>
            <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-slate-400">
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600/80" />
                &lt;62% Nominal
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-xs bg-cyan-600/80" />
                62–77% Active
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-xs bg-amber-500/85" />
                78–87% Elevated
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-2.5 rounded-xs bg-rose-600/90" />
                &ge;88% Contended
              </span>
            </div>
          </div>

          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 14, right: 16, bottom: 10, left: 26 }}>
                <XAxis
                  type="number"
                  dataKey="x"
                  domain={[-0.5, visibleNodes.length - 0.5]}
                  ticks={visibleNodes.map((_, idx) => idx)}
                  tickFormatter={(idx) => visibleNodes[Number(idx)]?.host ?? ''}
                  stroke="#64748b"
                  tick={{ fontSize: 11, fill: '#cbd5e1' }}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                />
                <YAxis
                  type="number"
                  dataKey="y"
                  domain={[-0.5, RESOURCE_DIMENSIONS.length - 0.5]}
                  ticks={RESOURCE_DIMENSIONS.map((_, idx) => idx)}
                  tickFormatter={(idx) => RESOURCE_DIMENSIONS[Number(idx)] ?? ''}
                  stroke="#64748b"
                  tick={{ fontSize: 10.5, fill: '#94a3b8' }}
                  width={108}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                  reversed
                />
                <ZAxis type="number" dataKey="contentionPct" range={[400, 400]} />
                <Tooltip
                  cursor={{ strokeDasharray: '3 3', stroke: '#334155' }}
                  content={({ active, payload }) => {
                    if (!active || !payload || !payload[0]) return null;
                    const datum = payload[0].payload as ContentionCellDatum;
                    return (
                      <div className="rounded-lg bg-slate-950 border border-slate-700 p-2.5 text-xs font-mono shadow-xl space-y-1">
                        <div className="font-bold text-slate-100">
                          {datum.host} ({datum.az}) · {datum.dimension}
                        </div>
                        <div className="text-slate-400">{datum.profile}</div>
                        <div className="flex items-center justify-between gap-4 pt-1 border-t border-slate-800">
                          <span className="text-slate-400">Contention:</span>
                          <span
                            className={`font-bold tabular-nums ${
                              datum.contentionPct >= 85
                                ? 'text-rose-300'
                                : datum.contentionPct >= 72
                                ? 'text-amber-300'
                                : 'text-emerald-300'
                            }`}
                          >
                            {datum.contentionPct}% ({datum.level})
                          </span>
                        </div>
                      </div>
                    );
                  }}
                />
                <Scatter
                  data={cells}
                  isAnimationActive={false}
                  shape={(props: unknown) => {
                    const p = props as {
                      cx?: number;
                      cy?: number;
                      payload?: ContentionCellDatum;
                    };
                    return (
                      <HeatmapCellShape
                        cx={p.cx}
                        cy={p.cy}
                        payload={p.payload}
                        cellWidth={visibleNodes.length <= 4 ? 112 : 66}
                        cellHeight={36}
                        selectedHost={selectedHost}
                        onSelectHost={setSelectedHost}
                      />
                    );
                  }}
                />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 4 Cols: Selected Compute Node Inspector & Evacuation Action */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Server className="w-4 h-4 text-cyan-400 shrink-0" />
                <div>
                  <div className="text-xs font-bold font-mono text-slate-100">
                    {selectedHost} · {selectedHostCells[0]?.az ?? 'AZ-1'}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    {selectedHostCells[0]?.profile ?? 'Compute Node'} ·{' '}
                    {selectedHostCells[0]?.activeVms ?? 0} VMs/VNFs
                  </div>
                </div>
              </div>
              <span
                className={`text-[11px] font-mono font-bold ${
                  (selectedHostPeak?.contentionPct ?? 0) >= 85
                    ? 'text-rose-300'
                    : (selectedHostPeak?.contentionPct ?? 0) >= 72
                    ? 'text-amber-300'
                    : 'text-emerald-300'
                }`}
              >
                {selectedHostPeak?.level ?? 'NOMINAL'}
              </span>
            </div>

            <div className="space-y-2 font-mono text-xs">
              {selectedHostCells.map((cell) => (
                <div key={cell.dimension} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-300">{cell.dimension}</span>
                    <span
                      className={`font-semibold tabular-nums ${
                        cell.contentionPct >= 85
                          ? 'text-rose-300'
                          : cell.contentionPct >= 72
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                      }`}
                    >
                      {cell.contentionPct}%
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden">
                    <div
                      className="h-full transition-all duration-300"
                      style={{
                        width: `${cell.contentionPct}%`,
                        backgroundColor: getContentionFill(cell.contentionPct),
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2.5 pt-2 border-t border-slate-800">
            {(selectedHostPeak?.contentionPct ?? 0) >= 85 ? (
              <div className="p-2.5 rounded-md bg-rose-950/30 border border-rose-700/60 text-xs text-rose-100 space-y-1">
                <div className="font-semibold flex items-center gap-1.5 text-rose-200">
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  <span>Contention Bottleneck on {selectedHost}</span>
                </div>
                <p className="text-[11px] text-rose-200/85">
                  Peak {selectedHostPeak?.dimension} at {selectedHostPeak?.contentionPct}%.
                  Live-migrate non-pinned workloads to balance scheduler headroom.
                </p>
              </div>
            ) : (
              <div className="text-[11px] font-mono text-emerald-300/90 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>{selectedHost} operating within Nova scheduler guardbands</span>
              </div>
            )}

            <code className="block p-2 rounded bg-slate-900 border border-slate-800 text-[10.5px] font-mono text-slate-300 break-all">
              openstack host show {selectedHost} &amp;&amp; nova host-evacuate-live {selectedHost}
            </code>

            {(selectedHostPeak?.contentionPct ?? 0) >= 75 && (
              <button
                type="button"
                onClick={() => handleLiveMigrateHost(selectedHost)}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
              >
                <Wrench className="w-3.5 h-3.5" />
                <span>Live-Migrate Workloads Off {selectedHost}</span>
              </button>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
