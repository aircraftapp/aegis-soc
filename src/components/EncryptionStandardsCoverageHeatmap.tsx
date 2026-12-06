import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Lock,
  ShieldCheck,
  Wrench,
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

type SegmentGroupFilter = 'ALL' | 'CLOUD_TELCO' | 'CORE_OT';

interface NetworkSegmentMeta {
  index: number;
  id: string;
  label: string;
  group: 'CLOUD_TELCO' | 'CORE_OT';
  cidr: string;
  endpoints: number;
  owner: string;
}

interface StandardSpec {
  key: 'tls13' | 'mtls' | 'pqc' | 'wire' | 'atRest';
  label: string;
  cipherRef: string;
}

interface CoverageCellDatum {
  x: number;
  y: number;
  segmentId: string;
  segmentLabel: string;
  cidr: string;
  endpoints: number;
  standardKey: StandardSpec['key'];
  standardLabel: string;
  cipherRef: string;
  coveragePct: number;
  status: 'COMPLIANT' | 'TRANSITIONING' | 'PARTIAL_GAP' | 'REMEDIATE';
}

const SEGMENTS: NetworkSegmentMeta[] = [
  {
    index: 0,
    id: 'telco-5g',
    label: '5G Core NFV',
    group: 'CLOUD_TELCO',
    cidr: '10.14.0.0/18',
    endpoints: 148,
    owner: 'Carrier Core NetOps',
  },
  {
    index: 1,
    id: 'openstack-ctrl',
    label: 'OpenStack Ctrl',
    group: 'CLOUD_TELCO',
    cidr: '10.20.0.0/20',
    endpoints: 96,
    owner: 'Cloud Platform SRE',
  },
  {
    index: 2,
    id: 'ceph-storage',
    label: 'Ceph Fabric',
    group: 'CLOUD_TELCO',
    cidr: '10.24.0.0/20',
    endpoints: 124,
    owner: 'Storage Reliability',
  },
  {
    index: 3,
    id: 'k8s-mesh',
    label: 'K8s Mesh',
    group: 'CLOUD_TELCO',
    cidr: '10.32.0.0/16',
    endpoints: 312,
    owner: 'Zero-Trust Platform',
  },
  {
    index: 4,
    id: 'banking-db',
    label: 'Core DB Tier',
    group: 'CORE_OT',
    cidr: '10.50.8.0/22',
    endpoints: 64,
    owner: 'FinOps Data Security',
  },
  {
    index: 5,
    id: 'edge-dmz',
    label: 'Edge DMZ',
    group: 'CORE_OT',
    cidr: '198.51.100.0/24',
    endpoints: 52,
    owner: 'Perimeter SecOps',
  },
  {
    index: 6,
    id: 'scada-ot',
    label: 'SCADA OT',
    group: 'CORE_OT',
    cidr: '10.240.12.0/22',
    endpoints: 84,
    owner: 'Industrial OT Security',
  },
];

const STANDARDS: StandardSpec[] = [
  { key: 'tls13', label: 'TLS 1.3 Strict', cipherRef: 'RFC 8446 · AES_256_GCM_SHA384' },
  { key: 'mtls', label: 'Mutual TLS (mTLS)', cipherRef: 'SPIFFE/SPIRE X.509 SVID Auth' },
  { key: 'pqc', label: 'PQC-Ready Tunnels', cipherRef: 'NIST FIPS 203 X25519MLKEM768' },
  { key: 'wire', label: 'L2/L3 Wire Crypto', cipherRef: 'MACsec 802.1AE · msgr2 · WireGuard' },
  { key: 'atRest', label: 'At-Rest LUKS2/HSM', cipherRef: 'Barbican KMIP · AES-XTS-512' },
];

const INITIAL_COVERAGE: Record<string, Record<StandardSpec['key'], number>> = {
  'telco-5g': { tls13: 98, mtls: 95, pqc: 88, wire: 96, atRest: 94 },
  'openstack-ctrl': { tls13: 100, mtls: 97, pqc: 84, wire: 98, atRest: 100 },
  'ceph-storage': { tls13: 96, mtls: 92, pqc: 76, wire: 100, atRest: 100 },
  'k8s-mesh': { tls13: 99, mtls: 98, pqc: 91, wire: 95, atRest: 92 },
  'banking-db': { tls13: 100, mtls: 96, pqc: 89, wire: 97, atRest: 100 },
  'edge-dmz': { tls13: 97, mtls: 74, pqc: 68, wire: 88, atRest: 90 },
  'scada-ot': { tls13: 82, mtls: 64, pqc: 54, wire: 92, atRest: 86 },
};

function classifyCoverage(pct: number): CoverageCellDatum['status'] {
  if (pct >= 95) return 'COMPLIANT';
  if (pct >= 80) return 'TRANSITIONING';
  if (pct >= 65) return 'PARTIAL_GAP';
  return 'REMEDIATE';
}

function getCoverageFill(pct: number): string {
  if (pct >= 95) return '#059669'; // emerald-600
  if (pct >= 80) return '#0891b2'; // cyan-600
  if (pct >= 65) return '#d97706'; // amber-600
  return '#e11d48'; // rose-600
}

interface CustomCellShapeProps {
  cx?: number;
  cy?: number;
  payload?: CoverageCellDatum;
  cellWidth: number;
  cellHeight: number;
  selectedSegmentId: string;
  onSelectSegment: (segmentId: string) => void;
}

const CoverageHeatmapCell: React.FC<CustomCellShapeProps> = ({
  cx = 0,
  cy = 0,
  payload,
  cellWidth,
  cellHeight,
  selectedSegmentId,
  onSelectSegment,
}) => {
  if (!payload) return null;
  const fill = getCoverageFill(payload.coveragePct);
  const isSelected = payload.segmentId === selectedSegmentId;
  const w = Math.max(44, cellWidth);
  const h = Math.max(30, cellHeight);

  return (
    <g
      transform={`translate(${cx - w / 2}, ${cy - h / 2})`}
      onClick={() => onSelectSegment(payload.segmentId)}
      style={{ cursor: 'pointer' }}
    >
      <rect
        width={w}
        height={h}
        rx={5}
        fill={fill}
        fillOpacity={payload.coveragePct < 65 ? 0.84 : 0.66}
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
        {payload.coveragePct}%
      </text>
    </g>
  );
};

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: CoverageCellDatum }>;
}

const CoverageHeatmapTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload || payload.length === 0) return null;
  const d = payload[0].payload;
  const uncovered = Math.round((d.endpoints * (100 - d.coveragePct)) / 100);

  return (
    <div className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono shadow-xl space-y-1">
      <div className="font-bold text-slate-100">
        {d.segmentLabel} · {d.standardLabel}
      </div>
      <div className="text-cyan-300 tabular-nums font-semibold">
        Coverage: {d.coveragePct}% ({d.status.replace('_', ' ')})
      </div>
      <div className="text-[11px] text-slate-400">{d.cipherRef}</div>
      <div className="text-[11px] text-slate-300 tabular-nums">
        {d.cidr} · {uncovered} of {d.endpoints} endpoints pending
      </div>
    </div>
  );
};

export const EncryptionStandardsCoverageHeatmap: React.FC = () => {
  const [groupFilter, setGroupFilter] = useState<SegmentGroupFilter>('ALL');
  const [coverageMatrix, setCoverageMatrix] =
    useState<Record<string, Record<StandardSpec['key'], number>>>(INITIAL_COVERAGE);
  const [selectedSegmentId, setSelectedSegmentId] = useState<string>('scada-ot');
  const [rolloutNotice, setRolloutNotice] = useState<string | null>(null);

  const visibleSegments = useMemo(() => {
    if (groupFilter === 'ALL') return SEGMENTS;
    return SEGMENTS.filter((s) => s.group === groupFilter);
  }, [groupFilter]);

  const heatmapCells = useMemo<CoverageCellDatum[]>(() => {
    const rows: CoverageCellDatum[] = [];
    visibleSegments.forEach((seg, colIdx) => {
      const segScores = coverageMatrix[seg.id];
      STANDARDS.forEach((std, rowIdx) => {
        const pct = segScores?.[std.key] ?? 80;
        rows.push({
          x: colIdx,
          y: rowIdx,
          segmentId: seg.id,
          segmentLabel: seg.label,
          cidr: seg.cidr,
          endpoints: seg.endpoints,
          standardKey: std.key,
          standardLabel: std.label,
          cipherRef: std.cipherRef,
          coveragePct: pct,
          status: classifyCoverage(pct),
        });
      });
    });
    return rows;
  }, [visibleSegments, coverageMatrix]);

  const averages = useMemo(() => {
    const segIds = Object.keys(coverageMatrix);
    const mean = (k: StandardSpec['key']) =>
      Math.round(segIds.reduce((sum, id) => sum + coverageMatrix[id][k], 0) / segIds.length);
    return {
      tls13: mean('tls13'),
      mtls: mean('mtls'),
      pqc: mean('pqc'),
    };
  }, [coverageMatrix]);

  const selectedSegment = useMemo(
    () => visibleSegments.find((s) => s.id === selectedSegmentId) ?? visibleSegments[0],
    [visibleSegments, selectedSegmentId]
  );

  const selectedScores = selectedSegment ? coverageMatrix[selectedSegment.id] : null;

  const handleEnforceUpgrade = (segment: NetworkSegmentMeta) => {
    setCoverageMatrix((prev) => ({
      ...prev,
      [segment.id]: {
        tls13: Math.min(100, Math.max(98, prev[segment.id].tls13 + 12)),
        mtls: Math.min(100, Math.max(96, prev[segment.id].mtls + 22)),
        pqc: Math.min(100, Math.max(94, prev[segment.id].pqc + 28)),
        wire: Math.min(100, Math.max(98, prev[segment.id].wire + 6)),
        atRest: Math.min(100, Math.max(98, prev[segment.id].atRest + 8)),
      },
    }));
    setRolloutNotice(
      `[${formatZuluTime()}] Deployed TLS 1.3 Strict + SPIRE mTLS + X25519MLKEM768 PQC tunnel policy across ${segment.label} (${segment.cidr}).`
    );
  };

  const handleExportCsv = () => {
    const header = [
      'Segment',
      'CIDR',
      'Endpoints',
      'TLS_1_3_Pct',
      'mTLS_Pct',
      'PQC_Tunnels_Pct',
      'Wire_Crypto_Pct',
      'At_Rest_LUKS2_Pct',
    ];
    const lines = SEGMENTS.map((seg) => {
      const s = coverageMatrix[seg.id];
      return [
        seg.label,
        seg.cidr,
        seg.endpoints,
        s.tls13,
        s.mtls,
        s.pqc,
        s.wire,
        s.atRest,
      ].join(',');
    });
    const csv = [header.join(','), ...lines].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `encryption-standards-coverage-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const cellWidth = visibleSegments.length <= 4 ? 104 : 74;

  return (
    <section
      aria-label="Encryption Standards Coverage Heatmap"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-emerald-300 font-semibold tabular-nums">
              TLS 1.3 {averages.tls13}%
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300 font-semibold tabular-nums">
              mTLS {averages.mtls}%
            </span>
            <span aria-hidden="true">·</span>
            <span
              className={`font-semibold tabular-nums ${
                averages.pqc >= 85 ? 'text-emerald-300' : 'text-amber-300'
              }`}
            >
              PQC-Ready Tunnels {averages.pqc}%
            </span>
            <span aria-hidden="true">·</span>
            <span>7 Enterprise Network Segments</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Encryption Standards Coverage Heatmap (TLS 1.3 · mTLS · PQC Tunnels)</span>
          </h2>
          <p className="text-xs text-slate-400">
            Real-time cryptographic deployment coverage across carrier, cloud, storage, and OT
            enclaves—highlighting gaps in mutual TLS enforcement and post-quantum hybrid tunnels.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Filter network segment groups"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              [
                { id: 'ALL', label: 'All Segments (7)' },
                { id: 'CLOUD_TELCO', label: 'Cloud & Telco (4)' },
                { id: 'CORE_OT', label: 'Core & OT (3)' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setGroupFilter(tab.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  groupFilter === tab.id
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
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {rolloutNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{rolloutNotice}</span>
        </div>
      )}

      {/* Recharts Heatmap + Selected Segment Cryptographic Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-slate-300">
              Click any segment cell to inspect cipher posture and push upgrades
            </span>
            <div className="flex flex-wrap items-center gap-3 text-[10.5px]">
              <span className="text-emerald-300">&ge;95% Compliant</span>
              <span aria-hidden="true">·</span>
              <span className="text-cyan-300">80–94% Transitioning</span>
              <span aria-hidden="true">·</span>
              <span className="text-amber-300">65–79% Gap</span>
              <span aria-hidden="true">·</span>
              <span className="text-rose-300">&lt;65% Priority</span>
            </div>
          </div>

          <div className="h-[275px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 14, right: 20, bottom: 20, left: 10 }}>
                <XAxis
                  type="number"
                  dataKey="x"
                  domain={[-0.5, visibleSegments.length - 0.5]}
                  ticks={visibleSegments.map((_, idx) => idx)}
                  tickFormatter={(val: number) => visibleSegments[val]?.label ?? ''}
                  stroke="#64748b"
                  tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                />
                <YAxis
                  type="number"
                  dataKey="y"
                  domain={[-0.5, STANDARDS.length - 0.5]}
                  ticks={STANDARDS.map((_, idx) => idx)}
                  tickFormatter={(val: number) => STANDARDS[val]?.label ?? ''}
                  width={126}
                  stroke="#64748b"
                  tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                />
                <ZAxis type="number" dataKey="coveragePct" range={[100, 100]} />
                <Tooltip
                  cursor={{ strokeDasharray: '3 3', stroke: '#334155' }}
                  content={<CoverageHeatmapTooltip />}
                />
                <Scatter
                  data={heatmapCells}
                  shape={(props: unknown) => {
                    const p = props as { cx?: number; cy?: number; payload?: CoverageCellDatum };
                    return (
                      <CoverageHeatmapCell
                        cx={p.cx}
                        cy={p.cy}
                        payload={p.payload}
                        cellWidth={cellWidth}
                        cellHeight={36}
                        selectedSegmentId={selectedSegment?.id ?? ''}
                        onSelectSegment={(id) => {
                          setSelectedSegmentId(id);
                          setRolloutNotice(null);
                        }}
                      />
                    );
                  }}
                />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 4 Cols: Selected Segment Cryptographic Inspector */}
        {selectedSegment && selectedScores && (
          <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="pb-2.5 border-b border-slate-800">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-slate-100">{selectedSegment.label}</span>
                  <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                    {selectedSegment.cidr}
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  {selectedSegment.owner} ·{' '}
                  <span className="font-mono tabular-nums">
                    {selectedSegment.endpoints} managed endpoints
                  </span>
                </div>
              </div>

              <div className="space-y-2 font-mono text-xs">
                {STANDARDS.map((std) => {
                  const pct = selectedScores[std.key];
                  return (
                    <div key={std.key} className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-300">{std.label}</span>
                        <span
                          className={`tabular-nums font-semibold ${
                            pct >= 95
                              ? 'text-emerald-300'
                              : pct >= 80
                              ? 'text-cyan-300'
                              : pct >= 65
                              ? 'text-amber-300'
                              : 'text-rose-300'
                          }`}
                        >
                          {pct}%
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all duration-300"
                          style={{
                            width: `${pct}%`,
                            backgroundColor: getCoverageFill(pct),
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>

              {selectedScores.mtls < 95 || selectedScores.pqc < 90 ? (
                <div className="p-2.5 rounded-md bg-amber-950/25 border border-amber-700/60 text-xs text-amber-100 space-y-1">
                  <div className="font-semibold flex items-center gap-1.5 text-amber-200">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    <span>Upgrade Recommended on {selectedSegment.label}</span>
                  </div>
                  <p className="text-[11px] text-amber-100/85 leading-relaxed">
                    {Math.round((selectedSegment.endpoints * (100 - selectedScores.pqc)) / 100)}{' '}
                    endpoints lack hybrid ML-KEM-768 PQC tunnel negotiation or strict SPIFFE mTLS.
                  </p>
                </div>
              ) : (
                <div className="p-2.5 rounded-md bg-emerald-950/25 border border-emerald-800/60 text-xs text-emerald-200 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>Full TLS 1.3, mTLS, and PQC tunnel compliance verified.</span>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => handleEnforceUpgrade(selectedSegment)}
              disabled={selectedScores.tls13 >= 98 && selectedScores.mtls >= 96 && selectedScores.pqc >= 94}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-semibold text-xs transition-colors cursor-pointer disabled:cursor-not-allowed"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>
                {selectedScores.tls13 >= 98 && selectedScores.mtls >= 96 && selectedScores.pqc >= 94
                  ? 'Segment Fully Hardened'
                  : `Enforce mTLS & PQC Upgrade (${selectedSegment.label})`}
              </span>
            </button>
          </div>
        )}
      </div>
    </section>
  );
};
