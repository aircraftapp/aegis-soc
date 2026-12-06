import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ShieldAlert,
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

type PlatformFilter = 'ALL' | 'OPENSTACK' | 'CEPH' | 'KUBERNETES' | 'DRIFT_ONLY';

interface InfraNodeMeta {
  id: string;
  label: string;
  platform: 'OPENSTACK' | 'CEPH' | 'KUBERNETES';
  platformLabel: string;
  role: string;
  driftItems: string[];
}

interface ControlDomainSpec {
  key: 'cisOs' | 'cisControl' | 'doraCrypto' | 'doraResilience' | 'doraAudit';
  label: string;
  standardRef: string;
}

interface ComplianceHeatmapDatum {
  x: number;
  y: number;
  nodeId: string;
  nodeLabel: string;
  platformLabel: string;
  role: string;
  domainKey: ControlDomainSpec['key'];
  domainLabel: string;
  standardRef: string;
  scorePct: number;
  hasDrift: boolean;
  driftCount: number;
}

const INFRA_NODES: InfraNodeMeta[] = [
  {
    id: 'os-ctrl-01',
    label: 'os-ctrl-01',
    platform: 'OPENSTACK',
    platformLabel: 'OpenStack',
    role: 'Keystone / Nova / Neutron Controller',
    driftItems: [],
  },
  {
    id: 'os-cmp-01',
    label: 'os-cmp-01',
    platform: 'OPENSTACK',
    platformLabel: 'OpenStack',
    role: 'KVM NFV Compute Hypervisor (SR-IOV)',
    driftItems: [
      'CIS 3.2.4: XDP attached in XDP_GENERIC fallback mode on bond0.2410',
      'DORA Art.9: Ephemeral disk key rotation timer > 90d threshold',
    ],
  },
  {
    id: 'os-ovn-gw-01',
    label: 'os-ovn-gw-01',
    platform: 'OPENSTACK',
    platformLabel: 'OpenStack',
    role: 'OVN EVPN / BGP Gateway Chassis',
    driftItems: ['CIS 3.5.1: Unpinned GENEVE MTU mismatch on port-smf-sba-01'],
  },
  {
    id: 'ceph-mon-01',
    label: 'ceph-mon-01',
    platform: 'CEPH',
    platformLabel: 'Ceph',
    role: 'Ceph Monitor & CRUSH Manager',
    driftItems: ['CIS 3.5.2.1: Legacy unencrypted msgr1 TCP/6789 listener still permitted'],
  },
  {
    id: 'ceph-osd-07',
    label: 'ceph-osd-07',
    platform: 'CEPH',
    platformLabel: 'Ceph',
    role: 'BlueStore NVMe OSD Node (rack-b)',
    driftItems: [],
  },
  {
    id: 'ceph-rgw-01',
    label: 'ceph-rgw-01',
    platform: 'CEPH',
    platformLabel: 'Ceph',
    role: 'Ceph RGW S3 Multisite Gateway',
    driftItems: ['DORA Art.11: Cross-zone RGW bucket index sync lag > 15s SLA'],
  },
  {
    id: 'ocp-ctrl-01',
    label: 'ocp-ctrl-01',
    platform: 'KUBERNETES',
    platformLabel: 'Kubernetes',
    role: 'OpenShift 4.16 Control Plane + etcd',
    driftItems: [],
  },
  {
    id: 'ocp-cnf-02',
    label: 'ocp-cnf-02',
    platform: 'KUBERNETES',
    platformLabel: 'Kubernetes',
    role: 'OpenShift 5G CNF Worker Node',
    driftItems: [
      'CIS K8s 4.2.1: Container runtime seccomp default profile drifted to Unconfined',
      'DORA Art.17: Audit log webhook retry queue saturation warning',
    ],
  },
  {
    id: 'k8s-soc-01',
    label: 'k8s-soc-01',
    platform: 'KUBERNETES',
    platformLabel: 'Kubernetes',
    role: 'Hardened K8s v1.31 SecOps Edge',
    driftItems: [],
  },
];

const CONTROL_DOMAINS: ControlDomainSpec[] = [
  { key: 'cisOs', label: 'CIS OS / eBPF', standardRef: 'CIS Linux L2 · XDP/TC' },
  { key: 'cisControl', label: 'CIS Control Plane', standardRef: 'CIS K8s / OpenStack / Ceph' },
  { key: 'doraCrypto', label: 'DORA Art.9 Crypto', standardRef: 'mTLS 1.3 · ML-KEM · LUKS2' },
  { key: 'doraResilience', label: 'DORA Art.11 HA/DR', standardRef: 'Quorum · RBD Mirror · etcd' },
  { key: 'doraAudit', label: 'DORA Art.17 Audit', standardRef: 'CADF · WORM Evidence' },
];

const INITIAL_SCORES: Record<string, Record<ControlDomainSpec['key'], number>> = {
  'os-ctrl-01': { cisOs: 96, cisControl: 98, doraCrypto: 97, doraResilience: 99, doraAudit: 96 },
  'os-cmp-01': { cisOs: 71, cisControl: 86, doraCrypto: 74, doraResilience: 91, doraAudit: 88 },
  'os-ovn-gw-01': { cisOs: 89, cisControl: 76, doraCrypto: 94, doraResilience: 88, doraAudit: 92 },
  'ceph-mon-01': { cisOs: 93, cisControl: 72, doraCrypto: 79, doraResilience: 96, doraAudit: 94 },
  'ceph-osd-07': { cisOs: 95, cisControl: 94, doraCrypto: 98, doraResilience: 95, doraAudit: 96 },
  'ceph-rgw-01': { cisOs: 92, cisControl: 88, doraCrypto: 95, doraResilience: 73, doraAudit: 91 },
  'ocp-ctrl-01': { cisOs: 97, cisControl: 98, doraCrypto: 99, doraResilience: 97, doraAudit: 98 },
  'ocp-cnf-02': { cisOs: 78, cisControl: 66, doraCrypto: 88, doraResilience: 82, doraAudit: 74 },
  'k8s-soc-01': { cisOs: 98, cisControl: 96, doraCrypto: 97, doraResilience: 95, doraAudit: 99 },
};

function getScoreFill(score: number): string {
  if (score >= 92) return '#059669'; // emerald-600
  if (score >= 82) return '#0891b2'; // cyan-600
  if (score >= 72) return '#d97706'; // amber-600
  return '#e11d48'; // rose-600
}

interface CustomCellProps {
  cx?: number;
  cy?: number;
  payload?: ComplianceHeatmapDatum;
  cellWidth: number;
  cellHeight: number;
  selectedNodeId: string;
  onSelectNode: (nodeId: string) => void;
}

const ComplianceHeatmapCell: React.FC<CustomCellProps> = ({
  cx = 0,
  cy = 0,
  payload,
  cellWidth,
  cellHeight,
  selectedNodeId,
  onSelectNode,
}) => {
  if (!payload) return null;
  const fill = getScoreFill(payload.scorePct);
  const isSelected = payload.nodeId === selectedNodeId;
  const w = Math.max(40, cellWidth);
  const h = Math.max(30, cellHeight);

  return (
    <g
      transform={`translate(${cx - w / 2}, ${cy - h / 2})`}
      onClick={() => onSelectNode(payload.nodeId)}
      style={{ cursor: 'pointer' }}
    >
      <rect
        width={w}
        height={h}
        rx={5}
        fill={fill}
        fillOpacity={payload.hasDrift ? 0.84 : 0.62}
        stroke={isSelected ? '#38bdf8' : payload.hasDrift ? '#fbbf24' : '#0f172a'}
        strokeWidth={isSelected ? 2 : payload.hasDrift ? 1.8 : 1.4}
        strokeDasharray={payload.hasDrift && !isSelected ? '4 2' : 'none'}
      />
      <text
        x={w / 2}
        y={h / 2 + 4}
        textAnchor="middle"
        fill="#f8fafc"
        fontSize={10.5}
        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
        fontWeight={700}
      >
        {payload.scorePct}%{payload.hasDrift ? '!' : ''}
      </text>
    </g>
  );
};

interface TooltipProps {
  active?: boolean;
  payload?: Array<{ payload: ComplianceHeatmapDatum }>;
}

const ComplianceHeatmapTooltip: React.FC<TooltipProps> = ({ active, payload }) => {
  if (!active || !payload || payload.length === 0) return null;
  const d = payload[0].payload;
  return (
    <div className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono shadow-xl space-y-1">
      <div className="font-bold text-slate-100">
        {d.nodeLabel} ({d.platformLabel}) · {d.domainLabel}
      </div>
      <div className={d.hasDrift ? 'text-amber-300 font-semibold tabular-nums' : 'text-emerald-300 font-semibold tabular-nums'}>
        Compliance Score: {d.scorePct}% {d.hasDrift ? '· CONFIG DRIFT' : '· ALIGNED'}
      </div>
      <div className="text-[11px] text-slate-400">{d.standardRef}</div>
      <div className="text-[11px] text-slate-300">{d.role}</div>
    </div>
  );
};

export const RegulatoryComplianceHeatmapWidget: React.FC = () => {
  const [platformFilter, setPlatformFilter] = useState<PlatformFilter>('ALL');
  const [scoresByNode, setScoresByNode] =
    useState<Record<string, Record<ControlDomainSpec['key'], number>>>(INITIAL_SCORES);
  const [driftByNode, setDriftByNode] = useState<Record<string, string[]>>(() => {
    const map: Record<string, string[]> = {};
    INFRA_NODES.forEach((n) => {
      map[n.id] = [...n.driftItems];
    });
    return map;
  });
  const [selectedNodeId, setSelectedNodeId] = useState<string>('ocp-cnf-02');
  const [remediationNotice, setRemediationNotice] = useState<string | null>(null);

  const driftedNodeIds = useMemo(
    () => INFRA_NODES.filter((n) => (driftByNode[n.id]?.length ?? 0) > 0).map((n) => n.id),
    [driftByNode]
  );

  const visibleNodes = useMemo(() => {
    return INFRA_NODES.filter((node) => {
      if (platformFilter === 'DRIFT_ONLY') return (driftByNode[node.id]?.length ?? 0) > 0;
      if (platformFilter === 'ALL') return true;
      return node.platform === platformFilter;
    });
  }, [platformFilter, driftByNode]);

  const heatmapData = useMemo<ComplianceHeatmapDatum[]>(() => {
    const cells: ComplianceHeatmapDatum[] = [];
    visibleNodes.forEach((node, colIdx) => {
      const nodeScores = scoresByNode[node.id];
      const nodeDrifts = driftByNode[node.id] ?? [];
      CONTROL_DOMAINS.forEach((dom, rowIdx) => {
        const score = nodeScores?.[dom.key] ?? 90;
        cells.push({
          x: colIdx,
          y: rowIdx,
          nodeId: node.id,
          nodeLabel: node.label,
          platformLabel: node.platformLabel,
          role: node.role,
          domainKey: dom.key,
          domainLabel: dom.label,
          standardRef: dom.standardRef,
          scorePct: score,
          hasDrift: score < 82,
          driftCount: nodeDrifts.length,
        });
      });
    });
    return cells;
  }, [visibleNodes, scoresByNode, driftByNode]);

  const compositeCompliancePct = useMemo(() => {
    let total = 0;
    let count = 0;
    INFRA_NODES.forEach((node) => {
      CONTROL_DOMAINS.forEach((dom) => {
        total += scoresByNode[node.id][dom.key];
        count += 1;
      });
    });
    return Math.round(total / Math.max(1, count));
  }, [scoresByNode]);

  const selectedNode = useMemo(
    () =>
      visibleNodes.find((n) => n.id === selectedNodeId) ??
      INFRA_NODES.find((n) => n.id === selectedNodeId) ??
      INFRA_NODES[0],
    [visibleNodes, selectedNodeId]
  );

  const selectedNodeDrifts = driftByNode[selectedNode.id] ?? [];
  const selectedNodeScores = scoresByNode[selectedNode.id];

  const handleRemediateNode = (node: InfraNodeMeta) => {
    setScoresByNode((prev) => ({
      ...prev,
      [node.id]: {
        cisOs: Math.max(95, prev[node.id].cisOs),
        cisControl: Math.max(96, prev[node.id].cisControl),
        doraCrypto: Math.max(97, prev[node.id].doraCrypto),
        doraResilience: Math.max(96, prev[node.id].doraResilience),
        doraAudit: Math.max(96, prev[node.id].doraAudit),
      },
    }));
    setDriftByNode((prev) => ({
      ...prev,
      [node.id]: [],
    }));
    setRemediationNotice(
      `[${formatZuluTime()}] Reconciled CIS & DORA configuration drift on ${node.label} (${node.platformLabel}) — compliance baseline restored >=95%.`
    );
  };

  const handleRemediateAllDrift = () => {
    const count = driftedNodeIds.length;
    setScoresByNode((prev) => {
      const next = { ...prev };
      INFRA_NODES.forEach((n) => {
        next[n.id] = {
          cisOs: Math.max(95, prev[n.id].cisOs),
          cisControl: Math.max(96, prev[n.id].cisControl),
          doraCrypto: Math.max(97, prev[n.id].doraCrypto),
          doraResilience: Math.max(96, prev[n.id].doraResilience),
          doraAudit: Math.max(96, prev[n.id].doraAudit),
        };
      });
      return next;
    });
    setDriftByNode(() => {
      const cleared: Record<string, string[]> = {};
      INFRA_NODES.forEach((n) => {
        cleared[n.id] = [];
      });
      return cleared;
    });
    setRemediationNotice(
      `[${formatZuluTime()}] Executed declarative GitOps / Ansible CIS & DORA drift remediation across ${count} drifted infrastructure node${count !== 1 ? 's' : ''}.`
    );
  };

  const handleExportCsv = () => {
    const header = [
      'Node',
      'Platform',
      'CIS_OS_eBPF',
      'CIS_Control_Plane',
      'DORA_Art9_Crypto',
      'DORA_Art11_Resilience',
      'DORA_Art17_Audit',
      'Drift_Count',
    ];
    const rows = INFRA_NODES.map((n) => {
      const s = scoresByNode[n.id];
      return [
        n.label,
        n.platformLabel,
        s.cisOs,
        s.cisControl,
        s.doraCrypto,
        s.doraResilience,
        s.doraAudit,
        driftByNode[n.id]?.length ?? 0,
      ].join(',');
    });
    const blob = new Blob([[header.join(','), ...rows].join('\n')], {
      type: 'text/csv;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `regulatory-compliance-cis-dora-heatmap-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const cellWidth = visibleNodes.length <= 3 ? 120 : visibleNodes.length <= 5 ? 88 : 58;

  return (
    <section
      aria-label="Regulatory Compliance Heatmap for OpenStack, Ceph, and Kubernetes"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                driftedNodeIds.length > 0
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {driftedNodeIds.length > 0
                ? `${driftedNodeIds.length} Nodes With Configuration Drift`
                : 'Zero Configuration Drift Across Fleet'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              Fleet Compliance {compositeCompliancePct}%
            </span>
            <span aria-hidden="true">·</span>
            <span>OpenStack · Ceph · Kubernetes</span>
            <span aria-hidden="true">·</span>
            <span>CIS Benchmarks &amp; EU DORA</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Regulatory Compliance Heatmap — CIS Benchmarks &amp; DORA Drift Matrix</span>
          </h2>
          <p className="text-xs text-slate-400">
            Cross-platform security posture across OpenStack controllers, Ceph storage nodes, and
            OpenShift/Kubernetes clusters—highlighting configuration drift with dashed amber markers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {driftedNodeIds.length > 0 && (
            <button
              type="button"
              onClick={handleRemediateAllDrift}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Remediate All Drift ({driftedNodeIds.length})</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {/* Platform / Drift Filter Tabs */}
      <div
        role="group"
        aria-label="Filter compliance heatmap by platform or drift status"
        className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
      >
        {(
          [
            { id: 'ALL', label: `All Platforms (${INFRA_NODES.length})` },
            { id: 'OPENSTACK', label: 'OpenStack (3)' },
            { id: 'CEPH', label: 'Ceph (3)' },
            { id: 'KUBERNETES', label: 'Kubernetes (3)' },
            { id: 'DRIFT_ONLY', label: `Config Drift (${driftedNodeIds.length})` },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setPlatformFilter(tab.id)}
            className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
              platformFilter === tab.id
                ? 'bg-slate-800 text-cyan-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {remediationNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{remediationNotice}</span>
        </div>
      )}

      {/* Recharts Heatmap + Node Drift Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-slate-300">
              Click any node cell to inspect CIS/DORA findings (cells marked &ldquo;!&rdquo; indicate drift)
            </span>
            <div className="flex flex-wrap items-center gap-3 text-[10.5px]">
              <span className="text-emerald-300">&ge;92% Compliant</span>
              <span aria-hidden="true">·</span>
              <span className="text-cyan-300">82–91% Watch</span>
              <span aria-hidden="true">·</span>
              <span className="text-amber-300">72–81% Drift</span>
              <span aria-hidden="true">·</span>
              <span className="text-rose-300">&lt;72% Critical</span>
            </div>
          </div>

          {visibleNodes.length === 0 ? (
            <div className="py-12 text-center space-y-2.5">
              <div className="text-xs font-semibold text-emerald-300">
                Zero configuration drift remaining across OpenStack, Ceph, and Kubernetes.
              </div>
              <button
                type="button"
                onClick={() => setPlatformFilter('ALL')}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-200 cursor-pointer"
              >
                Show All Platforms
              </button>
            </div>
          ) : (
            <div className="h-[275px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ScatterChart margin={{ top: 14, right: 16, bottom: 20, left: 6 }}>
                  <XAxis
                    type="number"
                    dataKey="x"
                    domain={[-0.5, visibleNodes.length - 0.5]}
                    ticks={visibleNodes.map((_, idx) => idx)}
                    tickFormatter={(val: number) => visibleNodes[val]?.label ?? ''}
                    stroke="#64748b"
                    tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                    axisLine={{ stroke: '#1e293b' }}
                    tickLine={false}
                  />
                  <YAxis
                    type="number"
                    dataKey="y"
                    domain={[-0.5, CONTROL_DOMAINS.length - 0.5]}
                    ticks={CONTROL_DOMAINS.map((_, idx) => idx)}
                    tickFormatter={(val: number) => CONTROL_DOMAINS[val]?.label ?? ''}
                    width={120}
                    stroke="#64748b"
                    tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
                    axisLine={{ stroke: '#1e293b' }}
                    tickLine={false}
                  />
                  <ZAxis type="number" dataKey="scorePct" range={[100, 100]} />
                  <Tooltip
                    cursor={{ strokeDasharray: '3 3', stroke: '#334155' }}
                    content={<ComplianceHeatmapTooltip />}
                  />
                  <Scatter
                    data={heatmapData}
                    shape={(props: unknown) => {
                      const p = props as {
                        cx?: number;
                        cy?: number;
                        payload?: ComplianceHeatmapDatum;
                      };
                      return (
                        <ComplianceHeatmapCell
                          cx={p.cx}
                          cy={p.cy}
                          payload={p.payload}
                          cellWidth={cellWidth}
                          cellHeight={36}
                          selectedNodeId={selectedNode.id}
                          onSelectNode={(id) => {
                            setSelectedNodeId(id);
                            setRemediationNotice(null);
                          }}
                        />
                      );
                    }}
                  />
                </ScatterChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Right 4 Cols: Selected Node CIS/DORA Drift Inspector */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="pb-2.5 border-b border-slate-800">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold font-mono text-slate-100">
                  {selectedNode.label}
                </span>
                <span
                  className={`text-[11px] font-mono font-bold ${
                    selectedNodeDrifts.length > 0 ? 'text-amber-300' : 'text-emerald-300'
                  }`}
                >
                  {selectedNodeDrifts.length > 0
                    ? `${selectedNodeDrifts.length} DRIFT${selectedNodeDrifts.length > 1 ? 'S' : ''}`
                    : 'COMPLIANT'}
                </span>
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                {selectedNode.platformLabel} · {selectedNode.role}
              </div>
            </div>

            <div className="space-y-2 font-mono text-xs">
              {CONTROL_DOMAINS.map((dom) => {
                const val = selectedNodeScores[dom.key];
                return (
                  <div key={dom.key} className="flex items-center justify-between gap-2">
                    <span className="text-slate-300">{dom.label}</span>
                    <span
                      className={`tabular-nums font-bold ${
                        val >= 92
                          ? 'text-emerald-300'
                          : val >= 82
                          ? 'text-cyan-300'
                          : val >= 72
                          ? 'text-amber-300'
                          : 'text-rose-300'
                      }`}
                    >
                      {val}%
                    </span>
                  </div>
                );
              })}
            </div>

            {selectedNodeDrifts.length > 0 ? (
              <div className="p-2.5 rounded-md bg-amber-950/25 border border-amber-700/60 space-y-1.5 text-xs">
                <div className="font-semibold text-amber-200 flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  <span>Active Configuration Drift Findings</span>
                </div>
                <ul className="space-y-1 text-[11px] text-amber-100/90 leading-snug">
                  {selectedNodeDrifts.map((item) => (
                    <li key={item}>• {item}</li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="p-2.5 rounded-md bg-emerald-950/25 border border-emerald-800/60 text-xs text-emerald-200 flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>All CIS Benchmark &amp; DORA controls verified with zero drift.</span>
              </div>
            )}
          </div>

          {selectedNodeDrifts.length > 0 && (
            <button
              type="button"
              onClick={() => handleRemediateNode(selectedNode)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Remediate Drift on {selectedNode.label}</span>
            </button>
          )}
        </div>
      </div>
    </section>
  );
};
