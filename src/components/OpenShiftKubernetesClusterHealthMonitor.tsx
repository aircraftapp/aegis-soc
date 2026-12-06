import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Boxes,
  CheckCircle2,
  Database,
  Pause,
  Play,
  RefreshCw,
  Server,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

type K8sClusterKey = 'ocp-telco-5g' | 'ocp-finops-dora' | 'k8s-secops-edge';

interface ClusterNodeStatus {
  name: string;
  role: 'control-plane' | 'worker-cnf' | 'worker-gpu' | 'infra';
  kubeletVersion: string;
  status: 'Ready' | 'NotReady' | 'SchedulingDisabled';
  cpuPct: number;
  memoryPct: number;
  podsRunning: number;
  podsCap: number;
}

interface PodRestartLoopRecord {
  id: string;
  podName: string;
  namespace: string;
  nodeName: string;
  restarts: number;
  reason: 'CrashLoopBackOff' | 'OOMKilled' | 'ReadinessProbeFailed' | 'Running';
  exitCode: number;
  lastRestartZ: string;
  detail: string;
}

interface EtcdSamplePoint {
  timeZ: string;
  walFsyncP99Ms: number;
  backendCommitP99Ms: number;
}

interface ClusterPreset {
  key: K8sClusterKey;
  label: string;
  distro: string;
  etcdLeader: string;
  etcdQuorum: string;
  etcdDbSizeGb: number;
  etcdQuotaGb: number;
  nodes: ClusterNodeStatus[];
  pods: PodRestartLoopRecord[];
}

const CLUSTER_PRESETS: Record<K8sClusterKey, ClusterPreset> = {
  'ocp-telco-5g': {
    key: 'ocp-telco-5g',
    label: 'OCP-4.16 Telco 5G CNF',
    distro: 'Red Hat OpenShift 4.16.14 · K8s v1.30',
    etcdLeader: 'etcd-ocp-ctrl-01',
    etcdQuorum: '3 / 3 Healthy',
    etcdDbSizeGb: 2.6,
    etcdQuotaGb: 8.0,
    nodes: [
      { name: 'ocp-ctrl-01', role: 'control-plane', kubeletVersion: 'v1.30.4+ocp', status: 'Ready', cpuPct: 48, memoryPct: 62, podsRunning: 42, podsCap: 110 },
      { name: 'ocp-ctrl-02', role: 'control-plane', kubeletVersion: 'v1.30.4+ocp', status: 'Ready', cpuPct: 44, memoryPct: 59, podsRunning: 39, podsCap: 110 },
      { name: 'ocp-ctrl-03', role: 'control-plane', kubeletVersion: 'v1.30.4+ocp', status: 'Ready', cpuPct: 46, memoryPct: 61, podsRunning: 41, podsCap: 110 },
      { name: 'ocp-cnf-dpdk-01', role: 'worker-cnf', kubeletVersion: 'v1.30.4+ocp', status: 'Ready', cpuPct: 76, memoryPct: 74, podsRunning: 68, podsCap: 110 },
      { name: 'ocp-cnf-dpdk-02', role: 'worker-cnf', kubeletVersion: 'v1.30.4+ocp', status: 'NotReady', cpuPct: 91, memoryPct: 88, podsRunning: 54, podsCap: 110 },
      { name: 'ocp-infra-gw-01', role: 'infra', kubeletVersion: 'v1.30.4+ocp', status: 'Ready', cpuPct: 52, memoryPct: 64, podsRunning: 47, podsCap: 110 },
    ],
    pods: [
      {
        id: 'pod-upf-2',
        podName: 'upf-gtpu-dataplane-7d9f4c-x8k2m',
        namespace: 'telco-5g-core',
        nodeName: 'ocp-cnf-dpdk-02',
        restarts: 14,
        reason: 'OOMKilled',
        exitCode: 137,
        lastRestartZ: formatZuluTime(new Date(Date.now() - 45000)),
        detail: 'HugePage 1Gi memory limit exhausted during GTP-U burst; container terminated with SIGKILL (137).',
      },
      {
        id: 'pod-csi-rbd',
        podName: 'csi-rbdplugin-provisioner-5c4b8-p9m1n',
        namespace: 'ceph-csi-storage',
        nodeName: 'ocp-infra-gw-01',
        restarts: 6,
        reason: 'CrashLoopBackOff',
        exitCode: 1,
        lastRestartZ: formatZuluTime(new Date(Date.now() - 120000)),
        detail: 'Barbican LUKS2 KMS token handshake timed out awaiting SPIRE SVID refresh.',
      },
      {
        id: 'pod-ovn-node',
        podName: 'ovnkube-node-sriov-9k21z',
        namespace: 'openshift-ovn-kubernetes',
        nodeName: 'ocp-cnf-dpdk-02',
        restarts: 4,
        reason: 'ReadinessProbeFailed',
        exitCode: 143,
        lastRestartZ: formatZuluTime(new Date(Date.now() - 210000)),
        detail: 'OVN SB DB probe exceeded 5000ms threshold during chassis reconciliation.',
      },
    ],
  },
  'ocp-finops-dora': {
    key: 'ocp-finops-dora',
    label: 'OCP-4.16 FinOps DORA',
    distro: 'Red Hat OpenShift 4.16.14 · FIPS-140-3',
    etcdLeader: 'etcd-fin-ctrl-02',
    etcdQuorum: '3 / 3 Healthy',
    etcdDbSizeGb: 3.1,
    etcdQuotaGb: 8.0,
    nodes: [
      { name: 'fin-ctrl-01', role: 'control-plane', kubeletVersion: 'v1.30.4+fips', status: 'Ready', cpuPct: 41, memoryPct: 55, podsRunning: 38, podsCap: 110 },
      { name: 'fin-ctrl-02', role: 'control-plane', kubeletVersion: 'v1.30.4+fips', status: 'Ready', cpuPct: 43, memoryPct: 58, podsRunning: 40, podsCap: 110 },
      { name: 'fin-ctrl-03', role: 'control-plane', kubeletVersion: 'v1.30.4+fips', status: 'Ready', cpuPct: 39, memoryPct: 54, podsRunning: 36, podsCap: 110 },
      { name: 'fin-ledger-w01', role: 'worker-cnf', kubeletVersion: 'v1.30.4+fips', status: 'Ready', cpuPct: 68, memoryPct: 71, podsRunning: 64, podsCap: 110 },
      { name: 'fin-ai-gpu-01', role: 'worker-gpu', kubeletVersion: 'v1.30.4+fips', status: 'Ready', cpuPct: 74, memoryPct: 69, podsRunning: 28, podsCap: 80 },
    ],
    pods: [
      {
        id: 'pod-ledger-sync',
        podName: 'sepa-settlement-grpc-6b7c9-q2v4w',
        namespace: 'finops-payments',
        nodeName: 'fin-ledger-w01',
        restarts: 5,
        reason: 'CrashLoopBackOff',
        exitCode: 1,
        lastRestartZ: formatZuluTime(new Date(Date.now() - 95000)),
        detail: 'Strict mTLS sidecar rejected peer certificate lacking X25519MLKEM768 extension.',
      },
    ],
  },
  'k8s-secops-edge': {
    key: 'k8s-secops-edge',
    label: 'K8s 1.31 SecOps Edge',
    distro: 'Hardened Upstream K8s v1.31.2 · Cilium eBPF',
    etcdLeader: 'etcd-soc-01',
    etcdQuorum: '3 / 3 Healthy',
    etcdDbSizeGb: 1.4,
    etcdQuotaGb: 8.0,
    nodes: [
      { name: 'soc-ctrl-01', role: 'control-plane', kubeletVersion: 'v1.31.2', status: 'Ready', cpuPct: 34, memoryPct: 49, podsRunning: 31, podsCap: 110 },
      { name: 'soc-ctrl-02', role: 'control-plane', kubeletVersion: 'v1.31.2', status: 'Ready', cpuPct: 32, memoryPct: 47, podsRunning: 29, podsCap: 110 },
      { name: 'soc-ctrl-03', role: 'control-plane', kubeletVersion: 'v1.31.2', status: 'Ready', cpuPct: 35, memoryPct: 50, podsRunning: 30, podsCap: 110 },
      { name: 'soc-gpu-infer-01', role: 'worker-gpu', kubeletVersion: 'v1.31.2', status: 'Ready', cpuPct: 62, memoryPct: 66, podsRunning: 44, podsCap: 110 },
    ],
    pods: [],
  },
};

function buildInitialEtcdSeries(clusterKey: K8sClusterKey): EtcdSamplePoint[] {
  const now = Date.now();
  const baseWal = clusterKey === 'ocp-telco-5g' ? 5.6 : clusterKey === 'ocp-finops-dora' ? 4.4 : 2.9;
  return Array.from({ length: 10 }, (_, idx) => ({
    timeZ: formatZuluTime(new Date(now - (9 - idx) * 4500)),
    walFsyncP99Ms: Number((baseWal + Math.sin(idx * 0.8) * 1.4).toFixed(2)),
    backendCommitP99Ms: Number((baseWal * 1.35 + Math.cos(idx * 0.7) * 1.8).toFixed(2)),
  }));
}

export const OpenShiftKubernetesClusterHealthMonitor: React.FC = () => {
  const [selectedCluster, setSelectedCluster] = useState<K8sClusterKey>('ocp-telco-5g');
  const [nodesByCluster, setNodesByCluster] = useState<Record<K8sClusterKey, ClusterNodeStatus[]>>({
    'ocp-telco-5g': CLUSTER_PRESETS['ocp-telco-5g'].nodes,
    'ocp-finops-dora': CLUSTER_PRESETS['ocp-finops-dora'].nodes,
    'k8s-secops-edge': CLUSTER_PRESETS['k8s-secops-edge'].nodes,
  });
  const [podsByCluster, setPodsByCluster] = useState<Record<K8sClusterKey, PodRestartLoopRecord[]>>({
    'ocp-telco-5g': CLUSTER_PRESETS['ocp-telco-5g'].pods,
    'ocp-finops-dora': CLUSTER_PRESETS['ocp-finops-dora'].pods,
    'k8s-secops-edge': CLUSTER_PRESETS['k8s-secops-edge'].pods,
  });
  const [etcdSeries, setEtcdSeries] = useState<EtcdSamplePoint[]>(() =>
    buildInitialEtcdSeries('ocp-telco-5g')
  );
  const [etcdDbGb, setEtcdDbGb] = useState<number>(CLUSTER_PRESETS['ocp-telco-5g'].etcdDbSizeGb);
  const [isStreaming, setIsStreaming] = useState(true);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const preset = CLUSTER_PRESETS[selectedCluster];
  const nodes = nodesByCluster[selectedCluster];
  const pods = podsByCluster[selectedCluster];

  useEffect(() => {
    setEtcdSeries(buildInitialEtcdSeries(selectedCluster));
    setEtcdDbGb(CLUSTER_PRESETS[selectedCluster].etcdDbSizeGb);
    setActionNotice(null);
  }, [selectedCluster]);

  // Live etcd WAL fsync & backend commit latency polling
  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const nowZ = formatZuluTime();
      setEtcdSeries((prev) => {
        const last = prev[prev.length - 1] ?? {
          timeZ: nowZ,
          walFsyncP99Ms: 4.5,
          backendCommitP99Ms: 6.2,
        };
        const nextWal = Number(
          Math.max(1.4, Math.min(18.5, last.walFsyncP99Ms + (Math.random() - 0.48) * 1.1)).toFixed(2)
        );
        const nextCommit = Number(
          Math.max(2.1, Math.min(24.0, last.backendCommitP99Ms + (Math.random() - 0.48) * 1.4)).toFixed(2)
        );
        return [...prev.slice(-11), { timeZ: nowZ, walFsyncP99Ms: nextWal, backendCommitP99Ms: nextCommit }];
      });
    }, 4000);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const readyNodes = useMemo(() => nodes.filter((n) => n.status === 'Ready').length, [nodes]);
  const activeCrashLoops = useMemo(
    () => pods.filter((p) => p.reason !== 'Running'),
    [pods]
  );
  const latestEtcd = etcdSeries[etcdSeries.length - 1] ?? {
    timeZ: formatZuluTime(),
    walFsyncP99Ms: 4.2,
    backendCommitP99Ms: 6.1,
  };

  const handleRecoverNode = (nodeName: string) => {
    setNodesByCluster((prev) => ({
      ...prev,
      [selectedCluster]: prev[selectedCluster].map((n) =>
        n.name === nodeName
          ? {
              ...n,
              status: 'Ready',
              cpuPct: Math.min(n.cpuPct, 64),
              memoryPct: Math.min(n.memoryPct, 68),
            }
          : n
      ),
    }));
    setActionNotice(
      `[${formatZuluTime()}] Reconciled kubelet & OVN-Kubernetes CNI daemon on ${nodeName} — node status returned to Ready.`
    );
  };

  const handleRemediatePodLoop = (pod: PodRestartLoopRecord) => {
    setPodsByCluster((prev) => ({
      ...prev,
      [selectedCluster]: prev[selectedCluster].map((p) =>
        p.id === pod.id
          ? {
              ...p,
              reason: 'Running',
              exitCode: 0,
              lastRestartZ: formatZuluTime(),
              detail: 'Patched container memory/probe limits & triggered clean rolling restart — 1/1 Ready.',
            }
          : p
      ),
    }));
    setActionNotice(
      `[${formatZuluTime()}] Patched limits & restarted ${pod.namespace}/${pod.podName} — CrashLoopBackOff resolved.`
    );
  };

  const handleDefragEtcd = () => {
    const nowZ = formatZuluTime();
    setEtcdDbGb((prev) => Number(Math.max(0.9, prev * 0.68).toFixed(2)));
    setEtcdSeries((prev) => [
      ...prev.slice(-11),
      { timeZ: nowZ, walFsyncP99Ms: 2.3, backendCommitP99Ms: 3.4 },
    ]);
    setActionNotice(
      `[${nowZ}] Completed online etcd compaction, defragmentation & encrypted Raft snapshot across ${preset.etcdQuorum}.`
    );
  };

  const handleSimulateCrashLoop = () => {
    const nowZ = formatZuluTime();
    const injected: PodRestartLoopRecord = {
      id: `pod-sim-${Date.now()}`,
      podName: `spire-workload-agent-${Math.random().toString(36).slice(2, 6)}`,
      namespace: 'zero-trust-mesh',
      nodeName: nodes[nodes.length - 1]?.name ?? 'worker-01',
      restarts: 9,
      reason: 'CrashLoopBackOff',
      exitCode: 137,
      lastRestartZ: nowZ,
      detail: 'Simulated OOMKilled restart loop during spike in X.509 SVID issuance.',
    };
    setPodsByCluster((prev) => ({
      ...prev,
      [selectedCluster]: [injected, ...prev[selectedCluster]],
    }));
    setActionNotice(null);
  };

  return (
    <section
      aria-label="OpenShift and Kubernetes Cluster Health Monitor"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                readyNodes === nodes.length && activeCrashLoops.length === 0
                  ? 'text-emerald-300 font-semibold'
                  : 'text-amber-300 font-semibold'
              }
            >
              Nodes {readyNodes}/{nodes.length} Ready
            </span>
            <span aria-hidden="true">·</span>
            <span
              className={`tabular-nums ${
                activeCrashLoops.length > 0 ? 'text-rose-300 font-semibold' : 'text-emerald-300'
              }`}
            >
              {activeCrashLoops.length} Pod Restart Loop{activeCrashLoops.length !== 1 ? 's' : ''}
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300">etcd {preset.etcdQuorum}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              WAL fsync {latestEtcd.walFsyncP99Ms.toFixed(2)} ms
            </span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Boxes className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>OpenShift / Kubernetes Cluster Health — Nodes, Pod Restart Loops &amp; etcd</span>
          </h2>
          <p className="text-xs text-slate-400">
            {preset.distro} · Real-time container control-plane visibility complementing OpenStack
            IaaS controllers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Cluster Switcher */}
          <div
            role="group"
            aria-label="Select OpenShift or Kubernetes cluster"
            className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(Object.values(CLUSTER_PRESETS) as ClusterPreset[]).map((c) => (
              <button
                key={c.key}
                type="button"
                onClick={() => setSelectedCluster(c.key)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  selectedCluster === c.key
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {c.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setIsStreaming((s) => !s)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer whitespace-nowrap"
          >
            {isStreaming ? (
              <Pause className="w-3 h-3 text-amber-400" />
            ) : (
              <Play className="w-3 h-3 text-emerald-400" />
            )}
            <span>{isStreaming ? 'Pause' : 'Live'}</span>
          </button>

          <button
            type="button"
            onClick={handleSimulateCrashLoop}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-[11px] font-mono text-amber-200 cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate CrashLoop</span>
          </button>
        </div>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {/* Top Grid: Node Readiness Matrix (7 Cols) + etcd Cluster Health & WAL Latency Chart (5 Cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Node Readiness */}
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-100 flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-cyan-400" />
              <span>Cluster Node Readiness &amp; Allocatable Pressure</span>
            </h3>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {readyNodes}/{nodes.length} Ready
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10.5px] font-mono text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Node &amp; Role</th>
                  <th className="py-2 pr-3">CPU / RAM</th>
                  <th className="py-2 pr-3">Pods</th>
                  <th className="py-2 pr-3">Condition</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                {nodes.map((node) => (
                  <tr key={node.name} className="hover:bg-slate-900/60">
                    <td className="py-2.5 pr-3">
                      <div className="text-slate-100 font-semibold">{node.name}</div>
                      <div className="text-[10px] text-slate-500">
                        {node.role} · {node.kubeletVersion}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 tabular-nums">
                      <span className={node.cpuPct >= 85 ? 'text-amber-300 font-semibold' : 'text-cyan-300'}>
                        CPU {node.cpuPct}%
                      </span>
                      <span className="text-slate-600"> · </span>
                      <span className={node.memoryPct >= 85 ? 'text-amber-300 font-semibold' : 'text-violet-300'}>
                        RAM {node.memoryPct}%
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-300">
                      {node.podsRunning}/{node.podsCap}
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      {node.status === 'Ready' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-300">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>Ready</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-300 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>{node.status}</span>
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 text-right">
                      {node.status !== 'Ready' ? (
                        <button
                          type="button"
                          onClick={() => handleRecoverNode(node.name)}
                          className="px-2 py-1 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-[10.5px] cursor-pointer whitespace-nowrap"
                        >
                          Recover Node
                        </button>
                      ) : (
                        <span className="text-[10.5px] text-slate-500">Nominal</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* etcd Cluster Health & WAL Latency */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-3">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-100 flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5 text-cyan-400" />
                <span>etcd Cluster Health &amp; Raft WAL Latency</span>
              </h3>
              <button
                type="button"
                onClick={handleDefragEtcd}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[10.5px] font-mono text-cyan-200 cursor-pointer whitespace-nowrap"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Defrag &amp; Snapshot</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 pb-2 border-b border-slate-800">
              <span>Leader: <strong className="text-slate-200">{preset.etcdLeader}</strong></span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-300">{preset.etcdQuorum}</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                DB {etcdDbGb.toFixed(1)}/{preset.etcdQuotaGb.toFixed(1)} GB
              </span>
            </div>

            <div className="h-[185px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={etcdSeries} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 9.5 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} unit="ms" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '10.5px' }} />
                  <ReferenceLine
                    y={10}
                    stroke="#f59e0b"
                    strokeDasharray="4 4"
                    label={{
                      value: 'SLO 10ms',
                      position: 'insideTopRight',
                      fill: '#fbbf24',
                      fontSize: 9.5,
                    }}
                  />
                  <Line
                    type="monotone"
                    dataKey="walFsyncP99Ms"
                    name="WAL fsync p99 (ms)"
                    stroke="#22d3ee"
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="backendCommitP99Ms"
                    name="Backend commit p99 (ms)"
                    stroke="#a78bfa"
                    strokeWidth={2}
                    dot={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Strip: Active Pod Restart Loops */}
      <div className="p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-slate-100 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-amber-400" />
            <span>Pod Restart Loops &amp; Container Crash Diagnostics</span>
          </h3>
          <span className="text-[11px] font-mono text-slate-400">
            Monitors CrashLoopBackOff · OOMKilled (137) · Readiness Probe Failures
          </span>
        </div>

        {pods.length === 0 ? (
          <div className="py-5 text-center text-xs text-emerald-300 font-mono">
            Zero pod restart loops detected across all namespaces in {preset.label}.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10.5px] font-mono text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Pod &amp; Namespace</th>
                  <th className="py-2 pr-3">Node</th>
                  <th className="py-2 pr-3">Restarts / Exit</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2 pr-3">Diagnostic Summary</th>
                  <th className="py-2 text-right">Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                {pods.map((pod) => {
                  const isHealthy = pod.reason === 'Running';
                  return (
                    <tr key={pod.id} className="hover:bg-slate-900/60">
                      <td className="py-2.5 pr-3">
                        <div className="text-slate-100 font-semibold">{pod.podName}</div>
                        <div className="text-[10px] text-slate-500">
                          ns/{pod.namespace} · {pod.lastRestartZ}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">{pod.nodeName}</td>
                      <td className="py-2.5 pr-3 tabular-nums whitespace-nowrap">
                        <span className={isHealthy ? 'text-slate-300' : 'text-rose-300 font-bold'}>
                          {pod.restarts}x
                        </span>
                        <span className="text-slate-600"> · </span>
                        <span className="text-slate-400">code {pod.exitCode}</span>
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <span
                          className={
                            isHealthy
                              ? 'text-emerald-300 font-semibold'
                              : pod.reason === 'OOMKilled' || pod.reason === 'CrashLoopBackOff'
                              ? 'text-rose-300 font-semibold'
                              : 'text-amber-300 font-semibold'
                          }
                        >
                          {pod.reason}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 font-sans text-xs text-slate-400 max-w-md">
                        {pod.detail}
                      </td>
                      <td className="py-2.5 text-right">
                        {!isHealthy ? (
                          <button
                            type="button"
                            onClick={() => handleRemediatePodLoop(pod)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-[10.5px] cursor-pointer whitespace-nowrap"
                          >
                            <Wrench className="w-3 h-3" />
                            <span>Patch &amp; Restart</span>
                          </button>
                        ) : (
                          <span className="text-[10.5px] text-emerald-300">Recovered</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
