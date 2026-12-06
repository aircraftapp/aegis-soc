import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

type InfraPlatform = 'OpenStack' | 'Kubernetes';
type NodeComplianceState = 'HARDENED' | 'DRIFT';

interface InfrastructureComplianceNode {
  id: string;
  hostname: string;
  platform: InfraPlatform;
  role: string;
  cluster: string;
  doraArticle: string;
  cisControl: string;
  state: NodeComplianceState;
  driftDetail: string;
  lastCheckedZ: string;
}

const INITIAL_INFRA_NODES: InfrastructureComplianceNode[] = [
  // OpenStack Infrastructure (12 nodes: 10 hardened, 2 config drift)
  {
    id: 'os-ctrl-01',
    hostname: 'os-ctrl-par-01',
    platform: 'OpenStack',
    role: 'Keystone / Nova API Controller',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-OS-2.1.4',
    state: 'HARDENED',
    driftDetail: 'mTLS 1.3 enforced · Fernet key rotation verified',
    lastCheckedZ: '14:20:08Z',
  },
  {
    id: 'os-ctrl-02',
    hostname: 'os-ctrl-par-02',
    platform: 'OpenStack',
    role: 'MariaDB Galera / RabbitMQ Quorum',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-OS-2.4.1',
    state: 'HARDENED',
    driftDetail: 'Encrypted Galera replication & TLS AMQP active',
    lastCheckedZ: '14:20:08Z',
  },
  {
    id: 'os-ctrl-03',
    hostname: 'os-ctrl-par-03',
    platform: 'OpenStack',
    role: 'Neutron OVN Northbound Controller',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-OS-3.2.2',
    state: 'HARDENED',
    driftDetail: 'OVN RBAC & Geneve IPsec policy compliant',
    lastCheckedZ: '14:20:09Z',
  },
  {
    id: 'os-cmp-01',
    hostname: 'nova-compute-r1-01',
    platform: 'OpenStack',
    role: 'Nova KVM / Libvirt Compute',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-OS-4.1.7',
    state: 'HARDENED',
    driftDetail: 'sVirt SELinux enforcing · libvirtd TLS mutual auth',
    lastCheckedZ: '14:20:10Z',
  },
  {
    id: 'os-cmp-02',
    hostname: 'nova-compute-r1-02',
    platform: 'OpenStack',
    role: 'Nova KVM / Libvirt Compute',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-OS-4.1.7',
    state: 'HARDENED',
    driftDetail: 'AppArmor / sVirt baseline verified',
    lastCheckedZ: '14:20:10Z',
  },
  {
    id: 'os-cmp-03',
    hostname: 'nova-compute-r2-03',
    platform: 'OpenStack',
    role: 'Nova KVM / SR-IOV Compute',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(3)',
    cisControl: 'CIS-OS-4.3.2',
    state: 'DRIFT',
    driftDetail: 'nova.conf allow_resize_to_same_host=true & stale TLSv1.2 cipher in qemu.conf',
    lastCheckedZ: '14:20:11Z',
  },
  {
    id: 'os-cmp-04',
    hostname: 'nova-compute-r2-04',
    platform: 'OpenStack',
    role: 'Nova KVM / DPDK Compute',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-OS-4.2.5',
    state: 'HARDENED',
    driftDetail: 'vTPM 2.0 attestation & ephemeral disk LUKS active',
    lastCheckedZ: '14:20:11Z',
  },
  {
    id: 'os-net-01',
    hostname: 'neutron-gw-fra-01',
    platform: 'OpenStack',
    role: 'Neutron L3 Edge Gateway',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 10(1)',
    cisControl: 'CIS-OS-3.4.6',
    state: 'HARDENED',
    driftDetail: 'Strict ingress security-group audit logging active',
    lastCheckedZ: '14:20:12Z',
  },
  {
    id: 'os-net-02',
    hostname: 'neutron-gw-fra-02',
    platform: 'OpenStack',
    role: 'Neutron OVN Chassis Gateway',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-OS-3.5.1',
    state: 'DRIFT',
    driftDetail: 'OVN chassis Geneve tunnel MTU mismatch (1450 vs 9000) & unsigned metadata proxy header',
    lastCheckedZ: '14:20:12Z',
  },
  {
    id: 'os-blk-01',
    hostname: 'cinder-vol-01',
    platform: 'OpenStack',
    role: 'Cinder RBD Volume Service',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 12(1)',
    cisControl: 'CIS-OS-5.1.3',
    state: 'HARDENED',
    driftDetail: 'Barbican KMS volume encryption & snapshot checksum active',
    lastCheckedZ: '14:20:13Z',
  },
  {
    id: 'os-blk-02',
    hostname: 'cinder-vol-02',
    platform: 'OpenStack',
    role: 'Cinder Backup Coordinator',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 12(2)',
    cisControl: 'CIS-OS-5.2.1',
    state: 'HARDENED',
    driftDetail: 'Off-site immutable backup policy verified',
    lastCheckedZ: '14:20:13Z',
  },
  {
    id: 'os-img-01',
    hostname: 'glance-reg-01',
    platform: 'OpenStack',
    role: 'Glance Signed Image Registry',
    cluster: 'openstack-eu-west-1',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-OS-6.1.2',
    state: 'HARDENED',
    driftDetail: 'Cryptographic image signature verification enforced',
    lastCheckedZ: '14:20:14Z',
  },

  // Kubernetes / OpenShift Infrastructure (12 nodes: 10 hardened, 2 config drift)
  {
    id: 'k8s-cp-01',
    hostname: 'ocp-master-par-01',
    platform: 'Kubernetes',
    role: 'Kube-APIServer / etcd Leader',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-K8S-1.2.15',
    state: 'HARDENED',
    driftDetail: 'etcd encryption-at-rest AES-GCM & audit-policy active',
    lastCheckedZ: '14:20:14Z',
  },
  {
    id: 'k8s-cp-02',
    hostname: 'ocp-master-par-02',
    platform: 'Kubernetes',
    role: 'Kube-Controller / etcd Member',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-K8S-2.2',
    state: 'HARDENED',
    driftDetail: 'Peer client-cert-auth & TLS 1.3 cipher suite verified',
    lastCheckedZ: '14:20:14Z',
  },
  {
    id: 'k8s-cp-03',
    hostname: 'ocp-master-par-03',
    platform: 'Kubernetes',
    role: 'Kube-Scheduler / etcd Member',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-K8S-1.4.1',
    state: 'HARDENED',
    driftDetail: 'Profiling disabled & TLS bound to loopback control plane',
    lastCheckedZ: '14:20:15Z',
  },
  {
    id: 'k8s-wrk-01',
    hostname: 'ocp-worker-cnf-01',
    platform: 'Kubernetes',
    role: '5G CNF / Cilium eBPF Worker',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-K8S-4.2.6',
    state: 'HARDENED',
    driftDetail: 'Kubelet protect-kernel-defaults=true & seccomp enforced',
    lastCheckedZ: '14:20:15Z',
  },
  {
    id: 'k8s-wrk-02',
    hostname: 'ocp-worker-cnf-02',
    platform: 'Kubernetes',
    role: '5G CNF / Cilium eBPF Worker',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-K8S-4.2.6',
    state: 'HARDENED',
    driftDetail: 'Read-only rootfs & PodSecurity restricted profile active',
    lastCheckedZ: '14:20:15Z',
  },
  {
    id: 'k8s-wrk-03',
    hostname: 'ocp-worker-app-03',
    platform: 'Kubernetes',
    role: 'Payment Core Application Worker',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-K8S-5.2.6',
    state: 'DRIFT',
    driftDetail: 'PodSecurity exemption detected: allowPrivilegeEscalation=true on legacy telemetry sidecar',
    lastCheckedZ: '14:20:16Z',
  },
  {
    id: 'k8s-wrk-04',
    hostname: 'ocp-worker-app-04',
    platform: 'Kubernetes',
    role: 'Payment Core Application Worker',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(4)',
    cisControl: 'CIS-K8S-5.2.2',
    state: 'HARDENED',
    driftDetail: 'Non-root UID enforcement & signed Cosign images verified',
    lastCheckedZ: '14:20:16Z',
  },
  {
    id: 'k8s-wrk-05',
    hostname: 'ocp-worker-ai-05',
    platform: 'Kubernetes',
    role: 'XDR Analytics Worker',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 10(2)',
    cisControl: 'CIS-K8S-5.3.2',
    state: 'HARDENED',
    driftDetail: 'Default-deny NetworkPolicy & eBPF L7 audit active',
    lastCheckedZ: '14:20:16Z',
  },
  {
    id: 'k8s-wrk-06',
    hostname: 'ocp-worker-edge-06',
    platform: 'Kubernetes',
    role: 'Edge Ingress / Envoy Gateway',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-K8S-4.2.10',
    state: 'DRIFT',
    driftDetail: 'Kubelet rotateCertificates disabled & XDP ingress drop counter policy out of sync with CIS baseline',
    lastCheckedZ: '14:20:17Z',
  },
  {
    id: 'k8s-wrk-07',
    hostname: 'ocp-worker-db-07',
    platform: 'Kubernetes',
    role: 'Stateful Storage / CSI Worker',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 12(1)',
    cisControl: 'CIS-K8S-5.7.3',
    state: 'HARDENED',
    driftDetail: 'CSI Ceph RBD encrypted PVC mount & FIPS kernel active',
    lastCheckedZ: '14:20:17Z',
  },
  {
    id: 'k8s-ing-01',
    hostname: 'ocp-ingress-fra-01',
    platform: 'Kubernetes',
    role: 'MTLS Ingress Controller',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-K8S-5.3.2',
    state: 'HARDENED',
    driftDetail: 'Strict mTLS SPIFFE/SPIRE leaf cert rotation (15m) active',
    lastCheckedZ: '14:20:18Z',
  },
  {
    id: 'k8s-ing-02',
    hostname: 'ocp-ingress-fra-02',
    platform: 'Kubernetes',
    role: 'PQC Backbone Mesh Gateway',
    cluster: 'ocp-prod-eu-01',
    doraArticle: 'DORA Art. 9(2)',
    cisControl: 'CIS-K8S-5.3.2',
    state: 'HARDENED',
    driftDetail: 'ML-KEM-768 hybrid TLS 1.3 ingress termination verified',
    lastCheckedZ: '14:20:18Z',
  },
];

const DRIFT_SCENARIOS: Record<InfraPlatform, string[]> = {
  OpenStack: [
    'Unencrypted RabbitMQ heartbeat fallback detected on controller transport',
    'nova.conf live_migration_scheme drifted from TLS to plain TCP',
    'Neutron metadata agent shared secret rotation overdue (>90d)',
  ],
  Kubernetes: [
    'Kubelet anonymous-auth flag drifted from false on worker node',
    'Privileged DaemonSet admission override detected outside GitOps manifest',
    'etcd peer certificate approaching expiry without auto-rotation lock',
  ],
};

interface ReadinessGaugeCardProps {
  title: string;
  subtitle: string;
  hardened: number;
  drifted: number;
  targetPct: number;
}

const ReadinessGaugeCard: React.FC<ReadinessGaugeCardProps> = ({
  title,
  subtitle,
  hardened,
  drifted,
  targetPct,
}) => {
  const total = Math.max(1, hardened + drifted);
  const readinessPct = Number(((hardened / total) * 100).toFixed(1));
  const meetsTarget = readinessPct >= targetPct;

  const gaugeData = [
    { name: 'Hardened Nodes', value: hardened, color: meetsTarget ? '#10b981' : '#22d3ee' },
    { name: 'Non-Compliant (Drift)', value: drifted, color: '#f43f5e' },
  ];

  const statusText =
    drifted === 0 ? 'HARDENED' : meetsTarget ? 'COMPLIANT' : 'DRIFT DETECTED';
  const statusColor =
    drifted === 0
      ? 'text-emerald-300'
      : meetsTarget
      ? 'text-cyan-300'
      : 'text-rose-300';

  return (
    <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 flex flex-col justify-between gap-2">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="text-xs font-semibold text-slate-100">{title}</div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5">{subtitle}</div>
        </div>
        <span className={`text-[10.5px] font-mono font-bold shrink-0 ${statusColor}`}>
          {statusText}
        </span>
      </div>

      {/* Recharts Semi-Circular Gauge */}
      <div className="relative h-36 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={gaugeData}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="84%"
              startAngle={180}
              endAngle={0}
              innerRadius="68%"
              outerRadius="96%"
              paddingAngle={drifted > 0 && hardened > 0 ? 3 : 0}
              stroke="none"
              isAnimationActive={true}
              animationDuration={450}
            >
              {gaugeData.map((entry) => (
                <Cell key={entry.name} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: '#020617',
                borderColor: '#1e293b',
                borderRadius: '6px',
                fontSize: '11px',
                fontFamily: 'monospace',
                color: '#e2e8f0',
              }}
              formatter={(value, name) => {
                const numericVal = typeof value === 'number' ? value : Number(value ?? 0);
                return [
                  `${numericVal} node${numericVal === 1 ? '' : 's'} (${((numericVal / total) * 100).toFixed(1)}%)`,
                  String(name ?? ''),
                ];
              }}
            />
          </PieChart>
        </ResponsiveContainer>

        <div className="pointer-events-none absolute inset-x-0 bottom-2 flex flex-col items-center">
          <div
            className={`text-2xl font-bold font-mono tabular-nums leading-none ${
              drifted === 0
                ? 'text-emerald-300'
                : meetsTarget
                ? 'text-cyan-300'
                : 'text-amber-300'
            }`}
          >
            {readinessPct.toFixed(1)}%
          </div>
          <div className="text-[10.5px] font-mono text-slate-400 tabular-nums mt-1">
            {hardened}/{total} Hardened
          </div>
        </div>
      </div>

      {/* Explicit Hardened vs Non-Compliant Footer */}
      <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono">
        <span className="text-emerald-300 tabular-nums">
          Hardened: {hardened}
        </span>
        <span className="text-slate-600" aria-hidden="true">
          ·
        </span>
        <span className={drifted > 0 ? 'text-rose-300 font-semibold tabular-nums' : 'text-slate-400 tabular-nums'}>
          Drift: {drifted}
        </span>
        <span className="text-slate-600" aria-hidden="true">
          ·
        </span>
        <span className="text-slate-400 tabular-nums">SLA &ge;{targetPct}%</span>
      </div>
    </div>
  );
};

export const DoraComplianceReadinessGauge: React.FC = () => {
  const [nodes, setNodes] = useState<InfrastructureComplianceNode[]>(INITIAL_INFRA_NODES);
  const [platformFilter, setPlatformFilter] = useState<'ALL' | InfraPlatform>('ALL');
  const [showAllNodes, setShowAllNodes] = useState<boolean>(false);
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [lastAuditZ, setLastAuditZ] = useState<string>(() => formatZuluTime());
  const [remediationLog, setRemediationLog] = useState<string | null>(null);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const nowZ = formatZuluTime();
      setLastAuditZ(nowZ);
      setNodes((prev) =>
        prev.map((node) => ({
          ...node,
          lastCheckedZ: nowZ,
        }))
      );
    }, 5000);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const stats = useMemo(() => {
    const osNodes = nodes.filter((n) => n.platform === 'OpenStack');
    const k8sNodes = nodes.filter((n) => n.platform === 'Kubernetes');

    const osHardened = osNodes.filter((n) => n.state === 'HARDENED').length;
    const osDrifted = osNodes.length - osHardened;

    const k8sHardened = k8sNodes.filter((n) => n.state === 'HARDENED').length;
    const k8sDrifted = k8sNodes.length - k8sHardened;

    const totalHardened = osHardened + k8sHardened;
    const totalDrifted = osDrifted + k8sDrifted;
    const totalReadinessPct = Number(((totalHardened / Math.max(1, nodes.length)) * 100).toFixed(1));

    return {
      osHardened,
      osDrifted,
      k8sHardened,
      k8sDrifted,
      totalHardened,
      totalDrifted,
      totalReadinessPct,
    };
  }, [nodes]);

  const visibleNodes = useMemo(() => {
    return nodes.filter((n) => {
      if (platformFilter !== 'ALL' && n.platform !== platformFilter) return false;
      if (!showAllNodes && n.state !== 'DRIFT') return false;
      return true;
    });
  }, [nodes, platformFilter, showAllNodes]);

  const handleHardenNode = (nodeId: string) => {
    const nowZ = formatZuluTime();
    const target = nodes.find((n) => n.id === nodeId);
    setNodes((prev) =>
      prev.map((n) =>
        n.id === nodeId
          ? {
              ...n,
              state: 'HARDENED',
              driftDetail: `CIS & ${n.doraArticle} baseline reconciled via Ansible/GitOps policy controller`,
              lastCheckedZ: nowZ,
            }
          : n
      )
    );
    setLastAuditZ(nowZ);
    if (target) {
      setRemediationLog(
        `[${nowZ}] Remediated configuration drift on ${target.hostname} (${target.platform}) — DORA readiness ratio updated.`
      );
    }
  };

  const handleHardenAll = () => {
    const nowZ = formatZuluTime();
    const driftCount = nodes.filter((n) => n.state === 'DRIFT').length;
    if (driftCount === 0) return;

    setNodes((prev) =>
      prev.map((n) =>
        n.state === 'DRIFT'
          ? {
              ...n,
              state: 'HARDENED',
              driftDetail: `Automated CIS & ${n.doraArticle} hardening playbook applied`,
              lastCheckedZ: nowZ,
            }
          : n
      )
    );
    setLastAuditZ(nowZ);
    setRemediationLog(
      `[${nowZ}] Reconciled ${driftCount} drifted OpenStack & Kubernetes node${driftCount === 1 ? '' : 's'} — fleet DORA readiness restored to 100.0%.`
    );
  };

  const handleSimulateDrift = () => {
    const hardenedCandidates = nodes.filter(
      (n) => n.state === 'HARDENED' && (platformFilter === 'ALL' || n.platform === platformFilter)
    );
    if (hardenedCandidates.length === 0) return;

    const chosen = hardenedCandidates[Math.floor(Math.random() * hardenedCandidates.length)];
    const scenarios = DRIFT_SCENARIOS[chosen.platform];
    const reason = scenarios[Math.floor(Math.random() * scenarios.length)];
    const nowZ = formatZuluTime();

    setNodes((prev) =>
      prev.map((n) =>
        n.id === chosen.id
          ? {
              ...n,
              state: 'DRIFT',
              driftDetail: reason,
              lastCheckedZ: nowZ,
            }
          : n
      )
    );
    setLastAuditZ(nowZ);
    setRemediationLog(
      `[${nowZ}] Configuration drift detected on ${chosen.hostname} (${chosen.platform} · ${chosen.cisControl}).`
    );
  };

  return (
    <section
      aria-label="DORA Compliance Readiness Gauge"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                stats.totalDrifted === 0
                  ? 'text-emerald-300 font-semibold'
                  : 'text-rose-300 font-semibold'
              }
            >
              {stats.totalDrifted === 0
                ? '100% Fleet Hardened'
                : `${stats.totalDrifted} Non-Compliant Drift Node${stats.totalDrifted === 1 ? '' : 's'}`}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              Ratio {stats.totalHardened}:{stats.totalDrifted} ({stats.totalReadinessPct.toFixed(1)}%)
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">OpenStack {stats.osHardened}/12</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Kubernetes {stats.k8sHardened}/12</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Audited {lastAuditZ}</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            {stats.totalDrifted === 0 ? (
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
            )}
            <span>
              DORA Compliance Readiness Gauge — Hardened vs. Configuration Drift (OpenStack &amp; Kubernetes)
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 transition-colors cursor-pointer"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3 h-3 text-cyan-400" />
                <span>Pause Audit</span>
              </>
            ) : (
              <>
                <Play className="w-3 h-3 text-emerald-400" />
                <span>Resume Audit</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleSimulateDrift}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-amber-200 transition-colors cursor-pointer"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate Config Drift</span>
          </button>

          {stats.totalDrifted > 0 && (
            <button
              type="button"
              onClick={handleHardenAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors cursor-pointer"
            >
              <Wrench className="w-3 h-3" />
              <span>Harden All ({stats.totalDrifted})</span>
            </button>
          )}
        </div>
      </div>

      {remediationLog && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{remediationLog}</span>
          </span>
          <button
            type="button"
            onClick={() => setRemediationLog(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 3 Recharts Semi-Circular Gauges */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ReadinessGaugeCard
          title="Composite Fleet DORA Readiness"
          subtitle="OpenStack + Kubernetes · 24 Nodes"
          hardened={stats.totalHardened}
          drifted={stats.totalDrifted}
          targetPct={95}
        />
        <ReadinessGaugeCard
          title="OpenStack Infrastructure"
          subtitle="Controllers · Nova Compute · Neutron OVN"
          hardened={stats.osHardened}
          drifted={stats.osDrifted}
          targetPct={95}
        />
        <ReadinessGaugeCard
          title="Kubernetes / OpenShift"
          subtitle="Control Plane · etcd · CNF & App Workers"
          hardened={stats.k8sHardened}
          drifted={stats.k8sDrifted}
          targetPct={95}
        />
      </div>

      {/* Node Configuration Drift & Hardening Ledger */}
      <div className="space-y-3 pt-1">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div
              role="group"
              aria-label="Filter compliance nodes by platform"
              className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
            >
              {(['ALL', 'OpenStack', 'Kubernetes'] as const).map((plat) => (
                <button
                  key={plat}
                  type="button"
                  onClick={() => setPlatformFilter(plat)}
                  className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                    platformFilter === plat
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {plat === 'ALL' ? 'All Platforms' : plat}
                </button>
              ))}
            </div>

            <div
              role="group"
              aria-label="Toggle drifted or all nodes"
              className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
            >
              <button
                type="button"
                onClick={() => setShowAllNodes(false)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                  !showAllNodes
                    ? 'bg-slate-800 text-rose-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Drifted Only ({stats.totalDrifted})
              </button>
              <button
                type="button"
                onClick={() => setShowAllNodes(true)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer ${
                  showAllNodes
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Full Inventory ({nodes.length})
              </button>
            </div>
          </div>

          <div className="text-[11px] font-mono text-slate-400">
            Showing {visibleNodes.length} node{visibleNodes.length === 1 ? '' : 's'}
          </div>
        </div>

        {visibleNodes.length === 0 ? (
          <div className="p-5 rounded-lg bg-slate-950/60 border border-slate-800 text-center space-y-2">
            <div className="text-xs font-semibold text-emerald-300 flex items-center justify-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Zero configuration drift detected across selected infrastructure</span>
            </div>
            <p className="text-xs text-slate-400">
              All OpenStack and Kubernetes nodes satisfy DORA Art. 9–12 and CIS Benchmark hardening templates.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/50">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10.5px] uppercase text-slate-400 bg-slate-950/80">
                  <th className="py-2.5 px-3 font-semibold">Node / Role</th>
                  <th className="py-2.5 px-3 font-semibold">Platform</th>
                  <th className="py-2.5 px-3 font-semibold">DORA / CIS Control</th>
                  <th className="py-2.5 px-3 font-semibold">Posture Detail</th>
                  <th className="py-2.5 px-3 font-semibold">Status</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {visibleNodes.map((node) => (
                  <tr
                    key={node.id}
                    className={
                      node.state === 'DRIFT'
                        ? 'bg-rose-950/15 hover:bg-rose-950/25 transition-colors'
                        : 'hover:bg-slate-900/60 transition-colors'
                    }
                  >
                    <td className="py-2.5 px-3">
                      <div className="font-semibold text-slate-100">{node.hostname}</div>
                      <div className="text-[10.5px] text-slate-400 font-sans">{node.role}</div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                      {node.platform}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="text-cyan-300">{node.doraArticle}</div>
                      <div className="text-[10.5px] text-slate-400">{node.cisControl}</div>
                    </td>
                    <td className="py-2.5 px-3 text-[11px] text-slate-300 font-sans max-w-md">
                      {node.driftDetail}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {node.state === 'DRIFT' ? (
                        <span className="inline-flex items-center gap-1 text-rose-300 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
                          <span>DRIFT</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-300 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                          <span>HARDENED</span>
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      {node.state === 'DRIFT' ? (
                        <button
                          type="button"
                          onClick={() => handleHardenNode(node.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-[11px] transition-colors cursor-pointer"
                        >
                          <Wrench className="w-3 h-3" />
                          <span>Harden Node</span>
                        </button>
                      ) : (
                        <span className="text-[10.5px] text-slate-500 tabular-nums">
                          {node.lastCheckedZ}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
