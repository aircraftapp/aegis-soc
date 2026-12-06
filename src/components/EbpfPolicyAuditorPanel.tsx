import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Search,
  ShieldCheck,
  Terminal,
  Wrench,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

type EbpfHookType = 'XDP_DRV' | 'XDP_OFFLOAD' | 'XDP_GENERIC' | 'TC_INGRESS' | 'TC_EGRESS';
type AuditorFilter = 'ALL' | 'XDP' | 'TC' | 'DEVIATIONS';

interface EbpfProgramAuditRecord {
  id: string;
  progId: number;
  linuxNode: string;
  kernelVersion: string;
  iface: string;
  programName: string;
  hookType: EbpfHookType;
  jitVerified: boolean;
  avgRuntimeNs: number;
  packetsPerSec: number;
  cisControlId: string;
  cisBenchmarkTitle: string;
  complianceStatus: 'COMPLIANT' | 'DEVIATION';
  deviationSummary: string | null;
  currentRuleSnippet: string;
  hardenedCisTemplate: string;
}

const INITIAL_EBPF_PROGRAMS: EbpfProgramAuditRecord[] = [
  {
    id: 'ebpf-01',
    progId: 412,
    linuxNode: 'lin-edge-fw-01',
    kernelVersion: '6.8.12-hardened',
    iface: 'ens1f0',
    programName: 'xdp_syn_flood_guard',
    hookType: 'XDP_DRV',
    jitVerified: true,
    avgRuntimeNs: 148,
    packetsPerSec: 1840000,
    cisControlId: 'CIS 3.3.8',
    cisBenchmarkTitle: 'TCP SYN Cookies & Volumetric Drop at NIC Driver',
    complianceStatus: 'COMPLIANT',
    deviationSummary: null,
    currentRuleSnippet: 'xdp_syn_flood_guard: rate_limit=250kpps, action=XDP_DROP, ipv6_frag=DROP',
    hardenedCisTemplate: 'xdp_syn_flood_guard: rate_limit=250kpps, action=XDP_DROP, ipv6_frag=DROP',
  },
  {
    id: 'ebpf-02',
    progId: 418,
    linuxNode: 'lin-edge-fw-01',
    kernelVersion: '6.8.12-hardened',
    iface: 'ens1f1',
    programName: 'tc_egress_mtls_enforce',
    hookType: 'TC_EGRESS',
    jitVerified: true,
    avgRuntimeNs: 295,
    packetsPerSec: 620000,
    cisControlId: 'CIS 3.5.1.4',
    cisBenchmarkTitle: 'Default-Deny Egress & Strict TLS 1.3 Port Pinning',
    complianceStatus: 'DEVIATION',
    deviationSummary:
      'Permits plaintext TCP/8080 east-west egress outside mTLS Envoy sidecar whitelist.',
    currentRuleSnippet: 'tc_egress_mtls: allow_ports={443, 8443, 8080}, fallback=TC_ACT_OK',
    hardenedCisTemplate: 'tc_egress_mtls: allow_ports={443, 8443}, fallback=TC_ACT_SHOT (CIS 3.5.1.4)',
  },
  {
    id: 'ebpf-03',
    progId: 504,
    linuxNode: 'lin-telco-upf-01',
    kernelVersion: '6.8.12-rt-telco',
    iface: 'sriov-vf0',
    programName: 'xdp_gtpu_teid_validator',
    hookType: 'XDP_OFFLOAD',
    jitVerified: true,
    avgRuntimeNs: 92,
    packetsPerSec: 4250000,
    cisControlId: 'CIS 3.3.2',
    cisBenchmarkTitle: 'Spoofed Source & Anti-Martian Ingress Filtering',
    complianceStatus: 'COMPLIANT',
    deviationSummary: null,
    currentRuleSnippet: 'xdp_gtpu_teid: rp_filter=strict, teid_map=verified, action=XDP_DROP',
    hardenedCisTemplate: 'xdp_gtpu_teid: rp_filter=strict, teid_map=verified, action=XDP_DROP',
  },
  {
    id: 'ebpf-04',
    progId: 519,
    linuxNode: 'lin-cmp-01',
    kernelVersion: '6.6.44-lts',
    iface: 'bond0.2410',
    programName: 'xdp_tenant_anti_spoof',
    hookType: 'XDP_GENERIC',
    jitVerified: true,
    avgRuntimeNs: 640,
    packetsPerSec: 410000,
    cisControlId: 'CIS 3.2.4',
    cisBenchmarkTitle: 'Native Driver XDP Attachment & Strict RPF Drop',
    complianceStatus: 'DEVIATION',
    deviationSummary:
      'Attached in legacy XDP_GENERIC (skb) mode with audit-only XDP_PASS on spoofed ARP/ND.',
    currentRuleSnippet: 'hook=XDP_GENERIC, spoof_action=XDP_PASS (log_only=true)',
    hardenedCisTemplate: 'hook=XDP_DRV, spoof_action=XDP_DROP, ringbuf_audit=enabled',
  },
  {
    id: 'ebpf-05',
    progId: 527,
    linuxNode: 'lin-cmp-01',
    kernelVersion: '6.6.44-lts',
    iface: 'ovn-geneve0',
    programName: 'tc_ingress_ovn_acl',
    hookType: 'TC_INGRESS',
    jitVerified: true,
    avgRuntimeNs: 215,
    packetsPerSec: 890000,
    cisControlId: 'CIS 3.5.1.7',
    cisBenchmarkTitle: 'Stateful Overlay Ingress Isolation & Default Drop',
    complianceStatus: 'COMPLIANT',
    deviationSummary: null,
    currentRuleSnippet: 'tc_ingress_ovn_acl: conntrack=established, default=TC_ACT_SHOT',
    hardenedCisTemplate: 'tc_ingress_ovn_acl: conntrack=established, default=TC_ACT_SHOT',
  },
  {
    id: 'ebpf-06',
    progId: 602,
    linuxNode: 'lin-ceph-mon-01',
    kernelVersion: '6.8.12-hardened',
    iface: 'eth-stor0',
    programName: 'tc_ingress_msgr2_guard',
    hookType: 'TC_INGRESS',
    jitVerified: true,
    avgRuntimeNs: 184,
    packetsPerSec: 740000,
    cisControlId: 'CIS 3.5.2.1',
    cisBenchmarkTitle: 'Storage Fabric Port Isolation (Ceph msgr2 v2 Only)',
    complianceStatus: 'DEVIATION',
    deviationSummary:
      'Legacy unencrypted Ceph msgr1 TCP/6789 rule still active alongside msgr2 TCP/3300.',
    currentRuleSnippet: 'tc_msgr2_guard: allow_ports={3300, 6789}, ipv4_strict=false',
    hardenedCisTemplate: 'tc_msgr2_guard: allow_ports={3300}, drop_msgr1=true, ipv4_strict=true',
  },
  {
    id: 'ebpf-07',
    progId: 615,
    linuxNode: 'lin-k8s-gw-02',
    kernelVersion: '6.8.12-hardened',
    iface: 'cilium_host',
    programName: 'tc_egress_spiffe_policy',
    hookType: 'TC_EGRESS',
    jitVerified: true,
    avgRuntimeNs: 176,
    packetsPerSec: 1120000,
    cisControlId: 'CIS 4.2.1',
    cisBenchmarkTitle: 'Pod Identity Egress Enforcement & DNS Pinning',
    complianceStatus: 'COMPLIANT',
    deviationSummary: null,
    currentRuleSnippet: 'tc_spiffe_policy: identity_map=enforced, dns_pin=10.32.0.10, drop=TC_ACT_SHOT',
    hardenedCisTemplate: 'tc_spiffe_policy: identity_map=enforced, dns_pin=10.32.0.10, drop=TC_ACT_SHOT',
  },
];

function isXdpHook(hook: EbpfHookType): boolean {
  return hook.startsWith('XDP_');
}

export const EbpfPolicyAuditorPanel: React.FC = () => {
  const [programs, setPrograms] = useState<EbpfProgramAuditRecord[]>(INITIAL_EBPF_PROGRAMS);
  const [filterMode, setFilterMode] = useState<AuditorFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string>('ebpf-02');
  const [auditNotice, setAuditNotice] = useState<string | null>(null);

  const summary = useMemo(() => {
    const xdpCount = programs.filter((p) => isXdpHook(p.hookType)).length;
    const tcCount = programs.length - xdpCount;
    const deviations = programs.filter((p) => p.complianceStatus === 'DEVIATION');
    const compliancePct = Math.round(
      ((programs.length - deviations.length) / Math.max(1, programs.length)) * 100
    );
    return { xdpCount, tcCount, deviationCount: deviations.length, compliancePct };
  }, [programs]);

  // Per-node compliance summary for Recharts BarChart
  const nodeChartData = useMemo(() => {
    const byNode = new Map<string, { node: string; compliant: number; deviations: number }>();
    programs.forEach((p) => {
      const entry = byNode.get(p.linuxNode) ?? { node: p.linuxNode, compliant: 0, deviations: 0 };
      if (p.complianceStatus === 'COMPLIANT') entry.compliant += 1;
      else entry.deviations += 1;
      byNode.set(p.linuxNode, entry);
    });
    return Array.from(byNode.values());
  }, [programs]);

  const filteredPrograms = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return programs.filter((p) => {
      if (filterMode === 'XDP' && !isXdpHook(p.hookType)) return false;
      if (filterMode === 'TC' && isXdpHook(p.hookType)) return false;
      if (filterMode === 'DEVIATIONS' && p.complianceStatus !== 'DEVIATION') return false;
      if (!q) return true;
      return (
        p.linuxNode.toLowerCase().includes(q) ||
        p.programName.toLowerCase().includes(q) ||
        p.iface.toLowerCase().includes(q) ||
        p.cisControlId.toLowerCase().includes(q) ||
        p.hookType.toLowerCase().includes(q)
      );
    });
  }, [programs, filterMode, searchQuery]);

  const selectedProgram = useMemo(
    () =>
      filteredPrograms.find((p) => p.id === selectedId) ??
      programs.find((p) => p.id === selectedId) ??
      programs[0],
    [filteredPrograms, programs, selectedId]
  );

  const handleHardenProgram = (prog: EbpfProgramAuditRecord) => {
    const nowZ = formatZuluTime();
    setPrograms((prev) =>
      prev.map((p) =>
        p.id === prog.id
          ? {
              ...p,
              hookType: p.hookType === 'XDP_GENERIC' ? 'XDP_DRV' : p.hookType,
              avgRuntimeNs: p.hookType === 'XDP_GENERIC' ? 165 : p.avgRuntimeNs,
              complianceStatus: 'COMPLIANT',
              deviationSummary: null,
              currentRuleSnippet: p.hardenedCisTemplate,
            }
          : p
      )
    );
    setAuditNotice(
      `[${nowZ}] Recompiled and atomically swapped ${prog.programName} (prog_id=${prog.progId}) on ${prog.linuxNode} to match hardened ${prog.cisControlId} CIS template.`
    );
  };

  const handleRemediateAll = () => {
    const nowZ = formatZuluTime();
    const count = summary.deviationCount;
    setPrograms((prev) =>
      prev.map((p) => ({
        ...p,
        hookType: p.hookType === 'XDP_GENERIC' ? 'XDP_DRV' : p.hookType,
        avgRuntimeNs: p.hookType === 'XDP_GENERIC' ? 165 : p.avgRuntimeNs,
        complianceStatus: 'COMPLIANT',
        deviationSummary: null,
        currentRuleSnippet: p.hardenedCisTemplate,
      }))
    );
    setAuditNotice(
      `[${nowZ}] Enforced hardened CIS Linux Benchmark BPF templates across ${count} deviating program${count !== 1 ? 's' : ''} via bpftool atomic link update.`
    );
  };

  const handleExportAuditJson = () => {
    const payload = {
      schema: 'AegisCore-eBPF-CIS-Audit-v1',
      exportedAt: new Date().toISOString(),
      cisCompliancePct: summary.compliancePct,
      programs,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ebpf-xdp-tc-cis-audit-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="eBPF Policy Auditor for Linux XDP and TC-Filter Programs"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                summary.deviationCount > 0
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {summary.deviationCount > 0
                ? `${summary.deviationCount} CIS Benchmark Deviation${summary.deviationCount > 1 ? 's' : ''}`
                : '100% CIS Benchmark Compliant'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              {summary.xdpCount} XDP · {summary.tcCount} TC-Filter
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Alignment {summary.compliancePct}%</span>
            <span aria-hidden="true">·</span>
            <span>BPF Verifier &amp; JIT Active</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>eBPF Policy Auditor — Linux XDP &amp; TC-Filter CIS Benchmark Verification</span>
          </h2>
          <p className="text-xs text-slate-400">
            Audits active kernel-level XDP and Traffic Control (TC) eBPF programs across Linux
            firewalls, hypervisors, and storage nodes against hardened CIS Linux Benchmark
            templates.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {summary.deviationCount > 0 && (
            <button
              type="button"
              onClick={handleRemediateAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Harden All Deviations ({summary.deviationCount})</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportAuditJson}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export CIS Audit</span>
          </button>
        </div>
      </div>

      {auditNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{auditNotice}</span>
        </div>
      )}

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div
          role="group"
          aria-label="Filter eBPF programs by hook type or CIS deviation"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {(
            [
              { id: 'ALL', label: `All Programs (${programs.length})` },
              { id: 'XDP', label: `XDP (${summary.xdpCount})` },
              { id: 'TC', label: `TC-Filter (${summary.tcCount})` },
              { id: 'DEVIATIONS', label: `CIS Deviations (${summary.deviationCount})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilterMode(tab.id)}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                filterMode === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search node, program, CIS ID..."
            aria-label="Search active eBPF XDP and TC programs"
            className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-200 placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Main Split: Program Table (8 Cols) + Node Chart & CIS Diff Inspector (4 Cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950 text-[10.5px] font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Linux Node &amp; NIC</th>
                <th className="py-2.5 px-3">eBPF Program &amp; Hook</th>
                <th className="py-2.5 px-3">Throughput / Runtime</th>
                <th className="py-2.5 px-3">CIS Benchmark</th>
                <th className="py-2.5 px-3 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/75 font-mono text-[11px]">
              {filteredPrograms.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center space-y-2">
                    <div className="text-xs font-sans text-slate-300">
                      No eBPF programs match the active filter.
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setFilterMode('ALL');
                        setSearchQuery('');
                      }}
                      className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] text-cyan-200 cursor-pointer"
                    >
                      Reset Filters
                    </button>
                  </td>
                </tr>
              ) : (
                filteredPrograms.map((prog) => {
                  const isSelected = selectedProgram?.id === prog.id;
                  const isDev = prog.complianceStatus === 'DEVIATION';
                  return (
                    <tr
                      key={prog.id}
                      onClick={() => setSelectedId(prog.id)}
                      className={`transition-colors cursor-pointer ${
                        isSelected ? 'bg-slate-800/60' : 'hover:bg-slate-900/70'
                      }`}
                    >
                      <td className="py-2.5 px-3">
                        <div className="text-slate-100 font-semibold">{prog.linuxNode}</div>
                        <div className="text-[10px] text-slate-500">
                          {prog.iface} · {prog.kernelVersion}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-cyan-200 font-semibold">{prog.programName}</div>
                        <div className="text-[10px] text-slate-400">
                          {prog.hookType} · id:{prog.progId} · {prog.jitVerified ? 'JIT' : 'Interp'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 tabular-nums">
                        <div className="text-slate-200">
                          {(prog.packetsPerSec / 1000).toLocaleString()} kpps
                        </div>
                        <div className="text-[10px] text-slate-500">{prog.avgRuntimeNs} ns/pkt</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-slate-200">{prog.cisControlId}</div>
                        <div className="text-[10px] text-slate-500 font-sans truncate max-w-[180px]">
                          {prog.cisBenchmarkTitle}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        {isDev ? (
                          <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            <span>CIS DEVIATION</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-emerald-300">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            <span>COMPLIANT</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Right 4 Cols: Per-Node Compliance Chart + CIS Template Diff Inspector */}
        <div className="xl:col-span-4 space-y-4">
          <div className="p-3.5 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2">
            <div className="text-xs font-semibold text-slate-100">
              CIS Alignment by Linux Node
            </div>
            <div className="h-[145px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={nodeChartData} margin={{ top: 6, right: 6, left: -24, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="node"
                    stroke="#64748b"
                    tick={{ fontSize: 9.5 }}
                    tickFormatter={(v: string) => v.replace('lin-', '')}
                  />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '10.5px' }} />
                  <Bar dataKey="compliant" name="Compliant" stackId="a" fill="#10b981" />
                  <Bar dataKey="deviations" name="CIS Deviation" stackId="a" fill="#f59e0b" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {selectedProgram && (
            <div className="p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
                <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-slate-100">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="truncate">{selectedProgram.programName}</span>
                </div>
                <span
                  className={`text-[10.5px] font-mono font-bold shrink-0 ${
                    selectedProgram.complianceStatus === 'DEVIATION'
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                  }`}
                >
                  {selectedProgram.cisControlId}
                </span>
              </div>

              {selectedProgram.deviationSummary && (
                <div className="p-2.5 rounded-md bg-amber-950/25 border border-amber-700/60 text-xs text-amber-100 leading-relaxed">
                  {selectedProgram.deviationSummary}
                </div>
              )}

              <div className="space-y-2 font-mono text-[10.5px]">
                <div>
                  <div className="text-slate-500 mb-1">Active Kernel Rule</div>
                  <code className="block p-2 rounded bg-slate-900 border border-slate-800 text-slate-300 break-all">
                    {selectedProgram.currentRuleSnippet}
                  </code>
                </div>

                <div>
                  <div className="text-emerald-400 mb-1">Hardened CIS Template</div>
                  <code className="block p-2 rounded bg-slate-900 border border-emerald-900/60 text-emerald-200 break-all">
                    {selectedProgram.hardenedCisTemplate}
                  </code>
                </div>
              </div>

              {selectedProgram.complianceStatus === 'DEVIATION' && (
                <button
                  type="button"
                  onClick={() => handleHardenProgram(selectedProgram)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Harden to CIS Template ({selectedProgram.linuxNode})</span>
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
