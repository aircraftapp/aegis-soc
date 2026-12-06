import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  CheckCircle2,
  Globe2,
  Layers,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

interface DoraComplianceDriftDensityHeatmapD3Props {
  onOpenClusterCountChange?: (openClusterCount: number) => void;
}

type ClusterMode = 'GEOGRAPHIC' | 'INFRA_TIER';

interface DriftDensityCell {
  key: string;
  rowId: string;
  rowLabel: string;
  colId: string;
  colLabel: string;
  driftCount30d: number;
  recurrencePct: number;
  cisRuleId: string;
  affectedNodes: string[];
  rootCause: string;
}

const GEO_ROWS = [
  { id: 'pa4', label: 'Paris PA4 (FR)' },
  { id: 'fr5', label: 'Frankfurt FR5 (DE)' },
  { id: 'zh4', label: 'Zurich ZH4 (CH)' },
  { id: 'am5', label: 'Amsterdam AM5 (NL)' },
  { id: 'fjr', label: 'Fujairah UAE-IX (AE)' },
  { id: 'mb2', label: 'Mumbai MB2 (IN)' },
];

const GEO_COLS = [
  { id: 'iam', label: 'Identity & MFA' },
  { id: 'ebpf', label: 'Kernel / eBPF' },
  { id: 'net', label: 'BGP / RPKI' },
  { id: 'worm', label: 'Storage WORM' },
  { id: 'pod', label: 'Workload CIS' },
];

const TIER_ROWS = [
  { id: 'os-ctrl', label: 'OpenStack Control' },
  { id: 'os-comp', label: 'OpenStack Compute' },
  { id: 'k8s-cnf', label: 'Kubernetes CNF' },
  { id: 'ceph-rgw', label: 'Ceph RGW / OSD' },
  { id: 'edge-pqc', label: 'Edge BGP / PQC' },
];

const TIER_COLS = [
  { id: 'pam', label: 'Access & PAM' },
  { id: 'crypto', label: 'Crypto & PQC' },
  { id: 'audit', label: 'Audit Logging' },
  { id: 'seg', label: 'ZTNA / Segment' },
  { id: 'sbom', label: 'Patch & SBOM' },
];

const BASE_GEO_MATRIX: Record<
  string,
  { count: number; recurrence: number; rule: string; nodes: string[]; cause: string }
> = {
  'pa4::iam': { count: 1, recurrence: 8, rule: 'CIS-OS-2.1.6', nodes: ['pa4-keystone-02'], cause: 'Service token TTL exceeded 1h baseline during audit rotation' },
  'pa4::ebpf': { count: 0, recurrence: 0, rule: 'CIS-LNX-4.2', nodes: ['pa4-xdp-01'], cause: 'Zero drift — XDP filters match hardened CIS template' },
  'pa4::net': { count: 2, recurrence: 14, rule: 'DORA-Art9-BGP', nodes: ['pa4-edge-rtr01'], cause: 'Transient partner UNKNOWN ROA route preference override' },
  'pa4::worm': { count: 0, recurrence: 0, rule: 'CIS-CEPH-3.1.4', nodes: ['pa4-rgw-01'], cause: 'COMPLIANCE 90d WORM lock intact' },
  'pa4::pod': { count: 3, recurrence: 22, rule: 'CIS-K8S-5.2.6', nodes: ['pa4-cnf-w04', 'pa4-cnf-w07'], cause: 'Payments telemetry sidecar privilege escalation flag drift' },

  'fr5::iam': { count: 2, recurrence: 16, rule: 'CIS-OS-2.1.6', nodes: ['fr5-idm-01'], cause: 'Temporary break-glass PAM session exceeded auto-revoke window' },
  'fr5::ebpf': { count: 5, recurrence: 38, rule: 'CIS-LNX-4.2.1', nodes: ['fr5-comp-09', 'fr5-comp-11'], cause: 'Legacy TC-filter bypass rule left after kernel live-patch' },
  'fr5::net': { count: 11, recurrence: 74, rule: 'RFC6811-ROV', nodes: ['fr5-decix-gw1', 'fr5-decix-gw2'], cause: 'Systemic recurring 8h sub-prefix leak triggers policy overrides at DE-CIX' },
  'fr5::worm': { count: 1, recurrence: 10, rule: 'CIS-CEPH-3.1.4', nodes: ['fr5-rgw-dr02'], cause: 'Delayed replication checkpoint on secondary bucket index' },
  'fr5::pod': { count: 7, recurrence: 52, rule: 'CIS-K8S-5.2.1', nodes: ['fr5-k8s-n03', 'fr5-k8s-n06'], cause: 'Non-root PodSecurityPolicy deviation on CI/CD canary pods' },

  'zh4::iam': { count: 0, recurrence: 0, rule: 'CIS-OS-2.1.6', nodes: ['zh4-hsm-01'], cause: 'Zero drift — sovereign HSM MFA strictly enforced' },
  'zh4::ebpf': { count: 1, recurrence: 6, rule: 'CIS-LNX-4.2', nodes: ['zh4-fw-02'], cause: 'Minor XDP drop-counter map resize delta' },
  'zh4::net': { count: 0, recurrence: 0, rule: 'DORA-Art9-PQC', nodes: ['zh4-pqc-gw01'], cause: 'ML-KEM-768 tunnels 100% baseline compliant' },
  'zh4::worm': { count: 2, recurrence: 18, rule: 'CIS-CEPH-3.1.4', nodes: ['zh4-vault-rgw2'], cause: 'Secondary DR bucket still in GOVERNANCE instead of COMPLIANCE lock' },
  'zh4::pod': { count: 1, recurrence: 9, rule: 'CIS-K8S-1.2.15', nodes: ['zh4-siem-01'], cause: 'Audit log retention rotation interval variance' },

  'am5::iam': { count: 1, recurrence: 10, rule: 'CIS-OS-2.1.6', nodes: ['am5-auth-01'], cause: 'API client certificate approaching 30-day rotation floor' },
  'am5::ebpf': { count: 3, recurrence: 25, rule: 'CIS-LNX-4.2.4', nodes: ['am5-cnf-02', 'am5-cnf-05'], cause: 'Cilium eBPF host-firewall rule ordering divergence' },
  'am5::net': { count: 2, recurrence: 15, rule: 'CIS-OS-3.5.1', nodes: ['am5-ovn-gw01'], cause: 'Neutron tenant VLAN MTU mismatch (8950 vs 9000)' },
  'am5::worm': { count: 0, recurrence: 0, rule: 'CIS-CEPH-3.1.4', nodes: ['am5-rgw-01'], cause: 'Zero drift — WORM retention verified' },
  'am5::pod': { count: 8, recurrence: 61, rule: 'CIS-K8S-5.2.6', nodes: ['am5-k8s-w02', 'am5-k8s-w08', 'am5-k8s-w11'], cause: 'Systemic container SBOM attestation missing on rolling worker upgrades' },

  'fjr::iam': { count: 3, recurrence: 24, rule: 'CIS-OS-2.1.6', nodes: ['fjr-bastion-01'], cause: 'Out-of-band subsea landing console PAM policy lag' },
  'fjr::ebpf': { count: 4, recurrence: 31, rule: 'CIS-LNX-4.2', nodes: ['fjr-edge-01', 'fjr-edge-02'], cause: 'High-throughput subsea XDP offload bypass during fiber failover drill' },
  'fjr::net': { count: 13, recurrence: 82, rule: 'RFC6811-ECMP', nodes: ['fjr-uaeix-r1', 'fjr-subsea-r2'], cause: 'Systemic ECMP hash polarization + recurring APNIC origin mismatches' },
  'fjr::worm': { count: 6, recurrence: 48, rule: 'CIS-CEPH-3.1.4', nodes: ['fjr-rgw-sync01', 'fjr-osd-14'], cause: 'Cross-corridor S3 bucket metadata lag during OSD recovery' },
  'fjr::pod': { count: 2, recurrence: 15, rule: 'CIS-K8S-5.2.6', nodes: ['fjr-edge-k8s01'], cause: 'Telemetry collector image digest unpinned' },

  'mb2::iam': { count: 2, recurrence: 14, rule: 'CIS-OS-2.1.6', nodes: ['mb2-iam-01'], cause: 'Partner federation SAML assertion lifetime drift' },
  'mb2::ebpf': { count: 2, recurrence: 18, rule: 'CIS-LNX-4.2', nodes: ['mb2-fw-01'], cause: 'Kernel conntrack table limit deviation from CIS hardening template' },
  'mb2::net': { count: 6, recurrence: 44, rule: 'DORA-Art11-SAT', nodes: ['mb2-subsea-gw1', 'mb2-leo-gw1'], cause: 'LEO Satcom failover BGP MED asymmetry vs primary subsea link' },
  'mb2::worm': { count: 4, recurrence: 34, rule: 'CIS-CEPH-3.1.4', nodes: ['mb2-rgw-01'], cause: 'Replication lag alert on cold-archive bucket mirror' },
  'mb2::pod': { count: 1, recurrence: 8, rule: 'CIS-K8S-5.2.1', nodes: ['mb2-k8s-02'], cause: 'Minor readOnlyRootFilesystem override on log shipper' },
};

const BASE_TIER_MATRIX: Record<
  string,
  { count: number; recurrence: number; rule: string; nodes: string[]; cause: string }
> = {
  'os-ctrl::pam': { count: 4, recurrence: 32, rule: 'CIS-OS-2.1.6', nodes: ['pa4-keystone-02', 'fr5-idm-01'], cause: 'Keystone service break-glass token lifetime deviation' },
  'os-ctrl::crypto': { count: 1, recurrence: 9, rule: 'DORA-Art9(2)', nodes: ['os-ctrl-03'], cause: 'Internal RabbitMQ TLS 1.3 cipher suite ordering drift' },
  'os-ctrl::audit': { count: 2, recurrence: 16, rule: 'CIS-OS-1.4.2', nodes: ['os-api-02'], cause: 'Delayed auditd flush interval on Nova API controller' },
  'os-ctrl::seg': { count: 3, recurrence: 24, rule: 'CIS-OS-3.5.1', nodes: ['am5-ovn-gw01'], cause: 'Neutron OVN tenant router MTU mismatch across multi-tenant VRF' },
  'os-ctrl::sbom': { count: 5, recurrence: 41, rule: 'CRA-Art14(2)', nodes: ['octavia-amp-01', 'octavia-amp-02'], cause: 'Legacy Octavia amphora images missing CycloneDX 1.5 SBOM signatures' },

  'os-comp::pam': { count: 2, recurrence: 15, rule: 'CIS-OS-2.3.1', nodes: ['fr5-comp-09'], cause: 'SSH host-based ephemeral certificate expiry drift' },
  'os-comp::crypto': { count: 0, recurrence: 0, rule: 'DORA-Art9(2)', nodes: ['os-comp-fleet'], cause: 'LUKS2 ephemeral volume encryption 100% hardened' },
  'os-comp::audit': { count: 3, recurrence: 21, rule: 'CIS-LNX-4.2.1', nodes: ['fr5-comp-11', 'am5-comp-04'], cause: 'eBPF syscall audit ring-buffer drop under burst load' },
  'os-comp::seg': { count: 7, recurrence: 56, rule: 'CIS-LNX-4.2.4', nodes: ['fr5-comp-09', 'fjr-edge-01'], cause: 'Systemic XDP / TC-filter drift after live kernel updates' },
  'os-comp::sbom': { count: 4, recurrence: 30, rule: 'CISA-KEV-14D', nodes: ['os-comp-12', 'os-comp-15'], cause: 'QEMU/KVM minor patch pending rolling live-migration window' },

  'k8s-cnf::pam': { count: 9, recurrence: 68, rule: 'CIS-K8S-5.2.6', nodes: ['pa4-cnf-w04', 'fr5-k8s-n03', 'am5-k8s-w02'], cause: 'Systemic allowPrivilegeEscalation & RBAC cluster-role drift in CI/CD deploys' },
  'k8s-cnf::crypto': { count: 1, recurrence: 8, rule: 'CIS-K8S-1.2.29', nodes: ['k8s-etcd-02'], cause: 'Short-lived SPIFFE leaf cert renewal skew (+4m)' },
  'k8s-cnf::audit': { count: 2, recurrence: 14, rule: 'CIS-K8S-1.2.15', nodes: ['zh4-siem-01'], cause: 'Kube-apiserver audit policy verbosity reduced on staging cluster' },
  'k8s-cnf::seg': { count: 4, recurrence: 33, rule: 'CIS-K8S-5.3.2', nodes: ['am5-cnf-05'], cause: 'Missing default-deny NetworkPolicy on newly provisioned namespace' },
  'k8s-cnf::sbom': { count: 10, recurrence: 74, rule: 'CRA-AnnexI-§2', nodes: ['am5-k8s-w08', 'fr5-k8s-n06'], cause: 'Systemic unsigned container sidecar images bypassing admission webhook' },

  'ceph-rgw::pam': { count: 1, recurrence: 11, rule: 'CIS-CEPH-2.1', nodes: ['fjr-rgw-sync01'], cause: 'S3 cross-region sync key rotation 48h overdue' },
  'ceph-rgw::crypto': { count: 0, recurrence: 0, rule: 'CIS-CEPH-3.2', nodes: ['ceph-osd-fleet'], cause: 'OSD dm-crypt AES-256-XTS encryption 100% baseline compliant' },
  'ceph-rgw::audit': { count: 8, recurrence: 62, rule: 'CIS-CEPH-3.1.4', nodes: ['zh4-vault-rgw2', 'fjr-rgw-sync01', 'mb2-rgw-01'], cause: 'Systemic WORM lock mode mismatch (GOVERNANCE vs COMPLIANCE) on DR vaults' },
  'ceph-rgw::seg': { count: 2, recurrence: 17, rule: 'CIS-CEPH-4.1', nodes: ['ceph-mon-03'], cause: 'Cluster replication VLAN QoS class mismatch during OSD backfill' },
  'ceph-rgw::sbom': { count: 1, recurrence: 9, rule: 'CRA-Art13(5)', nodes: ['ceph-mgr-02'], cause: 'Ceph exporter Prometheus plugin patch queued' },

  'edge-pqc::pam': { count: 2, recurrence: 16, rule: 'CIS-OS-2.1.6', nodes: ['fjr-bastion-01'], cause: 'Out-of-band console jump-host MFA timeout drift' },
  'edge-pqc::crypto': { count: 0, recurrence: 0, rule: 'FIPS-203-MLKEM', nodes: ['pa4-pqc-01', 'zh4-pqc-gw01'], cause: 'Zero drift — ML-KEM-768 hybrid tunnels active with 0 downgrade' },
  'edge-pqc::audit': { count: 1, recurrence: 10, rule: 'DORA-Art17', nodes: ['fr5-decix-gw1'], cause: 'Syslog TLS export queue depth elevated during BGP flap' },
  'edge-pqc::seg': { count: 12, recurrence: 79, rule: 'RFC6811-ECMP', nodes: ['fr5-decix-gw1', 'fjr-uaeix-r1', 'mb2-subsea-gw1'], cause: 'Systemic BGP RPKI invalid announcements & ECMP elephant-flow skew at peering edges' },
  'edge-pqc::sbom': { count: 3, recurrence: 24, rule: 'CISA-KEV-14D', nodes: ['mb2-leo-gw1'], cause: 'Satcom modem firmware attestation pending maintenance slot' },
};

function getDensityColor(count: number): { fill: string; text: string; severity: 'NOMINAL' | 'ELEVATED' | 'SYSTEMIC' } {
  if (count === 0) return { fill: '#065f46', text: '#d1fae5', severity: 'NOMINAL' };
  if (count <= 2) return { fill: '#0e7490', text: '#ecfeff', severity: 'NOMINAL' };
  if (count <= 5) return { fill: '#b45309', text: '#fef3c7', severity: 'ELEVATED' };
  if (count <= 8) return { fill: '#ea580c', text: '#fff7ed', severity: 'ELEVATED' };
  return { fill: '#be123c', text: '#ffe4e6', severity: 'SYSTEMIC' };
}

export const DoraComplianceDriftDensityHeatmapD3: React.FC<
  DoraComplianceDriftDensityHeatmapD3Props
> = ({ onOpenClusterCountChange }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [containerWidth, setContainerWidth] = useState<number>(760);
  const [clusterMode, setClusterMode] = useState<ClusterMode>('GEOGRAPHIC');
  const [reconciledKeys, setReconciledKeys] = useState<string[]>([]);
  const [selectedKey, setSelectedKey] = useState<string>('fjr::net');
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!containerRef.current) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          setContainerWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    ro.observe(containerRef.current);
    return () => ro.disconnect();
  }, []);

  const rows = clusterMode === 'GEOGRAPHIC' ? GEO_ROWS : TIER_ROWS;
  const cols = clusterMode === 'GEOGRAPHIC' ? GEO_COLS : TIER_COLS;

  const cells = useMemo<DriftDensityCell[]>(() => {
    const source = clusterMode === 'GEOGRAPHIC' ? BASE_GEO_MATRIX : BASE_TIER_MATRIX;
    const list: DriftDensityCell[] = [];
    rows.forEach((r) => {
      cols.forEach((c) => {
        const key = `${r.id}::${c.id}`;
        const raw = source[key];
        const isReconciled = reconciledKeys.includes(`${clusterMode}:${key}`);
        list.push({
          key,
          rowId: r.id,
          rowLabel: r.label,
          colId: c.id,
          colLabel: c.label,
          driftCount30d: isReconciled ? 0 : raw?.count ?? 0,
          recurrencePct: isReconciled ? 0 : raw?.recurrence ?? 0,
          cisRuleId: raw?.rule ?? 'CIS-BASELINE',
          affectedNodes: raw?.nodes ?? [],
          rootCause: isReconciled
            ? 'Reconciled to CIS-hardened baseline — automated drift guard active.'
            : raw?.cause ?? 'Compliant with hardened baseline.',
        });
      });
    });
    return list;
  }, [clusterMode, rows, cols, reconciledKeys]);

  const summary = useMemo(() => {
    const totalDrifts = cells.reduce((s, c) => s + c.driftCount30d, 0);
    const systemicCount = cells.filter((c) => c.driftCount30d >= 9).length;
    const elevatedCount = cells.filter((c) => c.driftCount30d >= 3 && c.driftCount30d < 9).length;
    const hotspot = cells.reduce((max, c) => (c.driftCount30d > max.driftCount30d ? c : max), cells[0]);
    return { totalDrifts, systemicCount, elevatedCount, hotspot };
  }, [cells]);

  useEffect(() => {
    if (onOpenClusterCountChange) {
      onOpenClusterCountChange(summary.systemicCount + summary.elevatedCount);
    }
  }, [onOpenClusterCountChange, summary.systemicCount, summary.elevatedCount]);

  const activeCell = useMemo(() => {
    const exact = cells.find((c) => c.key === selectedKey);
    if (exact) return exact;
    return summary.hotspot ?? cells[0];
  }, [cells, selectedKey, summary.hotspot]);

  // Render D3.js Compliance Drift Density Heatmap with smooth transitions
  useEffect(() => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const transMs = prefersReducedMotion ? 0 : 480;

    const width = Math.max(580, containerWidth);
    const margin = { top: 46, right: 86, bottom: 16, left: 158 };
    const rowHeight = 42;
    const height = margin.top + margin.bottom + rows.length * rowHeight;
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', width).attr('height', height);

    const defs = svg
      .selectAll<SVGDefsElement, null>('defs.ddh-defs')
      .data([null])
      .join('defs')
      .attr('class', 'ddh-defs');

    if (defs.select('#ddhDensityRamp').empty()) {
      const grad = defs
        .append('linearGradient')
        .attr('id', 'ddhDensityRamp')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '100%')
        .attr('y2', '0%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', '#065f46');
      grad.append('stop').attr('offset', '30%').attr('stop-color', '#0e7490');
      grad.append('stop').attr('offset', '60%').attr('stop-color', '#b45309');
      grad.append('stop').attr('offset', '82%').attr('stop-color', '#ea580c');
      grad.append('stop').attr('offset', '100%').attr('stop-color', '#be123c');
    }

    // Top-right legend
    const legend = svg
      .selectAll<SVGGElement, null>('g.ddh-legend')
      .data([null])
      .join((enter) => {
        const lg = enter.append('g').attr('class', 'ddh-legend');
        lg.append('text')
          .attr('x', -8)
          .attr('y', 9)
          .attr('text-anchor', 'end')
          .attr('fill', '#94a3b8')
          .attr('font-size', 9.5)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text('0 Nominal');
        lg.append('rect')
          .attr('x', 0)
          .attr('y', 1)
          .attr('width', 132)
          .attr('height', 9)
          .attr('rx', 3)
          .attr('fill', 'url(#ddhDensityRamp)')
          .attr('stroke', '#1e293b');
        lg.append('text')
          .attr('x', 140)
          .attr('y', 9)
          .attr('text-anchor', 'start')
          .attr('fill', '#fda4af')
          .attr('font-size', 9.5)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text('9+ Systemic');
        return lg;
      })
      .attr('transform', `translate(${width - 235}, 8)`);
    void legend;

    const g = svg
      .selectAll<SVGGElement, null>('g.ddh-plot')
      .data([null])
      .join('g')
      .attr('class', 'ddh-plot')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3
      .scaleBand<string>()
      .domain(cols.map((c) => c.id))
      .range([0, innerWidth])
      .padding(0.08);

    const yScale = d3
      .scaleBand<string>()
      .domain(rows.map((r) => r.id))
      .range([0, innerHeight])
      .padding(0.14);

    // Column headers
    g.selectAll<SVGTextElement, { id: string; label: string }>('text.ddh-col')
      .data(cols, (d) => d.id)
      .join('text')
      .attr('class', 'ddh-col')
      .attr('y', -10)
      .attr('text-anchor', 'middle')
      .attr('font-size', 10)
      .attr('font-weight', 600)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => d.label)
      .attr('x', (d) => (xScale(d.id) ?? 0) + xScale.bandwidth() / 2)
      .attr('fill', (d) => (activeCell?.colId === d.id ? '#38bdf8' : '#94a3b8'));

    // Right summary header
    g.selectAll<SVGTextElement, null>('text.ddh-sum-head')
      .data([null])
      .join('text')
      .attr('class', 'ddh-sum-head')
      .attr('x', innerWidth + 12)
      .attr('y', -10)
      .attr('fill', '#94a3b8')
      .attr('font-size', 9.5)
      .attr('font-weight', 600)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text('30D TOTAL');

    // Row labels
    g.selectAll<SVGTextElement, { id: string; label: string }>('text.ddh-row')
      .data(rows, (d) => d.id)
      .join('text')
      .attr('class', 'ddh-row')
      .attr('x', -10)
      .attr('y', (d) => (yScale(d.id) ?? 0) + yScale.bandwidth() / 2 + 4)
      .attr('text-anchor', 'end')
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', (d) => (activeCell?.rowId === d.id ? 700 : 400))
      .attr('fill', (d) => (activeCell?.rowId === d.id ? '#f8fafc' : '#cbd5e1'))
      .text((d) => d.label);

    // Row aggregate drift totals on right edge
    const rowTotals = rows.map((r) => ({
      id: r.id,
      total: cells.filter((c) => c.rowId === r.id).reduce((sum, c) => sum + c.driftCount30d, 0),
    }));

    const rowTotalGroups = g
      .selectAll<SVGGElement, { id: string; total: number }>('g.ddh-row-total')
      .data(rowTotals, (d) => d.id)
      .join((enter) => {
        const rg = enter.append('g').attr('class', 'ddh-row-total');
        rg.append('rect').attr('class', 'ddh-rt-bg').attr('x', 0).attr('width', 62).attr('height', 5).attr('rx', 2.5).attr('fill', '#0f172a').attr('stroke', '#1e293b');
        rg.append('rect').attr('class', 'ddh-rt-bar').attr('x', 0).attr('height', 5).attr('rx', 2.5);
        rg.append('text').attr('class', 'ddh-rt-txt').attr('x', 0).attr('font-size', 10).attr('font-weight', 700).attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
        return rg;
      });

    rowTotalGroups.attr('transform', (d) => `translate(${innerWidth + 12}, ${yScale(d.id) ?? 0})`);
    rowTotalGroups.select('rect.ddh-rt-bg').attr('y', yScale.bandwidth() / 2 + 3);
    rowTotalGroups
      .select<SVGRectElement>('rect.ddh-rt-bar')
      .attr('y', yScale.bandwidth() / 2 + 3)
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('width', (d) => Math.min(62, Math.max(3, (d.total / 30) * 62)))
      .attr('fill', (d) => (d.total >= 20 ? '#f43f5e' : d.total >= 10 ? '#f59e0b' : '#10b981'));

    rowTotalGroups
      .select<SVGTextElement>('text.ddh-rt-txt')
      .attr('y', yScale.bandwidth() / 2 - 2)
      .attr('fill', (d) => (d.total >= 20 ? '#fda4af' : d.total >= 10 ? '#fcd34d' : '#6ee7b7'))
      .text((d) => `${d.total} drifts`);

    // Heatmap cells with smooth D3 transitions
    const cellGroups = g
      .selectAll<SVGGElement, DriftDensityCell>('g.ddh-cell')
      .data(cells, (d) => `${clusterMode}:${d.key}`)
      .join((enter) => {
        const cg = enter
          .append('g')
          .attr('class', 'ddh-cell')
          .style('cursor', 'pointer');
        cg.append('rect').attr('class', 'ddh-cell-rect').attr('rx', 5).attr('ry', 5).attr('fill-opacity', 0.25);
        cg.append('text')
          .attr('class', 'ddh-cell-txt')
          .attr('text-anchor', 'middle')
          .attr('font-size', 11)
          .attr('font-weight', 700)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
        return cg;
      });

    cellGroups
      .on('mouseenter', (_ev, d) => setSelectedKey(d.key))
      .on('click', (_ev, d) => setSelectedKey(d.key))
      .attr('transform', (d) => `translate(${xScale(d.colId) ?? 0},${yScale(d.rowId) ?? 0})`);

    cellGroups
      .select<SVGRectElement>('rect.ddh-cell-rect')
      .attr('width', xScale.bandwidth())
      .attr('height', yScale.bandwidth())
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('fill', (d) => getDensityColor(d.driftCount30d).fill)
      .attr('fill-opacity', 0.88)
      .attr('stroke', (d) => {
        if (activeCell?.key === d.key) return '#38bdf8';
        if (d.driftCount30d >= 9) return '#fda4af';
        return '#0f172a';
      })
      .attr('stroke-width', (d) => (activeCell?.key === d.key ? 2.2 : 1));

    cellGroups
      .select<SVGTextElement>('text.ddh-cell-txt')
      .attr('x', xScale.bandwidth() / 2)
      .attr('y', yScale.bandwidth() / 2 + 4)
      .attr('fill', (d) => getDensityColor(d.driftCount30d).text)
      .text((d) => `${d.driftCount30d}`);
  }, [cells, rows, cols, containerWidth, activeCell, clusterMode]);

  const handleReconcileCluster = (cell: DriftDensityCell) => {
    const token = `${clusterMode}:${cell.key}`;
    setReconciledKeys((prev) => (prev.includes(token) ? prev : [...prev, token]));
    setActionNotice(
      `[${formatZuluTime()}] Reconciled systemic drift cluster "${cell.rowLabel} / ${cell.colLabel}" (${cell.cisRuleId}) back to CIS-hardened baseline.`
    );
  };

  const activeVisual = getDensityColor(activeCell.driftCount30d);

  return (
    <section
      aria-label="Compliance Drift Density Heatmap"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3.5 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
            <span
              className={
                summary.systemicCount > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {summary.systemicCount} Systemic Lapse Cluster{summary.systemicCount === 1 ? '' : 's'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-amber-300">{summary.elevatedCount} Elevated Drift Cells</span>
            <span aria-hidden="true">·</span>
            <span className="text-slate-200">{summary.totalDrifts} Total 30d Drift Events</span>
            {summary.hotspot && summary.hotspot.driftCount30d > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span>
                  Hotspot: {summary.hotspot.rowLabel} / {summary.hotspot.colLabel}
                </span>
              </>
            )}
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            {clusterMode === 'GEOGRAPHIC' ? (
              <Globe2 className="w-4 h-4 text-rose-400 shrink-0" />
            ) : (
              <Layers className="w-4 h-4 text-amber-400 shrink-0" />
            )}
            <span>
              Compliance Drift Density Heatmap (D3.js) — Systemic CIS Hardening Lapse Clusters
            </span>
          </h2>
        </div>

        <div
          role="group"
          aria-label="Switch drift density clustering dimension"
          className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px] shrink-0"
        >
          <button
            type="button"
            onClick={() => {
              setClusterMode('GEOGRAPHIC');
              setSelectedKey('fjr::net');
            }}
            className={`px-3 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
              clusterMode === 'GEOGRAPHIC'
                ? 'bg-slate-800 text-cyan-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            By Geography
          </button>
          <button
            type="button"
            onClick={() => {
              setClusterMode('INFRA_TIER');
              setSelectedKey('edge-pqc::seg');
            }}
            className={`px-3 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
              clusterMode === 'INFRA_TIER'
                ? 'bg-slate-800 text-cyan-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            By Infrastructure Tier
          </button>
        </div>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setActionNotice(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Heatmap (8 cols) + Systemic Drift Cluster Inspector (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-2">
          <div className="text-[10.5px] font-mono text-slate-400">
            Hover or click any cluster cell to inspect affected nodes, CIS rule recurrence, and trigger remediation
          </div>
          <div ref={containerRef} className="w-full overflow-x-auto">
            <svg
              ref={svgRef}
              className="block w-full"
              role="img"
              aria-label="D3 Compliance Drift Density Heatmap clustering configuration drifts"
            />
          </div>
        </div>

        {/* Cluster Inspector */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-3.5">
          <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-slate-800">
            <div>
              <div className="text-[10.5px] font-mono text-cyan-300 font-semibold">
                {activeCell.cisRuleId}
              </div>
              <div className="text-sm font-bold text-slate-100 mt-0.5">
                {activeCell.rowLabel}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                Control Domain: {activeCell.colLabel}
              </div>
            </div>
            <span
              className={`text-[11px] font-mono font-bold whitespace-nowrap ${
                activeVisual.severity === 'SYSTEMIC'
                  ? 'text-rose-400'
                  : activeVisual.severity === 'ELEVATED'
                  ? 'text-amber-300'
                  : 'text-emerald-300'
              }`}
            >
              {activeVisual.severity === 'SYSTEMIC'
                ? 'SYSTEMIC LAPSE'
                : activeVisual.severity === 'ELEVATED'
                ? 'ELEVATED DRIFT'
                : 'NOMINAL'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-2.5 font-mono text-xs tabular-nums">
            <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-400">30d Drift Count</div>
              <div className="text-lg font-bold text-slate-100 mt-0.5">
                {activeCell.driftCount30d}
              </div>
            </div>
            <div className="p-2.5 rounded bg-slate-900 border border-slate-800">
              <div className="text-[10px] text-slate-400">Recurrence Rate</div>
              <div className="text-lg font-bold text-amber-300 mt-0.5">
                {activeCell.recurrencePct}%
              </div>
            </div>
          </div>

          <div className="space-y-1">
            <div className="text-[10.5px] font-mono text-slate-400">Systemic Root Cause</div>
            <p className="text-xs text-slate-200 leading-relaxed">{activeCell.rootCause}</p>
          </div>

          <div className="space-y-1">
            <div className="text-[10.5px] font-mono text-slate-400">Affected Cluster Nodes</div>
            <div className="text-[11px] font-mono text-cyan-300">
              {activeCell.affectedNodes.join(' · ') || 'None'}
            </div>
          </div>

          {activeCell.driftCount30d > 0 ? (
            <button
              type="button"
              onClick={() => handleReconcileCluster(activeCell)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs font-mono transition-colors cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Reconcile Cluster Baseline</span>
            </button>
          ) : (
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-emerald-400 pt-1">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Zero active configuration drift in this cluster.</span>
            </div>
          )}

          {summary.systemicCount > 0 && activeCell.driftCount30d === 0 && (
            <div className="text-[10.5px] font-mono text-amber-300 flex items-center gap-1.5 pt-1 border-t border-slate-800">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>
                {summary.systemicCount} systemic lapse cluster{summary.systemicCount === 1 ? '' : 's'} remain in matrix.
              </span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
