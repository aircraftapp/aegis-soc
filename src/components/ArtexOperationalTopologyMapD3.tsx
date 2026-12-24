import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  CheckCircle2,
  Network,
  Play,
  RotateCcw,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';
import { ArtexControlId } from '../utils/artexDefenseFramework';

interface ArtexOperationalTopologyMapD3Props {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents?: TelemetryEvent[];
  unmitigatedRpkiCount?: number;
}

type TopologyTier = 0 | 1 | 2 | 3;

interface TopologyNodeDatum {
  id: string;
  label: string;
  sublabel: string;
  ip: string;
  tier: TopologyTier;
  tierName: string;
  status: 'Gap' | 'Full Coverage';
  coveragePct: number;
  deltaPct: number;
  artexControls: ArtexControlId[];
  gapSummary: string;
  suggestedPlaybook: {
    id: string;
    title: string;
    slaSeconds: number;
    immediateAction: string;
  };
  x?: number;
  y?: number;
}

interface TopologyLinkDatum {
  id: string;
  sourceId: string;
  targetId: string;
  protocol: string;
  hasGap: boolean;
}

const TIER_LABELS: Record<TopologyTier, string> = {
  0: 'Perimeter Ingress',
  1: 'Core & Segmentation',
  2: 'EDR Workload Hosts',
  3: 'HSM & ZTNA Trust',
};

export const ArtexOperationalTopologyMapD3: React.FC<ArtexOperationalTopologyMapD3Props> = ({
  firewalls,
  edrSensors,
  telemetryEvents = [],
  unmitigatedRpkiCount = 2,
}) => {
  const [statusFilter, setStatusFilter] = useState<'all' | 'Gap' | 'Full Coverage'>('all');
  const [remediatedNodeIds, setRemediatedNodeIds] = useState<string[]>([]);
  const [hoveredNode, setHoveredNode] = useState<{
    node: TopologyNodeDatum;
    x: number;
    y: number;
  } | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [svgWidth, setSvgWidth] = useState<number>(920);

  // Build live operational node-to-node ARTEX coverage topology
  const { nodes, links } = useMemo<{
    nodes: TopologyNodeDatum[];
    links: TopologyLinkDatum[];
  }>(() => {
    const builtNodes: TopologyNodeDatum[] = [];

    // Tier 0 & Tier 1: Firewalls
    const fwSlice = firewalls.slice(0, 6);
    fwSlice.forEach((fw, idx) => {
      const isRemediated = remediatedNodeIds.includes(fw.id);
      const isEdge =
        fw.type === 'openbsd_pf' || fw.type === 'palo_alto' || idx < 2;
      const tier: TopologyTier = isEdge ? 0 : 1;

      const hasActiveAlert = telemetryEvents.some(
        (e) =>
          (e.severity === 'critical' || e.severity === 'high') &&
          e.device.toLowerCase().includes(fw.name.toLowerCase())
      );

      const cfg = (fw.configPreview || '').toLowerCase();
      const missingRpki = isEdge && !cfg.includes('rpki') && unmitigatedRpkiCount > 0;
      const incompleteTables = fw.activeDynamicTables.length < 2;
      const hasGap = !isRemediated && (fw.status !== 'enforcing' || hasActiveAlert || missingRpki || incompleteTables);

      const coveragePct = hasGap ? (hasActiveAlert ? 84 : 89) : 98;
      const deltaPct = coveragePct - 95;

      builtNodes.push({
        id: fw.id,
        label: fw.name,
        sublabel: fw.osVersion.split(' ')[0] + ' Firewall',
        ip: fw.ip,
        tier,
        tierName: TIER_LABELS[tier],
        status: hasGap ? 'Gap' : 'Full Coverage',
        coveragePct,
        deltaPct,
        artexControls: isEdge ? ['ARTEX-DC-01', 'ARTEX-DC-06'] : ['ARTEX-DC-03', 'ARTEX-DC-02'],
        gapSummary: hasGap
          ? missingRpki
            ? `Missing RPKI-invalid upstream route-map rejection (${unmitigatedRpkiCount} open invalid prefixes).`
            : hasActiveAlert
            ? 'Active high-severity ingress alerts exceed ARTEX automated burst drop threshold.'
            : 'Dynamic C2/segmentation block table lacks synchronized dual-feed STIX/MISP updates.'
          : 'All perimeter & segmentation ARTEX rules enforcing within sovereign latency SLA.',
        suggestedPlaybook: missingRpki
          ? {
              id: 'PB-ARTEX-06',
              title: 'Regional RPKI Invalid Prefix Upstream Route-Map Rejection',
              slaSeconds: 2.2,
              immediateAction: 'Apply strict route-map RPKI-STRICT deny 10 across border eBGP peers',
            }
          : isEdge
          ? {
              id: 'PB-SOAR-02',
              title: 'Perimeter DDoS & Stateful SYN Flood Inoculation',
              slaSeconds: 1.9,
              immediateAction: 'Synchronize PF <bruteforce> & XDP line-rate drop maps on ingress NICs',
            }
          : {
              id: 'PB-SOAR-01',
              title: 'C2 Beaconing & In-Memory Exfiltration Lockdown',
              slaSeconds: 3.8,
              immediateAction: 'Push EDL-ARTEX-C2-Drop & flush suspicious egress TLS states',
            },
      });
    });

    // Tier 2: EDR Workload Sensors
    const edrSlice = edrSensors.slice(0, 4);
    edrSlice.forEach((sensor) => {
      const isRemediated = remediatedNodeIds.includes(sensor.id);
      const pol = sensor.preventionPolicy;
      const disabledPolicies = [
        !pol.blockMemfdExecution && 'blockMemfdExecution',
        !pol.ptraceAntiInjection && 'ptraceAntiInjection',
        !pol.autoQuarantineOnHighScore && 'autoQuarantineOnHighScore',
        !pol.ransomwareCanaryShield && 'ransomwareCanaryShield',
        !pol.blockUnsignedBinaries && 'blockUnsignedBinaries',
      ].filter(Boolean) as string[];

      const hasUnremediatedFim = sensor.fimEvents.some(
        (f) => !f.remediated && f.changeType !== 'VERIFIED'
      );
      const hasGap =
        !isRemediated &&
        (sensor.status !== 'online' || disabledPolicies.length > 0 || hasUnremediatedFim || sensor.anomalyScore >= 65);

      const coveragePct = hasGap
        ? Math.max(76, 93 - disabledPolicies.length * 5 - (hasUnremediatedFim ? 4 : 0))
        : 98;
      const deltaPct = coveragePct - 96;

      builtNodes.push({
        id: sensor.id,
        label: sensor.hostname,
        sublabel: sensor.kernelEngine,
        ip: sensor.ip,
        tier: 2,
        tierName: TIER_LABELS[2],
        status: hasGap ? 'Gap' : 'Full Coverage',
        coveragePct,
        deltaPct,
        artexControls: ['ARTEX-DC-02', 'ARTEX-DC-05'],
        gapSummary: hasGap
          ? disabledPolicies.length > 0
            ? `Disabled EDR prevention policies: ${disabledPolicies.join(', ')}.`
            : 'Elevated runtime anomaly or unremediated FIM drift requires LSM strict enforcement.'
          : 'eBPF LSM runtime containment, FIM locks, and unsigned binary blocks fully enforced.',
        suggestedPlaybook: {
          id: 'PB-SOAR-03',
          title: 'EDR Ransomware & Fileless Memory Process Isolation',
          slaSeconds: 1.6,
          immediateAction: 'Enforce eBPF LSM memfd/ptrace block, freeze anomalous cgroup, and capture RAM',
        },
      });
    });

    // Tier 3: Sovereign Crypto (Open-Source HSM (Nitrokey NetHSM / CrypTech)) & ZTNA Trust Nodes
    const hsmTelemetryAlert = telemetryEvents.some(
      (e) =>
        e.platform === 'OpenHSM' ||
        e.device.toLowerCase().includes('oss-hsm') ||
        e.message.toLowerCase().includes('open-source hsm')
    );
    const hsmVaultRemediated = remediatedNodeIds.includes('oss-hsm-eu-vault01');
    const hsmVaultHasGap = !hsmVaultRemediated && hsmTelemetryAlert;

    builtNodes.push({
      id: 'oss-hsm-eu-vault01',
      label: 'oss-hsm-eu-vault01',
      sublabel: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (Paris Primary)',
      ip: '10.200.9.10',
      tier: 3,
      tierName: TIER_LABELS[3],
      status: hsmVaultHasGap ? 'Gap' : 'Full Coverage',
      coveragePct: hsmVaultHasGap ? 82 : 99,
      deltaPct: hsmVaultHasGap ? -16 : +1,
      artexControls: ['ARTEX-DC-04'],
      gapSummary: hsmVaultHasGap
        ? 'PKCS#11 C_Login spray & NTLS clock skew detected on Slot-0 (zeroization guard required).'
        : 'FIPS 140-3 Level 3 HA quorum synced; VLAN-9 NTLS cert pinning and PED sensors nominal.',
      suggestedPlaybook: {
        id: 'PB-ARTEX-04',
        title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Isolation & HA Quorum Failover',
        slaSeconds: 3.1,
        immediateAction: 'Pin VLAN-9 TCP/1792 allowlist, freeze PKCS#11 retries, and fail over to Standby02',
      },
    });

    builtNodes.push({
      id: 'oss-hsm-ha-standby02',
      label: 'oss-hsm-ha-standby02',
      sublabel: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (Frankfurt HA)',
      ip: '10.200.9.11',
      tier: 3,
      tierName: TIER_LABELS[3],
      status: 'Full Coverage',
      coveragePct: 99,
      deltaPct: +1,
      artexControls: ['ARTEX-DC-04'],
      gapSummary: 'Standby HA partition synchronized (0.14ms replication lag); ML-KEM-1024 wrapping healthy.',
      suggestedPlaybook: {
        id: 'PB-ARTEX-04',
        title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Isolation & HA Quorum Failover',
        slaSeconds: 3.1,
        immediateAction: 'Ready for instant ML-DSA-65 signing quorum promotion with zero downtime',
      },
    });

    const ztnaRemediated = remediatedNodeIds.includes('ztna-pqc-broker-eu01');
    const ztnaHasGap = !ztnaRemediated;
    builtNodes.push({
      id: 'ztna-pqc-broker-eu01',
      label: 'ztna-pqc-broker-eu01',
      sublabel: 'ML-KEM-768 ZTNA Policy Broker',
      ip: '10.200.4.20',
      tier: 3,
      tierName: TIER_LABELS[3],
      status: ztnaHasGap ? 'Gap' : 'Full Coverage',
      coveragePct: ztnaHasGap ? 86 : 97,
      deltaPct: ztnaHasGap ? -6 : +5,
      artexControls: ['ARTEX-DC-05'],
      gapSummary: ztnaHasGap
        ? '2 staging ZTNA relays still accept legacy long-lived PKCS#12 certificates (>15m TTL).'
        : 'All ZTNA peers gated by continuous device posture checks and 15m ephemeral SPIFFE SVIDs.',
      suggestedPlaybook: {
        id: 'PB-ARTEX-05',
        title: 'ZTNA East-West Micro-Segmentation & Ephemeral SVID Revocation',
        slaSeconds: 2.6,
        immediateAction: 'Revoke static PKCS#12 leases and enforce hardware-attested 15m SPIFFE SVIDs',
      },
    });

    // Build deterministic node-to-node operational links across tiers
    const tier0 = builtNodes.filter((n) => n.tier === 0);
    const tier1 = builtNodes.filter((n) => n.tier === 1);
    const tier2 = builtNodes.filter((n) => n.tier === 2);
    const tier3 = builtNodes.filter((n) => n.tier === 3);

    const builtLinks: TopologyLinkDatum[] = [];
    const addLink = (src: TopologyNodeDatum, dst: TopologyNodeDatum, protocol: string) => {
      builtLinks.push({
        id: `${src.id}->${dst.id}`,
        sourceId: src.id,
        targetId: dst.id,
        protocol,
        hasGap: src.status === 'Gap' || dst.status === 'Gap',
      });
    };

    // Tier 0 -> Tier 1 (North-South perimeter to segmentation)
    tier0.forEach((n0, i) => {
      tier1.forEach((n1, j) => {
        if (i === j || j === (i + 1) % Math.max(1, tier1.length)) {
          addLink(n0, n1, 'RPKI / XDP Filter');
        }
      });
    });

    // Tier 1 -> Tier 2 (Segmentation to EDR Workload Hosts)
    tier1.forEach((n1, i) => {
      tier2.forEach((n2, j) => {
        if (j % Math.max(1, tier1.length) === i || (i === 0 && j === 0)) {
          addLink(n1, n2, 'eBPF LSM / mTLS');
        }
      });
    });

    // Tier 2 -> Tier 3 (Workloads to HSM & ZTNA Trust Plane)
    tier2.forEach((n2, i) => {
      const targetTrust = tier3[i % Math.max(1, tier3.length)];
      if (targetTrust) {
        addLink(n2, targetTrust, targetTrust.id.includes('luna') ? 'NTLS TCP/1792' : 'ML-KEM-768 ZTNA');
      }
      // Also link first EDR sensor to ZTNA broker for full graph visibility
      if (i === 0 && tier3[2]) {
        addLink(n2, tier3[2], 'SPIFFE SVID');
      }
    });

    // HA link between Primary & Standby Open-Source HSM (Nitrokey NetHSM / CrypTech)
    const hsm1 = tier3.find((n) => n.id === 'oss-hsm-eu-vault01');
    const hsm2 = tier3.find((n) => n.id === 'oss-hsm-ha-standby02');
    if (hsm1 && hsm2) {
      addLink(hsm1, hsm2, 'HA Sync Quorum');
    }

    return { nodes: builtNodes, links: builtLinks };
  }, [firewalls, edrSensors, telemetryEvents, unmitigatedRpkiCount, remediatedNodeIds]);

  const summary = useMemo(() => {
    const gapNodes = nodes.filter((n) => n.status === 'Gap');
    const fullNodes = nodes.filter((n) => n.status === 'Full Coverage');
    return {
      total: nodes.length,
      gapCount: gapNodes.length,
      fullCount: fullNodes.length,
      coverageRatioPct: Math.round((fullNodes.length / Math.max(1, nodes.length)) * 100),
    };
  }, [nodes]);

  const selectedNode = useMemo(() => {
    if (selectedNodeId) {
      const found = nodes.find((n) => n.id === selectedNodeId);
      if (found) return found;
    }
    return nodes.find((n) => n.status === 'Gap') || nodes[0] || null;
  }, [nodes, selectedNodeId]);

  // Measure SVG container width responsively
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.floor(entry.contentRect.width);
        if (w > 300) setSvgWidth(w);
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Render D3.js Operational Topology Map
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || nodes.length === 0) return;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const width = Math.max(680, svgWidth);
    const height = 400;
    const padX = 95;
    const padTop = 52;
    const padBottom = 34;

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', height);

    const tiers: TopologyTier[] = [0, 1, 2, 3];
    const colSpacing = (width - padX * 2) / (tiers.length - 1);

    // Position nodes cleanly by operational tier
    const positionedMap = new Map<string, TopologyNodeDatum & { x: number; y: number }>();

    tiers.forEach((tier) => {
      const colX = padX + tier * colSpacing;
      const tierNodes = nodes.filter((n) => n.tier === tier);
      const usableH = height - padTop - padBottom;
      const stepY = usableH / Math.max(1, tierNodes.length);

      // Subtle vertical tier column header & guide line
      svg
        .append('line')
        .attr('x1', colX)
        .attr('x2', colX)
        .attr('y1', 30)
        .attr('y2', height - 14)
        .attr('stroke', '#1e293b')
        .attr('stroke-width', 1)
        .attr('stroke-dasharray', '3,4');

      svg
        .append('text')
        .attr('x', colX)
        .attr('y', 18)
        .attr('text-anchor', 'middle')
        .attr('fill', '#94a3b8')
        .attr('font-size', '11px')
        .attr('font-weight', '600')
        .text(TIER_LABELS[tier]);

      tierNodes.forEach((n, idx) => {
        const ny = padTop + stepY * idx + stepY / 2;
        positionedMap.set(n.id, { ...n, x: colX, y: ny });
      });
    });

    const linkGroup = svg.append('g').attr('class', 'topology-links');
    const nodeGroup = svg.append('g').attr('class', 'topology-nodes');

    // Draw smooth Bezier node-to-node links
    links.forEach((lnk) => {
      const src = positionedMap.get(lnk.sourceId);
      const dst = positionedMap.get(lnk.targetId);
      if (!src || !dst) return;

      const isVisible =
        statusFilter === 'all' ||
        src.status === statusFilter ||
        dst.status === statusFilter;

      const isSameColumn = Math.abs(src.x - dst.x) < 10;
      const pathD = isSameColumn
        ? `M ${src.x} ${src.y} C ${src.x + 48} ${src.y}, ${dst.x + 48} ${dst.y}, ${dst.x} ${dst.y}`
        : `M ${src.x} ${src.y} C ${(src.x + dst.x) / 2} ${src.y}, ${(src.x + dst.x) / 2} ${dst.y}, ${dst.x} ${dst.y}`;

      linkGroup
        .append('path')
        .attr('d', pathD)
        .attr('fill', 'none')
        .attr('stroke', lnk.hasGap ? '#ef4444' : '#10b981')
        .attr('stroke-width', lnk.hasGap ? 1.8 : 1.5)
        .attr('stroke-dasharray', lnk.hasGap ? '5,4' : 'none')
        .attr('opacity', isVisible ? (lnk.hasGap ? 0.72 : 0.45) : 0.12);
    });

    // Draw interactive operational nodes (Red = Gap, Emerald = Full Coverage)
    Array.from(positionedMap.values()).forEach((node) => {
      const isMatch = statusFilter === 'all' || node.status === statusFilter;
      const isSelected = selectedNode?.id === node.id;
      const isGap = node.status === 'Gap';

      const g = nodeGroup
        .append('g')
        .attr('transform', `translate(${node.x.toFixed(1)}, ${node.y.toFixed(1)})`)
        .attr('opacity', isMatch ? 1 : 0.25)
        .style('cursor', 'pointer')
        .on('mouseenter', () => {
          setHoveredNode({ node, x: node.x, y: node.y });
        })
        .on('mouseleave', () => {
          setHoveredNode(null);
        })
        .on('click', () => {
          setSelectedNodeId(node.id);
        });

      // Outer focus ring if selected
      if (isSelected) {
        g.append('rect')
          .attr('x', -78)
          .attr('y', -25)
          .attr('width', 156)
          .attr('height', 50)
          .attr('rx', 10)
          .attr('fill', 'none')
          .attr('stroke', '#38bdf8')
          .attr('stroke-width', 1.75);
      }

      // Node card body
      g.append('rect')
        .attr('x', -74)
        .attr('y', -21)
        .attr('width', 148)
        .attr('height', 42)
        .attr('rx', 8)
        .attr('fill', isGap ? 'rgba(69, 10, 10, 0.88)' : 'rgba(6, 78, 59, 0.72)')
        .attr('stroke', isGap ? '#ef4444' : '#10b981')
        .attr('stroke-width', isGap ? 1.75 : 1.4);

      // Node status indicator circle inside left edge (paired with explicit text below)
      g.append('circle')
        .attr('cx', -61)
        .attr('cy', -5)
        .attr('r', 4)
        .attr('fill', isGap ? '#ef4444' : '#10b981');

      // Node Hostname
      g.append('text')
        .attr('x', -51)
        .attr('y', -2)
        .attr('fill', '#f8fafc')
        .attr('font-size', '10.5px')
        .attr('font-weight', '700')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(node.label.length > 17 ? `${node.label.slice(0, 15)}…` : node.label);

      // Explicit Status Text + Coverage %
      g.append('text')
        .attr('x', -51)
        .attr('y', 12)
        .attr('fill', isGap ? '#fca5a5' : '#6ee7b7')
        .attr('font-size', '9.5px')
        .attr('font-weight', '600')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(isGap ? `Gap (${node.deltaPct}%)` : `Full Coverage (${node.coveragePct}%)`);
    });
  }, [nodes, links, svgWidth, statusFilter, selectedNode]);

  const handleToggleNodeMitigation = (id: string) => {
    setRemediatedNodeIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  return (
    <section
      aria-label="ARTEX Operational Topology Map"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold">D3.js Node-to-Node Control Coverage</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-emerald-400 font-semibold">
              {summary.fullCount} Full Coverage
            </span>
            <span aria-hidden="true">·</span>
            <span
              className={`font-mono tabular-nums font-semibold ${
                summary.gapCount > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {summary.gapCount} Gap {summary.gapCount === 1 ? 'Node' : 'Nodes'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              Topology Readiness: {summary.coverageRatioPct}%
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Network className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>ARTEX Operational Topology Map</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Real-time sovereign control-plane topology tracing ARTEX defensive alignment from
            perimeter gateways through segmentation fabrics and EDR hosts to Open-Source HSM (Nitrokey NetHSM / CrypTech) and
            ZTNA brokers. Hover any node for immediate mitigation playbook suggestions.
          </p>
        </div>

        {/* Filter & Fleet Remediation Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-xs">
            {(
              [
                { id: 'all', label: `All (${summary.total})` },
                { id: 'Gap', label: `Gap (${summary.gapCount})` },
                { id: 'Full Coverage', label: `Full Coverage (${summary.fullCount})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusFilter(tab.id)}
                className={`px-2.5 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  statusFilter === tab.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {summary.gapCount > 0 ? (
            <button
              type="button"
              onClick={() => setRemediatedNodeIds(nodes.map((n) => n.id))}
              className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Remediate All Gaps</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => setRemediatedNodeIds([])}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" />
              <span>Reset Live State</span>
            </button>
          )}
        </div>
      </div>

      {/* D3 Topology Canvas with Immediate Hover Mitigation Playbook Popover */}
      <div
        ref={containerRef}
        className="relative bg-slate-950/70 border border-slate-800 rounded-xl p-3 overflow-x-auto"
      >
        <svg
          ref={svgRef}
          role="img"
          aria-label="D3 ARTEX Operational Topology Map visualizing Gap nodes in red and Full Coverage nodes in emerald"
          className="w-full min-w-[680px]"
        />

        {/* Floating Immediate Hover Playbook Tooltip */}
        {hoveredNode && (
          <div
            className="pointer-events-none absolute z-20 w-80 p-3.5 rounded-xl bg-slate-900/95 border border-slate-700 shadow-2xl space-y-2"
            style={{
              left: `${Math.min(Math.max(16, hoveredNode.x - 140), Math.max(16, svgWidth - 336))}px`,
              top: hoveredNode.y > 230 ? `${Math.max(12, hoveredNode.y - 196)}px` : `${hoveredNode.y + 30}px`,
            }}
          >
            <div className="flex items-center justify-between gap-2 text-xs font-mono">
              <span className="font-bold text-slate-100 truncate">{hoveredNode.node.label}</span>
              <span
                className={`font-semibold inline-flex items-center gap-1 shrink-0 ${
                  hoveredNode.node.status === 'Gap' ? 'text-red-400' : 'text-emerald-400'
                }`}
              >
                {hoveredNode.node.status === 'Gap' ? (
                  <AlertTriangle className="w-3 h-3" />
                ) : (
                  <CheckCircle2 className="w-3 h-3" />
                )}
                <span>{hoveredNode.node.status}</span>
              </span>
            </div>

            <div className="text-[11px] text-slate-400 font-mono">
              {hoveredNode.node.tierName} · {hoveredNode.node.ip} ·{' '}
              {hoveredNode.node.artexControls.join(', ')}
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">{hoveredNode.node.gapSummary}</p>

            <div className="pt-2 border-t border-slate-800 space-y-1">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-cyan-300 font-semibold">
                  Suggested Playbook: {hoveredNode.node.suggestedPlaybook.id}
                </span>
                <span className="text-emerald-400 tabular-nums">
                  SLA {hoveredNode.node.suggestedPlaybook.slaSeconds}s
                </span>
              </div>
              <div className="text-xs font-semibold text-slate-100">
                {hoveredNode.node.suggestedPlaybook.title}
              </div>
              <div className="text-[11px] text-slate-400 leading-snug">
                {hoveredNode.node.suggestedPlaybook.immediateAction}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Selected Node Action Strip + Legend */}
      {selectedNode && (
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-1 text-xs">
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            <span className="font-mono font-bold text-slate-100 inline-flex items-center gap-1.5">
              <Shield
                className={`w-4 h-4 shrink-0 ${
                  selectedNode.status === 'Gap' ? 'text-red-400' : 'text-emerald-400'
                }`}
              />
              <span>{selectedNode.label}</span>
            </span>
            <span className="text-slate-500" aria-hidden="true">·</span>
            <span
              className={`font-mono font-semibold ${
                selectedNode.status === 'Gap' ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {selectedNode.status} ({selectedNode.coveragePct}%)
            </span>
            <span className="text-slate-500" aria-hidden="true">·</span>
            <span className="text-slate-300 truncate">
              Playbook <strong className="text-cyan-300 font-mono">{selectedNode.suggestedPlaybook.id}</strong>:{' '}
              {selectedNode.suggestedPlaybook.immediateAction}
            </span>
          </div>

          <button
            type="button"
            onClick={() => handleToggleNodeMitigation(selectedNode.id)}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 border ${
              selectedNode.status === 'Gap'
                ? 'bg-red-600 hover:bg-red-500 border-red-500 text-white'
                : 'bg-emerald-950/70 hover:bg-emerald-950 border-emerald-700 text-emerald-300'
            }`}
          >
            {selectedNode.status === 'Gap' ? (
              <>
                <Play className="w-3.5 h-3.5 fill-current shrink-0" />
                <span>Execute {selectedNode.suggestedPlaybook.id}</span>
              </>
            ) : (
              <>
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>Full Coverage Enforced</span>
              </>
            )}
          </button>
        </div>
      )}
    </section>
  );
};
