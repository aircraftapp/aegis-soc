import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  Wrench,
  AlertTriangle,
  Flame,
  Cpu,
  Workflow,
  RotateCcw,
} from 'lucide-react';
import {
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import { ComplianceAuditLogEntry } from '../data/complianceAuditLogData';

interface DoraComplianceGapAnalysisD3Props {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  playbooks: SoarPlaybook[];
  telemetryEvents: TelemetryEvent[];
  auditLogEntries?: ComplianceAuditLogEntry[];
  onRemediationNotice?: (msg: string) => void;
}

type AssetLayer = 'FIREWALL' | 'EDR' | 'PLAYBOOK';
type LayerFilter = 'ALL' | AssetLayer | 'GAPS_ONLY';

interface DoraControlPrimitive {
  id: string;
  article: string;
  name: string;
  shortName: string;
  description: string;
}

const DORA_CONTROL_PRIMITIVES: DoraControlPrimitive[] = [
  {
    id: 'DORA-ART6',
    article: 'Art. 6–8',
    name: 'ICT Risk Governance & Perimeter Hardening',
    shortName: 'Art. 6–8 Perimeter',
    description: 'Continuous enforcing-mode multi-OS perimeter firewalls with active dynamic block tables.',
  },
  {
    id: 'DORA-ART9',
    article: 'Art. 9(2)',
    name: 'Protection, Prevention & Kernel Guardrails',
    shortName: 'Art. 9 Protection',
    description: 'Memory execution blocking, ptrace anti-injection, unsigned binary prevention, and ransomware canaries.',
  },
  {
    id: 'DORA-ART10',
    article: 'Art. 10',
    name: 'Anomalous Activity & FIM Detection',
    shortName: 'Art. 10 Detection',
    description: 'Active endpoint telemetry, zero unremediated FIM drifts, and low-loss monitoring pipelines.',
  },
  {
    id: 'DORA-ART11',
    article: 'Art. 11',
    name: 'Automated Response & Rapid Recovery',
    shortName: 'Art. 11 Response',
    description: 'Automated SOAR containment playbooks executing within <= 35s MTTC with verified rollback actions.',
  },
  {
    id: 'DORA-ART17',
    article: 'Art. 17–19',
    name: 'Incident Management & Audit Attribution',
    shortName: 'Art. 17–19 Audit',
    description: 'End-to-end automated containment attribution across SOC engineers and AI agents for 4h Art. 19 notices.',
  },
  {
    id: 'DORA-ART24',
    article: 'Art. 24–27',
    name: 'Operational Resilience & TLPT Verification',
    shortName: 'Art. 24–27 TLPT',
    description: 'Validated multi-platform playbooks and tested resilience controls across firewalls and EDR fleets.',
  },
];

interface EvaluatedAssetNode {
  id: string;
  label: string;
  subLabel: string;
  layer: AssetLayer;
  mappedPrimitives: string[];
  missingControls: { primitiveId: string; detail: string; remediationHint: string }[];
  hasGap: boolean;
}

interface EvaluatedPrimitiveNode extends DoraControlPrimitive {
  linkedAssetIds: string[];
  gapAssetIds: string[];
  coveragePct: number;
  hasGap: boolean;
}

interface GapLink {
  id: string;
  sourceId: string;
  targetId: string;
  isGap: boolean;
}

export const DoraComplianceGapAnalysisD3: React.FC<
  DoraComplianceGapAnalysisD3Props
> = ({
  firewalls,
  edrSensors,
  playbooks,
  telemetryEvents,
  auditLogEntries = [],
  onRemediationNotice,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [layerFilter, setLayerFilter] = useState<LayerFilter>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [remediatedAssetIds, setRemediatedAssetIds] = useState<Set<string>>(new Set());

  const { assetNodes, primitiveNodes, links, totalGaps, overallCoveragePct } = useMemo(() => {
    const assets: EvaluatedAssetNode[] = [];

    // 1. Evaluate Firewalls against DORA-ART6, DORA-ART9, DORA-ART24
    firewalls.forEach((fw) => {
      const isRemediated = remediatedAssetIds.has(fw.id);
      const missing: EvaluatedAssetNode['missingControls'] = [];

      if (!isRemediated) {
        if (fw.status !== 'enforcing') {
          missing.push({
            primitiveId: 'DORA-ART6',
            detail: `Firewall operating in "${fw.status}" mode instead of strict "enforcing" state.`,
            remediationHint: `Promote ${fw.name} to enforcing mode and lock active rule table.`,
          });
        }
        if (fw.activeDynamicTables.length === 0) {
          missing.push({
            primitiveId: 'DORA-ART6',
            detail: 'No dynamic threat block tables configured for automated IOC sync.',
            remediationHint: `Initialize dynamic deny table on ${fw.name}.`,
          });
        }
        if (fw.packetLossPct >= 0.4) {
          missing.push({
            primitiveId: 'DORA-ART24',
            detail: `Elevated packet loss (${fw.packetLossPct}%) exceeds DORA resilience threshold (< 0.4%).`,
            remediationHint: `Shift ${fw.name} ingress queues to XDP/RSS failover path.`,
          });
        }
        if (fw.activeRulesCount < 15) {
          missing.push({
            primitiveId: 'DORA-ART9',
            detail: `Minimal active policy rule count (${fw.activeRulesCount}) indicates incomplete egress segmentation.`,
            remediationHint: `Deploy baseline DORA Art. 9 egress segmentation policy set to ${fw.name}.`,
          });
        }
      }

      assets.push({
        id: fw.id,
        label: fw.name,
        subLabel: `${fw.type.replace(/_/g, ' ')} · ${fw.status}`,
        layer: 'FIREWALL',
        mappedPrimitives: ['DORA-ART6', 'DORA-ART9', 'DORA-ART24'],
        missingControls: missing,
        hasGap: missing.length > 0,
      });
    });

    // 2. Evaluate EDR Sensors against DORA-ART9, DORA-ART10, DORA-ART17
    edrSensors.forEach((sensor) => {
      const isRemediated = remediatedAssetIds.has(sensor.id);
      const missing: EvaluatedAssetNode['missingControls'] = [];

      if (!isRemediated) {
        const pol = sensor.preventionPolicy;
        const disabledPolicies: string[] = [];
        if (!pol.blockMemfdExecution) disabledPolicies.push('blockMemfdExecution');
        if (!pol.ptraceAntiInjection) disabledPolicies.push('ptraceAntiInjection');
        if (!pol.autoQuarantineOnHighScore) disabledPolicies.push('autoQuarantineOnHighScore');
        if (!pol.ransomwareCanaryShield) disabledPolicies.push('ransomwareCanaryShield');
        if (!pol.blockUnsignedBinaries) disabledPolicies.push('blockUnsignedBinaries');

        if (disabledPolicies.length > 0) {
          missing.push({
            primitiveId: 'DORA-ART9',
            detail: `Disabled EDR prevention controls: ${disabledPolicies.join(', ')}.`,
            remediationHint: `Enable all 5 kernel prevention toggles on ${sensor.hostname}.`,
          });
        }

        const openFim = sensor.fimEvents.filter((f) => !f.remediated && f.changeType !== 'VERIFIED');
        if (openFim.length > 0) {
          missing.push({
            primitiveId: 'DORA-ART10',
            detail: `${openFim.length} unremediated File Integrity Monitoring (FIM) drift event(s) detected.`,
            remediationHint: `Restore baseline hashes and seal FIM alerts on ${sensor.hostname}.`,
          });
        }

        if (sensor.status === 'warning' || sensor.anomalyScore >= 50) {
          missing.push({
            primitiveId: 'DORA-ART17',
            detail: `Active high anomaly score (${sensor.anomalyScore}) awaiting formal incident closure.`,
            remediationHint: `Run forensic triage bundle & close Art. 17 classification on ${sensor.hostname}.`,
          });
        }
      }

      assets.push({
        id: sensor.id,
        label: sensor.hostname,
        subLabel: `${sensor.os} · ${sensor.status}`,
        layer: 'EDR',
        mappedPrimitives: ['DORA-ART9', 'DORA-ART10', 'DORA-ART17'],
        missingControls: missing,
        hasGap: missing.length > 0,
      });
    });

    // 3. Evaluate SOAR Playbooks against DORA-ART11, DORA-ART17, DORA-ART24
    playbooks.forEach((pb) => {
      const isRemediated = remediatedAssetIds.has(pb.playbookId);
      const missing: EvaluatedAssetNode['missingControls'] = [];

      if (!isRemediated) {
        const manualSteps = pb.steps.filter((s) => s.executionType !== 'Automated');
        if (manualSteps.length > 0) {
          missing.push({
            primitiveId: 'DORA-ART11',
            detail: `${manualSteps.length} manual approval step(s) block zero-touch DORA Art. 11 containment.`,
            remediationHint: `Promote manual step(s) in ${pb.playbookId} to policy-guarded automated execution.`,
          });
        }
        if ((pb.estimatedContainmentSeconds || 0) > 35) {
          missing.push({
            primitiveId: 'DORA-ART11',
            detail: `Estimated containment time (${pb.estimatedContainmentSeconds}s) exceeds 35s automated SLA.`,
            remediationHint: `Parallelize containment actions in ${pb.playbookId} to achieve <= 20s MTTC.`,
          });
        }
        if (auditLogEntries.length === 0 && telemetryEvents.length > 0) {
          missing.push({
            primitiveId: 'DORA-ART17',
            detail: 'No attributed 30-day compliance audit trail entries linked to playbook runs.',
            remediationHint: `Enable immutable SOC/AI actor logging for ${pb.playbookId}.`,
          });
        }
        if (pb.steps.some((s) => !s.rollbackAction)) {
          missing.push({
            primitiveId: 'DORA-ART24',
            detail: 'One or more playbook steps lack a verified rollback procedure for resilience drills.',
            remediationHint: `Attach automated rollback verification to all steps in ${pb.playbookId}.`,
          });
        }
      }

      assets.push({
        id: pb.playbookId,
        label: pb.playbookId,
        subLabel: `${pb.title.slice(0, 26)}`,
        layer: 'PLAYBOOK',
        mappedPrimitives: ['DORA-ART11', 'DORA-ART17', 'DORA-ART24'],
        missingControls: missing,
        hasGap: missing.length > 0,
      });
    });

    // Filter displayed assets
    const visibleAssets = assets.filter((a) => {
      if (layerFilter === 'ALL') return true;
      if (layerFilter === 'GAPS_ONLY') return a.hasGap;
      return a.layer === layerFilter;
    });

    // Build links & DORA primitive summaries
    const builtLinks: GapLink[] = [];
    const primitives: EvaluatedPrimitiveNode[] = DORA_CONTROL_PRIMITIVES.map((prim) => {
      const linked = assets.filter((a) => a.mappedPrimitives.includes(prim.id));
      const gapped = linked.filter((a) =>
        a.missingControls.some((mc) => mc.primitiveId === prim.id)
      );
      const coveragePct =
        linked.length > 0
          ? Math.round(((linked.length - gapped.length) / linked.length) * 100)
          : 100;

      return {
        ...prim,
        linkedAssetIds: linked.map((a) => a.id),
        gapAssetIds: gapped.map((a) => a.id),
        coveragePct,
        hasGap: gapped.length > 0,
      };
    });

    visibleAssets.forEach((asset) => {
      asset.mappedPrimitives.forEach((primId) => {
        const isGap = asset.missingControls.some((mc) => mc.primitiveId === primId);
        builtLinks.push({
          id: `${asset.id}__${primId}`,
          sourceId: asset.id,
          targetId: primId,
          isGap,
        });
      });
    });

    const gapCount = assets.filter((a) => a.hasGap).length;
    const avgCov =
      primitives.length > 0
        ? Math.round(primitives.reduce((acc, p) => acc + p.coveragePct, 0) / primitives.length)
        : 100;

    return {
      assetNodes: visibleAssets,
      primitiveNodes: primitives,
      links: builtLinks,
      totalGaps: gapCount,
      overallCoveragePct: avgCov,
    };
  }, [firewalls, edrSensors, playbooks, telemetryEvents.length, auditLogEntries.length, layerFilter, remediatedAssetIds]);

  // Render D3.js Bipartite Control-Mapping Graph
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 880;
    const rowCount = Math.max(assetNodes.length, primitiveNodes.length, 6);
    const height = Math.max(360, rowCount * 46 + 64);

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const leftX = 24;
    const leftNodeW = 245;
    const rightNodeW = 245;
    const rightX = width - rightNodeW - 24;
    const nodeH = 34;

    // Column headings
    svg
      .append('text')
      .attr('x', leftX)
      .attr('y', 22)
      .attr('fill', '#94a3b8')
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text('ACTIVE FLEET CONFIGURATIONS (FW / EDR / SOAR)');

    svg
      .append('text')
      .attr('x', rightX)
      .attr('y', 22)
      .attr('fill', '#94a3b8')
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text('EU DORA REGULATORY CONTROL PRIMITIVES');

    const topOffset = 42;
    const usableH = height - topOffset - 22;

    const leftPos = new Map<string, { x: number; y: number }>();
    const leftStep = assetNodes.length > 1 ? (usableH - nodeH) / (assetNodes.length - 1) : 0;
    assetNodes.forEach((node, i) => {
      const y = assetNodes.length === 1 ? topOffset + usableH / 2 - nodeH / 2 : topOffset + i * leftStep;
      leftPos.set(node.id, { x: leftX, y });
    });

    const rightPos = new Map<string, { x: number; y: number }>();
    const rightStep =
      primitiveNodes.length > 1 ? (usableH - nodeH) / (primitiveNodes.length - 1) : 0;
    primitiveNodes.forEach((node, i) => {
      const y =
        primitiveNodes.length === 1
          ? topOffset + usableH / 2 - nodeH / 2
          : topOffset + i * rightStep;
      rightPos.set(node.id, { x: rightX, y });
    });

    // Bezier mapping links
    const linkGenerator = d3
      .linkHorizontal<
        { source: [number, number]; target: [number, number] },
        [number, number]
      >()
      .source((d) => d.source)
      .target((d) => d.target);

    const linkGroup = svg.append('g').attr('class', 'dora-links');

    links.forEach((lnk) => {
      const s = leftPos.get(lnk.sourceId);
      const t = rightPos.get(lnk.targetId);
      if (!s || !t) return;

      const isHighlighted =
        !selectedId || selectedId === lnk.sourceId || selectedId === lnk.targetId;

      const pathD = linkGenerator({
        source: [s.x + leftNodeW, s.y + nodeH / 2],
        target: [t.x, t.y + nodeH / 2],
      });

      linkGroup
        .append('path')
        .attr('d', pathD || '')
        .attr('fill', 'none')
        .attr('stroke', lnk.isGap ? '#ef4444' : '#10b981')
        .attr('stroke-width', lnk.isGap ? (isHighlighted ? 2.2 : 1.1) : isHighlighted ? 1.5 : 0.75)
        .attr('stroke-dasharray', lnk.isGap ? '5,4' : null)
        .attr('stroke-opacity', isHighlighted ? (lnk.isGap ? 0.95 : 0.55) : 0.14);
    });

    // Left Column: Active Fleet Asset Nodes
    const leftGroup = svg.append('g').attr('class', 'fleet-nodes');
    assetNodes.forEach((node) => {
      const pos = leftPos.get(node.id);
      if (!pos) return;
      const isSelected = selectedId === node.id;

      const g = leftGroup
        .append('g')
        .attr('transform', `translate(${pos.x},${pos.y})`)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedId((prev) => (prev === node.id ? null : node.id)));

      g.append('rect')
        .attr('width', leftNodeW)
        .attr('height', nodeH)
        .attr('rx', 6)
        .attr('fill', node.hasGap ? '#2c0b14' : '#0b1624')
        .attr('stroke', isSelected ? '#22d3ee' : node.hasGap ? '#ef4444' : '#1e293b')
        .attr('stroke-width', isSelected ? 2 : node.hasGap ? 1.5 : 1);

      // Layer code tag text (left)
      const layerShort = node.layer === 'FIREWALL' ? 'FW' : node.layer === 'EDR' ? 'EDR' : 'PB';
      g.append('text')
        .attr('x', 10)
        .attr('y', 14)
        .attr('fill', node.hasGap ? '#fca5a5' : '#38bdf8')
        .attr('font-size', 9.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(layerShort);

      // Node label
      g.append('text')
        .attr('x', 36)
        .attr('y', 14)
        .attr('fill', '#f1f5f9')
        .attr('font-size', 10.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 600)
        .text(node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label);

      // Sub-label
      g.append('text')
        .attr('x', 36)
        .attr('y', 26.5)
        .attr('fill', '#94a3b8')
        .attr('font-size', 9)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(node.subLabel.length > 26 ? `${node.subLabel.slice(0, 25)}…` : node.subLabel);

      // Right-aligned GAP / OK label
      g.append('text')
        .attr('x', leftNodeW - 10)
        .attr('y', 20)
        .attr('text-anchor', 'end')
        .attr('fill', node.hasGap ? '#f87171' : '#34d399')
        .attr('font-size', 9.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(node.hasGap ? `GAP (${node.missingControls.length})` : 'OK');
    });

    // Right Column: DORA Control Primitive Nodes
    const rightGroup = svg.append('g').attr('class', 'dora-primitives');
    primitiveNodes.forEach((prim) => {
      const pos = rightPos.get(prim.id);
      if (!pos) return;
      const isSelected = selectedId === prim.id;

      const g = rightGroup
        .append('g')
        .attr('transform', `translate(${pos.x},${pos.y})`)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedId((prev) => (prev === prim.id ? null : prim.id)));

      g.append('rect')
        .attr('width', rightNodeW)
        .attr('height', nodeH)
        .attr('rx', 6)
        .attr('fill', prim.hasGap ? '#2c0b14' : '#082018')
        .attr('stroke', isSelected ? '#22d3ee' : prim.hasGap ? '#ef4444' : '#10b981')
        .attr('stroke-width', isSelected ? 2 : 1.5);

      g.append('text')
        .attr('x', 10)
        .attr('y', 14)
        .attr('fill', prim.hasGap ? '#fca5a5' : '#6ee7b7')
        .attr('font-size', 10)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(prim.shortName);

      g.append('text')
        .attr('x', 10)
        .attr('y', 26.5)
        .attr('fill', '#94a3b8')
        .attr('font-size', 9)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(
          prim.hasGap
            ? `${prim.gapAssetIds.length} missing coverage node(s)`
            : `${prim.linkedAssetIds.length}/${prim.linkedAssetIds.length} nodes aligned`
        );

      g.append('text')
        .attr('x', rightNodeW - 10)
        .attr('y', 20)
        .attr('text-anchor', 'end')
        .attr('fill', prim.hasGap ? '#f87171' : '#34d399')
        .attr('font-size', 11)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(`${prim.coveragePct}%`);
    });
  }, [assetNodes, primitiveNodes, links, selectedId]);

  const selectedAsset = assetNodes.find((a) => a.id === selectedId) || null;
  const selectedPrimitive = primitiveNodes.find((p) => p.id === selectedId) || null;

  const handleRemediateAsset = (asset: EvaluatedAssetNode) => {
    setRemediatedAssetIds((prev) => {
      const next = new Set(prev);
      next.add(asset.id);
      return next;
    });
    onRemediationNotice?.(
      `Applied DORA compliance gap remediation on ${asset.label} (${asset.missingControls.length} control delta closed).`
    );
  };

  const handleRemediateAllGaps = () => {
    const gapIds = assetNodes.filter((a) => a.hasGap).map((a) => a.id);
    if (gapIds.length === 0) return;
    setRemediatedAssetIds((prev) => {
      const next = new Set(prev);
      gapIds.forEach((id) => next.add(id));
      return next;
    });
    onRemediationNotice?.(
      `Remediated ${gapIds.length} DORA configuration gap node(s) across firewalls, EDR sensors, and SOAR playbooks.`
    );
  };

  return (
    <section
      aria-label="DORA Compliance Gap-Analysis"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Layer Filters */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              DORA Compliance Gap-Analysis — Control Primitive Mapping (D3.js)
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Maps live firewall, EDR sensor, and SOAR playbook configurations directly against EU DORA regulatory primitives, highlighting missing coverage nodes in red for targeted remediation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="group"
            aria-label="Filter DORA gap-analysis layer"
          >
            {(
              [
                { id: 'ALL', label: 'All Layers' },
                { id: 'FIREWALL', label: 'Firewalls' },
                { id: 'EDR', label: 'EDR' },
                { id: 'PLAYBOOK', label: 'Playbooks' },
                { id: 'GAPS_ONLY', label: `Gaps (${totalGaps})` },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLayerFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  layerFilter === opt.id
                    ? opt.id === 'GAPS_ONLY'
                      ? 'bg-rose-950 text-rose-300 font-semibold'
                      : 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {totalGaps > 0 && (
            <button
              type="button"
              onClick={handleRemediateAllGaps}
              className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Remediate All Gaps</span>
            </button>
          )}

          {remediatedAssetIds.size > 0 && (
            <button
              type="button"
              onClick={() => setRemediatedAssetIds(new Set())}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 inline-flex items-center gap-1 whitespace-nowrap transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset Audit</span>
            </button>
          )}
        </div>
      </div>

      {/* Coverage Summary Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-300 tabular-nums">
          <span>
            Overall DORA Control Coverage:{' '}
            <strong
              className={
                overallCoveragePct >= 95
                  ? 'text-emerald-400'
                  : overallCoveragePct >= 80
                    ? 'text-amber-300'
                    : 'text-rose-400'
              }
            >
              {overallCoveragePct}%
            </strong>
          </span>
          <span className="text-slate-600">·</span>
          <span>
            Missing Coverage Nodes:{' '}
            <strong className={totalGaps > 0 ? 'text-rose-400' : 'text-emerald-400'}>
              {totalGaps}
            </strong>
          </span>
          <span className="text-slate-600">·</span>
          <span>
            Mapped Primitives:{' '}
            <strong className="text-slate-100">{primitiveNodes.length}</strong>
          </span>
        </div>

        <div className="flex items-center gap-4 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-emerald-500 inline-block" />
            <span>Aligned Control</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 border-t-2 border-dashed border-rose-500 inline-block" />
            <span className="text-rose-400">Missing Coverage Gap</span>
          </span>
        </div>
      </div>

      {/* Main Split: D3 Graph (Left 8 cols) + Selected Node / Primitive Gap Drill-Down (Right 4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-8 rounded-lg bg-slate-950 border border-slate-800 p-3 overflow-x-auto">
          {assetNodes.length === 0 ? (
            <div className="py-16 text-center text-xs font-mono text-emerald-400 flex flex-col items-center gap-2">
              <ShieldCheck className="w-6 h-6" />
              <span>Zero missing coverage gaps found in the selected view.</span>
            </div>
          ) : (
            <svg
              ref={svgRef}
              className="w-full h-auto min-w-[660px]"
              role="img"
              aria-label="D3 DORA Compliance Gap-Analysis Control Mapping Graph"
            />
          )}
        </div>

        {/* Drill-Down Inspector */}
        <div className="xl:col-span-4 rounded-lg bg-slate-950 border border-slate-800 p-4 space-y-3">
          <div className="flex items-center justify-between pb-2.5 border-b border-slate-800">
            <span className="text-xs font-mono font-semibold text-slate-200">
              Gap-Analysis Drill-Down
            </span>
            {selectedId && (
              <button
                type="button"
                onClick={() => setSelectedId(null)}
                className="text-[11px] font-mono text-slate-400 hover:text-slate-200 underline cursor-pointer"
              >
                Clear
              </button>
            )}
          </div>

          {selectedAsset ? (
            <div className="space-y-3">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                  {selectedAsset.layer === 'FIREWALL' ? (
                    <Flame className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  ) : selectedAsset.layer === 'EDR' ? (
                    <Cpu className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  ) : (
                    <Workflow className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  )}
                  <span className="truncate">{selectedAsset.label}</span>
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  {selectedAsset.subLabel} ·{' '}
                  <span className={selectedAsset.hasGap ? 'text-rose-400 font-bold' : 'text-emerald-400 font-bold'}>
                    {selectedAsset.hasGap
                      ? `${selectedAsset.missingControls.length} GAP(S) DETECTED`
                      : 'FULL DORA COVERAGE'}
                  </span>
                </div>
              </div>

              {selectedAsset.hasGap ? (
                <div className="space-y-2">
                  {selectedAsset.missingControls.map((mc, idx) => (
                    <div
                      key={`${mc.primitiveId}-${idx}`}
                      className="p-2.5 rounded-lg bg-rose-950/30 border border-rose-800/70 space-y-1"
                    >
                      <div className="text-[11px] font-mono font-bold text-rose-300 flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                        <span>{mc.primitiveId}</span>
                      </div>
                      <p className="text-xs text-slate-200">{mc.detail}</p>
                      <p className="text-[11px] font-mono text-cyan-300">
                        Fix: {mc.remediationHint}
                      </p>
                    </div>
                  ))}

                  <button
                    type="button"
                    onClick={() => handleRemediateAsset(selectedAsset)}
                    className="w-full py-2 px-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Wrench className="w-3.5 h-3.5" />
                    <span>Apply Gap Remediation on Node</span>
                  </button>
                </div>
              ) : (
                <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800/60 text-xs text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>
                    All mapped DORA primitives ({selectedAsset.mappedPrimitives.join(', ')}) verified compliant on this node.
                  </span>
                </div>
              )}
            </div>
          ) : selectedPrimitive ? (
            <div className="space-y-3">
              <div className="space-y-1">
                <div className="text-xs font-semibold text-slate-100">
                  {selectedPrimitive.id} — {selectedPrimitive.name}
                </div>
                <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                  EU DORA {selectedPrimitive.article} · Coverage{' '}
                  <strong
                    className={
                      selectedPrimitive.hasGap ? 'text-rose-400' : 'text-emerald-400'
                    }
                  >
                    {selectedPrimitive.coveragePct}%
                  </strong>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  {selectedPrimitive.description}
                </p>
              </div>

              {selectedPrimitive.gapAssetIds.length > 0 ? (
                <div className="space-y-1.5">
                  <div className="text-[11px] font-mono text-rose-400 font-semibold">
                    Nodes Missing Coverage ({selectedPrimitive.gapAssetIds.length}):
                  </div>
                  {selectedPrimitive.gapAssetIds.map((gapId) => {
                    const matched = assetNodes.find((a) => a.id === gapId);
                    return (
                      <button
                        key={gapId}
                        type="button"
                        onClick={() => setSelectedId(gapId)}
                        className="w-full text-left p-2 rounded-lg bg-rose-950/30 hover:bg-rose-950/50 border border-rose-800/70 text-xs font-mono text-rose-200 transition-colors cursor-pointer"
                      >
                        {matched ? matched.label : gapId}
                      </button>
                    );
                  })}
                </div>
              ) : (
                <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800/60 text-xs text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>100% of mapped fleet configurations satisfy {selectedPrimitive.article}.</span>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-2.5">
              <p className="text-xs text-slate-400 leading-relaxed">
                Select any fleet node on the left or DORA control primitive on the right to inspect missing policy settings and trigger remediation.
              </p>

              <div className="space-y-1.5 pt-1">
                <div className="text-[11px] font-mono text-slate-500">
                  Active Missing Coverage Queue:
                </div>
                {assetNodes.filter((a) => a.hasGap).length === 0 ? (
                  <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Zero active DORA control gaps.</span>
                  </div>
                ) : (
                  assetNodes
                    .filter((a) => a.hasGap)
                    .slice(0, 5)
                    .map((gapNode) => (
                      <button
                        key={gapNode.id}
                        type="button"
                        onClick={() => setSelectedId(gapNode.id)}
                        className="w-full text-left p-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-rose-900/70 flex items-center justify-between gap-2 text-xs font-mono transition-colors cursor-pointer"
                      >
                        <span className="text-slate-100 truncate">{gapNode.label}</span>
                        <span className="text-rose-400 font-semibold shrink-0 tabular-nums">
                          {gapNode.missingControls.length} gap
                        </span>
                      </button>
                    ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
