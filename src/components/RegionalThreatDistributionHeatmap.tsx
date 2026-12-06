import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Globe, Crosshair, Layers } from 'lucide-react';
import { IncidentAnalysisResult, TelemetryEvent } from '../types/security';
import { factualWorldLand } from '../utils/geoCartography';
import { useI18n } from '../i18n/translations';

export interface ThreatRegionDef {
  id: 'EEU' | 'EAS' | 'NAM' | 'WEU' | 'MENA' | 'ENCLAVE';
  label: string;
  shortLabel: string;
  coords: [number, number]; // [lng, lat]
  defaultIps: string[];
}

export interface KillChainPhaseColumn {
  index: number;
  id: string;
  label: string;
  shortLabel: string;
  color: string;
  keywords: string[];
}

export interface RegionalHeatmapCell {
  regionId: ThreatRegionDef['id'];
  regionLabel: string;
  phaseIndex: number;
  phaseId: string;
  phaseLabel: string;
  count: number;
  intensity: number; // 0-100
  maxSeverity: 'critical' | 'high' | 'medium' | 'low';
  sourceIps: string[];
  mitreTechniques: string[];
  sampleMessages: string[];
}

export interface RegionalSummaryNode {
  region: ThreatRegionDef;
  totalEvents: number;
  peakIntensity: number;
  dominantPhaseIndex: number;
  dominantPhaseLabel: string;
  dominantPhaseColor: string;
  maxSeverity: 'critical' | 'high' | 'medium' | 'low';
  sourceIps: string[];
}

export const THREAT_REGIONS: ThreatRegionDef[] = [
  {
    id: 'EEU',
    label: 'Eastern Europe / RU-BY',
    shortLabel: 'East Europe',
    coords: [37.6, 55.7],
    defaultIps: ['194.26.29.9', '185.220.101.5'],
  },
  {
    id: 'EAS',
    label: 'East Asia / CN-KP',
    shortLabel: 'East Asia',
    coords: [116.4, 39.9],
    defaultIps: ['198.51.100.187', '203.0.113.42'],
  },
  {
    id: 'NAM',
    label: 'North America / US-CA',
    shortLabel: 'N. America',
    coords: [-98.5, 39.8],
    defaultIps: ['66.249.66.1', '198.51.100.210'],
  },
  {
    id: 'WEU',
    label: 'Western & Central EU',
    shortLabel: 'West EU',
    coords: [10.4, 51.1],
    defaultIps: ['91.198.174.192', '185.107.56.14'],
  },
  {
    id: 'MENA',
    label: 'MENA / Transit Relay',
    shortLabel: 'MENA Relay',
    coords: [46.7, 24.7],
    defaultIps: ['196.200.140.22', '41.223.91.18'],
  },
  {
    id: 'ENCLAVE',
    label: 'Internal Lateral / Enclave',
    shortLabel: 'Internal Enclave',
    coords: [2.35, 48.85],
    defaultIps: ['10.200.4.19', '10.200.0.15'],
  },
];

export const HEATMAP_KILL_CHAIN_PHASES: KillChainPhaseColumn[] = [
  {
    index: 0,
    id: 'reconnaissance',
    label: 'Reconnaissance',
    shortLabel: 'Recon',
    color: '#38bdf8',
    keywords: ['recon', 'scan', 'sweep', 'discovery', 'probe', 'port'],
  },
  {
    index: 1,
    id: 'initial_access',
    label: 'Initial Access',
    shortLabel: 'Initial',
    color: '#22d3ee',
    keywords: ['initial', 'exploit', 't1190', 'dmz', 'syn', 'entry', 'ingress'],
  },
  {
    index: 2,
    id: 'execution',
    label: 'Execution',
    shortLabel: 'Exec',
    color: '#eab308',
    keywords: ['exec', 'memfd', 'python', 'shell', 'script', 't1059', 'binary', 'inject'],
  },
  {
    index: 3,
    id: 'lateral_movement',
    label: 'Credential & Lateral',
    shortLabel: 'Lateral',
    color: '#f59e0b',
    keywords: ['credential', 'lateral', 'ssh', 'pam', 'brute', 'pivot', 't1110', 't1021'],
  },
  {
    index: 4,
    id: 'command_control',
    label: 'Command & Control',
    shortLabel: 'C2 Beacon',
    color: '#f97316',
    keywords: ['command', 'control', 'c2', 'beacon', 'jitter', 'tls', 't1071', 'rogue'],
  },
  {
    index: 5,
    id: 'exfiltration',
    label: 'Exfiltration',
    shortLabel: 'Exfil',
    color: '#ef4444',
    keywords: ['exfil', 'egress', 'staging', 'database', 'transfer', 't1041', 't1048'],
  },
  {
    index: 6,
    id: 'impact',
    label: 'Impact / Disruption',
    shortLabel: 'Impact',
    color: '#dc2626',
    keywords: ['impact', 'ransom', 'encrypt', 'flood', 'dos', 't1498', 't1486', 'scada', 'modbus'],
  },
];

const SEVERITY_RANK: Record<'low' | 'medium' | 'high' | 'critical', number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function inferSourceRegionFromIp(srcIp: string, device?: string): ThreatRegionDef['id'] {
  if (!srcIp) return 'ENCLAVE';
  if (
    srcIp.startsWith('10.') ||
    srcIp.startsWith('192.168.') ||
    srcIp.startsWith('172.16.') ||
    srcIp.startsWith('172.17.') ||
    srcIp.startsWith('127.') ||
    srcIp.startsWith('pid:') ||
    srcIp.startsWith('Host:')
  ) {
    return 'ENCLAVE';
  }
  if (srcIp.startsWith('198.51.100.187') || srcIp.startsWith('203.') || srcIp.startsWith('118.') || srcIp.startsWith('222.')) {
    return 'EAS';
  }
  if (srcIp.startsWith('194.') || srcIp.startsWith('185.220.') || srcIp.startsWith('95.') || srcIp.startsWith('77.')) {
    return 'EEU';
  }
  if (srcIp.startsWith('66.') || srcIp.startsWith('198.51.100.210') || srcIp.startsWith('104.') || srcIp.startsWith('34.')) {
    return 'NAM';
  }
  if (srcIp.startsWith('196.') || srcIp.startsWith('41.') || srcIp.startsWith('197.') || srcIp.startsWith('154.')) {
    return 'MENA';
  }
  if (srcIp.startsWith('91.') || srcIp.startsWith('185.') || srcIp.startsWith('80.') || device?.toLowerCase().includes('eu')) {
    return 'WEU';
  }
  // Deterministic hash distribution across external regions for any synthetic IP
  const hash = srcIp.split('').reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
  const externalRegions: ThreatRegionDef['id'][] = ['EEU', 'EAS', 'NAM', 'WEU', 'MENA'];
  return externalRegions[hash % externalRegions.length];
}

export function inferKillChainPhaseIndex(text: string, fallbackIdx = 0): number {
  const lower = (text || '').toLowerCase();
  for (const phase of HEATMAP_KILL_CHAIN_PHASES) {
    if (phase.keywords.some((kw) => lower.includes(kw))) {
      return phase.index;
    }
  }
  return Math.max(0, Math.min(HEATMAP_KILL_CHAIN_PHASES.length - 1, fallbackIdx));
}

function normalizeEventSeverity(sev: string): 'critical' | 'high' | 'medium' | 'low' {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium') return 'medium';
  return 'low';
}

// Baseline multi-region kill-chain posture so the D3 matrix & geo overlay remain rich before scenario injection
const BASELINE_SEEDS: {
  regionId: ThreatRegionDef['id'];
  phaseIndex: number;
  count: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  ip: string;
  mitre: string;
  message: string;
}[] = [
  { regionId: 'EEU', phaseIndex: 0, count: 4, severity: 'medium', ip: '194.26.29.9', mitre: 'T1595', message: 'Automated TCP perimeter port sweep across edge gateways' },
  { regionId: 'EEU', phaseIndex: 3, count: 5, severity: 'high', ip: '185.220.101.5', mitre: 'T1110', message: 'Distributed SSH & PAM credential stuffing burst' },
  { regionId: 'EEU', phaseIndex: 4, count: 6, severity: 'critical', ip: '194.26.29.9', mitre: 'T1071.001', message: 'Jittered HTTPS C2 beaconing channel corroborated by NDR' },
  { regionId: 'EAS', phaseIndex: 1, count: 5, severity: 'high', ip: '198.51.100.187', mitre: 'T1190', message: 'Exploit attempt targeting public-facing DMZ TLS ingress' },
  { regionId: 'EAS', phaseIndex: 4, count: 8, severity: 'critical', ip: '198.51.100.187', mitre: 'T1071', message: 'Synchronized multi-socket C2 pulse (58.4s harmonic)' },
  { regionId: 'EAS', phaseIndex: 5, count: 4, severity: 'critical', ip: '203.0.113.42', mitre: 'T1041', message: 'Projected encrypted staging toward external exfil relay' },
  { regionId: 'NAM', phaseIndex: 0, count: 3, severity: 'low', ip: '66.249.66.1', mitre: 'T1592', message: 'External ASN banner enumeration & service discovery' },
  { regionId: 'NAM', phaseIndex: 1, count: 3, severity: 'medium', ip: '198.51.100.210', mitre: 'T1190', message: 'Proxy relay HTTP/2 header anomaly probing WAF' },
  { regionId: 'WEU', phaseIndex: 0, count: 2, severity: 'low', ip: '91.198.174.192', mitre: 'T1595', message: 'Routine regional darknet scanner telemetry' },
  { regionId: 'WEU', phaseIndex: 2, count: 3, severity: 'medium', ip: '185.107.56.14', mitre: 'T1059', message: 'Suspicious script payload blocked at L7 inspection' },
  { regionId: 'MENA', phaseIndex: 1, count: 3, severity: 'medium', ip: '196.200.140.22', mitre: 'T1090', message: 'Multi-hop proxy ingress attempt on bastion subnet' },
  { regionId: 'MENA', phaseIndex: 6, count: 2, severity: 'high', ip: '41.223.91.18', mitre: 'T1498', message: 'Volumetric SYN amplification burst absorbed by XDP' },
  { regionId: 'ENCLAVE', phaseIndex: 2, count: 5, severity: 'critical', ip: '10.200.4.19', mitre: 'T1059.004', message: 'Anonymous memfd_create execution detected by eBPF LSM' },
  { regionId: 'ENCLAVE', phaseIndex: 3, count: 4, severity: 'high', ip: '10.200.0.15', mitre: 'T1021', message: 'Internal lateral movement probe toward FreeBSD DB cluster' },
  { regionId: 'ENCLAVE', phaseIndex: 5, count: 3, severity: 'high', ip: '10.200.4.19', mitre: 'T1048', message: 'Anomalous 18.4 MB/min raw socket egress spike' },
];

export function buildRegionalThreatMatrix(
  telemetryEvents: TelemetryEvent[],
  latestAnalysis: IncidentAnalysisResult | null,
  highCriticalOnly = false
): {
  cells: RegionalHeatmapCell[];
  regionalSummaries: RegionalSummaryNode[];
  currentPhaseIndex: number;
  predictedPhaseIndex: number;
} {
  const model = latestAnalysis?.predictiveBehaviorModel;
  const currentPhaseIndex = inferKillChainPhaseIndex(model?.currentKillChainPhase || 'Command & Control', 4);
  const rawPredIdx = inferKillChainPhaseIndex(
    model?.projectedNextPhase || 'Exfiltration',
    Math.min(HEATMAP_KILL_CHAIN_PHASES.length - 1, currentPhaseIndex + 1)
  );
  const predictedPhaseIndex = Math.max(currentPhaseIndex, rawPredIdx);

  const cellMap = new Map<string, RegionalHeatmapCell>();

  for (const region of THREAT_REGIONS) {
    for (const phase of HEATMAP_KILL_CHAIN_PHASES) {
      cellMap.set(`${region.id}::${phase.index}`, {
        regionId: region.id,
        regionLabel: region.label,
        phaseIndex: phase.index,
        phaseId: phase.id,
        phaseLabel: phase.label,
        count: 0,
        intensity: 0,
        maxSeverity: 'low',
        sourceIps: [],
        mitreTechniques: [],
        sampleMessages: [],
      });
    }
  }

  const addSignal = (
    regionId: ThreatRegionDef['id'],
    phaseIndex: number,
    severity: 'critical' | 'high' | 'medium' | 'low',
    weightCount: number,
    ip?: string,
    mitre?: string,
    message?: string
  ) => {
    if (highCriticalOnly && severity !== 'critical' && severity !== 'high') return;
    const cell = cellMap.get(`${regionId}::${phaseIndex}`);
    if (!cell) return;
    cell.count += weightCount;
    if (SEVERITY_RANK[severity] > SEVERITY_RANK[cell.maxSeverity]) {
      cell.maxSeverity = severity;
    }
    if (ip && !cell.sourceIps.includes(ip)) {
      cell.sourceIps.push(ip);
    }
    if (mitre && !cell.mitreTechniques.includes(mitre)) {
      cell.mitreTechniques.push(mitre);
    }
    if (message && cell.sampleMessages.length < 3 && !cell.sampleMessages.includes(message)) {
      cell.sampleMessages.push(message);
    }
  };

  // 1. Seed baseline regional posture
  for (const seed of BASELINE_SEEDS) {
    addSignal(seed.regionId, seed.phaseIndex, seed.severity, seed.count, seed.ip, seed.mitre, seed.message);
  }

  // 2. Correlate live telemetry events
  telemetryEvents.forEach((ev, idx) => {
    const sev = normalizeEventSeverity(ev.severity);
    const regionId = inferSourceRegionFromIp(ev.srcIp, ev.device);
    const phaseIdx = inferKillChainPhaseIndex(
      `${ev.mitreTactic || ''} ${ev.mitreTechnique || ''} ${ev.message}`,
      sev === 'critical' ? currentPhaseIndex : idx % 4
    );
    const weight = sev === 'critical' ? 3 : sev === 'high' ? 2 : 1;
    addSignal(
      regionId,
      phaseIdx,
      sev,
      weight,
      ev.srcIp,
      ev.mitreTechnique || ev.mitreTactic,
      `${ev.device}: ${ev.message}`
    );
  });

  // 3. Correlate active behavioral anomalies & MITRE detections from latestAnalysis
  if (latestAnalysis) {
    (latestAnalysis.predictiveBehaviorModel?.behavioralAnomalies || []).forEach((anom) => {
      const regionId = inferSourceRegionFromIp(anom.entity);
      const phaseIdx = inferKillChainPhaseIndex(`${anom.indicator} ${anom.observedDeviation}`, currentPhaseIndex);
      const sev: 'critical' | 'high' | 'medium' =
        anom.zScore >= 4.0 ? 'critical' : anom.zScore >= 3.5 ? 'high' : 'medium';
      addSignal(
        regionId,
        phaseIdx,
        sev,
        3,
        anom.entity,
        `Z +${anom.zScore.toFixed(2)}σ`,
        `${anom.indicator}: ${anom.observedDeviation}`
      );
    });

    (latestAnalysis.mitreAttacks || []).forEach((mitre) => {
      const phaseIdx = inferKillChainPhaseIndex(`${mitre.tactic} ${mitre.techniqueId} ${mitre.techniqueName}`, currentPhaseIndex);
      const sev = normalizeEventSeverity(latestAnalysis.severity);
      addSignal('EAS', phaseIdx, sev, 2, '198.51.100.187', mitre.techniqueId, `${mitre.techniqueName}: ${mitre.description}`);
    });
  }

  // Compute normalized 0-100 intensity per cell
  const cells = Array.from(cellMap.values());
  const maxRaw = Math.max(
    1,
    ...cells.map((c) => c.count * (SEVERITY_RANK[c.maxSeverity] * 0.65 + 0.5))
  );

  for (const cell of cells) {
    if (cell.count === 0) {
      cell.intensity = 0;
    } else {
      const weighted = cell.count * (SEVERITY_RANK[cell.maxSeverity] * 0.65 + 0.5);
      const phaseBonus = cell.phaseIndex === currentPhaseIndex ? 12 : cell.phaseIndex === predictedPhaseIndex ? 8 : 0;
      cell.intensity = Math.min(100, Math.max(12, Math.round((weighted / maxRaw) * 88) + phaseBonus));
    }
  }

  const regionalSummaries: RegionalSummaryNode[] = THREAT_REGIONS.map((region) => {
    const regionCells = cells.filter((c) => c.regionId === region.id);
    const totalEvents = regionCells.reduce((acc, c) => acc + c.count, 0);
    const hottest = regionCells.reduce(
      (best, cur) => (cur.intensity > best.intensity ? cur : best),
      regionCells[0]
    );
    const uniqueIps = Array.from(new Set(regionCells.flatMap((c) => c.sourceIps))).slice(0, 4);
    const domPhase = HEATMAP_KILL_CHAIN_PHASES[hottest.phaseIndex];
    return {
      region,
      totalEvents,
      peakIntensity: hottest.intensity,
      dominantPhaseIndex: hottest.phaseIndex,
      dominantPhaseLabel: domPhase.label,
      dominantPhaseColor: domPhase.color,
      maxSeverity: hottest.maxSeverity,
      sourceIps: uniqueIps.length > 0 ? uniqueIps : region.defaultIps,
    };
  });

  return {
    cells,
    regionalSummaries,
    currentPhaseIndex,
    predictedPhaseIndex,
  };
}

interface RegionalThreatDistributionHeatmapProps {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
}

export const RegionalThreatDistributionHeatmap: React.FC<RegionalThreatDistributionHeatmapProps> = ({
  latestAnalysis,
  telemetryEvents,
}) => {
  const { t } = useI18n();
  const matrixSvgRef = useRef<SVGSVGElement | null>(null);
  const geoSvgRef = useRef<SVGSVGElement | null>(null);

  const [highCriticalOnly, setHighCriticalOnly] = useState(false);
  const [selectedCellKey, setSelectedCellKey] = useState<string>('EAS::4');
  const [hoveredCellKey, setHoveredCellKey] = useState<string | null>(null);

  const { cells, regionalSummaries, currentPhaseIndex, predictedPhaseIndex } = useMemo(
    () => buildRegionalThreatMatrix(telemetryEvents, latestAnalysis, highCriticalOnly),
    [telemetryEvents, latestAnalysis, highCriticalOnly]
  );

  const activeKey = hoveredCellKey ?? selectedCellKey;
  const inspectedCell = useMemo(() => {
    const found = cells.find((c) => `${c.regionId}::${c.phaseIndex}` === activeKey);
    if (found) return found;
    return cells.reduce((best, cur) => (cur.intensity > best.intensity ? cur : best), cells[0]);
  }, [cells, activeKey]);

  // 1. Render D3 Region x Kill-Chain Phase Heatmap Matrix
  useEffect(() => {
    if (!matrixSvgRef.current) return;
    const svg = d3.select(matrixSvgRef.current);
    svg.selectAll('*').remove();

    const width = 760;
    const height = 340;
    const margin = { top: 44, right: 20, bottom: 26, left: 152 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3
      .scaleBand<number>()
      .domain(HEATMAP_KILL_CHAIN_PHASES.map((p) => p.index))
      .range([0, innerWidth])
      .padding(0.11);

    const yScale = d3
      .scaleBand<string>()
      .domain(THREAT_REGIONS.map((r) => r.id))
      .range([0, innerHeight])
      .padding(0.14);

    // Perceptually distinct color ramp for threat intensity (0 -> 100)
    const colorScale = d3
      .scaleLinear<string>()
      .domain([0, 22, 48, 72, 100])
      .range(['#0f172a', '#0e7490', '#d97706', '#ea580c', '#dc2626'])
      .clamp(true);

    // Highlight current active kill-chain column
    const activeColX = xScale(currentPhaseIndex);
    if (activeColX !== undefined) {
      g.append('rect')
        .attr('x', activeColX - 4)
        .attr('y', -28)
        .attr('width', xScale.bandwidth() + 8)
        .attr('height', innerHeight + 34)
        .attr('rx', 6)
        .attr('fill', 'rgba(244, 63, 94, 0.08)')
        .attr('stroke', 'rgba(244, 63, 94, 0.55)')
        .attr('stroke-width', 1.25);
    }

    // Highlight projected next kill-chain column (if distinct)
    if (predictedPhaseIndex !== currentPhaseIndex) {
      const predColX = xScale(predictedPhaseIndex);
      if (predColX !== undefined) {
        g.append('rect')
          .attr('x', predColX - 4)
          .attr('y', -28)
          .attr('width', xScale.bandwidth() + 8)
          .attr('height', innerHeight + 34)
          .attr('rx', 6)
          .attr('fill', 'rgba(245, 158, 11, 0.06)')
          .attr('stroke', 'rgba(245, 158, 11, 0.5)')
          .attr('stroke-width', 1.25)
          .attr('stroke-dasharray', '4,3');
      }
    }

    // Column Headers (Kill-Chain Phases)
    HEATMAP_KILL_CHAIN_PHASES.forEach((phase) => {
      const xPos = (xScale(phase.index) ?? 0) + xScale.bandwidth() / 2;
      const isCurrent = phase.index === currentPhaseIndex;
      const isProjected = phase.index === predictedPhaseIndex && phase.index !== currentPhaseIndex;

      g.append('text')
        .attr('x', xPos)
        .attr('y', -12)
        .attr('text-anchor', 'middle')
        .attr('fill', isCurrent ? '#fda4af' : isProjected ? '#fcd34d' : '#cbd5e1')
        .attr('font-size', '11px')
        .attr('font-weight', isCurrent || isProjected ? '700' : '600')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text(phase.shortLabel);

      // Subtle phase color bar below header
      g.append('rect')
        .attr('x', xScale(phase.index) ?? 0)
        .attr('y', -6)
        .attr('width', xScale.bandwidth())
        .attr('height', 2.5)
        .attr('rx', 1.25)
        .attr('fill', phase.color)
        .attr('opacity', isCurrent ? 1 : 0.6);
    });

    // Row Labels (Source Regions)
    THREAT_REGIONS.forEach((region) => {
      const yPos = (yScale(region.id) ?? 0) + yScale.bandwidth() / 2;
      const summary = regionalSummaries.find((s) => s.region.id === region.id);
      const isSelectedRow = inspectedCell.regionId === region.id;

      g.append('text')
        .attr('x', -12)
        .attr('y', yPos - 2)
        .attr('text-anchor', 'end')
        .attr('dominant-baseline', 'middle')
        .attr('fill', isSelectedRow ? '#67e8f9' : '#e2e8f0')
        .attr('font-size', '11px')
        .attr('font-weight', isSelectedRow ? '700' : '500')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text(region.shortLabel);

      g.append('text')
        .attr('x', -12)
        .attr('y', yPos + 11)
        .attr('text-anchor', 'end')
        .attr('dominant-baseline', 'middle')
        .attr('fill', '#64748b')
        .attr('font-size', '9.5px')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text(`${summary?.totalEvents ?? 0} ev · ${region.id}`);
    });

    // Heatmap Cells
    const cellGroups = g
      .selectAll<SVGGElement, RegionalHeatmapCell>('g.heatmap-cell')
      .data(cells)
      .enter()
      .append('g')
      .attr('class', 'heatmap-cell')
      .style('cursor', 'pointer')
      .on('mouseenter', (_event, d) => {
        setHoveredCellKey(`${d.regionId}::${d.phaseIndex}`);
      })
      .on('mouseleave', () => {
        setHoveredCellKey(null);
      })
      .on('click', (_event, d) => {
        setSelectedCellKey(`${d.regionId}::${d.phaseIndex}`);
      });

    cellGroups
      .append('rect')
      .attr('x', (d) => xScale(d.phaseIndex) ?? 0)
      .attr('y', (d) => yScale(d.regionId) ?? 0)
      .attr('width', xScale.bandwidth())
      .attr('height', yScale.bandwidth())
      .attr('rx', 5)
      .attr('fill', (d) => (d.count === 0 ? '#090f1d' : colorScale(d.intensity)))
      .attr('fill-opacity', (d) => (d.count === 0 ? 0.85 : 0.92))
      .attr('stroke', (d) => {
        const key = `${d.regionId}::${d.phaseIndex}`;
        if (key === activeKey) return '#67e8f9';
        if (d.count === 0) return '#1e293b';
        return 'rgba(15, 23, 42, 0.75)';
      })
      .attr('stroke-width', (d) => (`${d.regionId}::${d.phaseIndex}` === activeKey ? 2 : 1));

    // Cell Value Labels (Count + Heat Intensity)
    cellGroups
      .append('text')
      .attr('x', (d) => (xScale(d.phaseIndex) ?? 0) + xScale.bandwidth() / 2)
      .attr('y', (d) => (yScale(d.regionId) ?? 0) + yScale.bandwidth() / 2 - (d.count > 0 ? 4 : 0))
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'middle')
      .attr('fill', (d) => (d.count === 0 ? '#334155' : d.intensity >= 45 ? '#ffffff' : '#e2e8f0'))
      .attr('font-size', (d) => (d.count === 0 ? '10px' : '12px'))
      .attr('font-weight', (d) => (d.count === 0 ? '400' : '700'))
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => (d.count === 0 ? '—' : `${d.count}`));

    cellGroups
      .filter((d) => d.count > 0)
      .append('text')
      .attr('x', (d) => (xScale(d.phaseIndex) ?? 0) + xScale.bandwidth() / 2)
      .attr('y', (d) => (yScale(d.regionId) ?? 0) + yScale.bandwidth() / 2 + 10)
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'middle')
      .attr('fill', (d) => (d.intensity >= 45 ? 'rgba(255,255,255,0.85)' : '#94a3b8'))
      .attr('font-size', '9px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => `${d.intensity}%`);
  }, [cells, regionalSummaries, currentPhaseIndex, predictedPhaseIndex, activeKey, inspectedCell.regionId]);

  // 2. Render D3 Color-Coded World Geographic Overlay (Source Regions -> Protected Core)
  useEffect(() => {
    if (!geoSvgRef.current) return;
    const svg = d3.select(geoSvgRef.current);
    svg.selectAll('*').remove();

    const width = 460;
    const height = 225;

    const projection = d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [8, 10],
          [width - 8, height - 10],
        ],
        factualWorldLand
      );

    const pathGen = d3.geoPath().projection(projection);

    // Subtle graticule lines
    const graticule = d3.geoGraticule().step([30, 30]);
    svg
      .append('path')
      .datum(graticule())
      .attr('d', pathGen as any)
      .attr('fill', 'none')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 0.45)
      .attr('stroke-opacity', 0.6);

    // World landmass silhouette
    svg
      .append('path')
      .datum(factualWorldLand)
      .attr('d', pathGen as any)
      .attr('fill', '#111c33')
      .attr('stroke', '#334155')
      .attr('stroke-width', 0.65);

    const coreCoords = projection([2.35, 48.85]); // Protected EU/Paris-Frankfurt SOC Enclave

    // Draw curved telemetry threat arcs from external regions to protected enclave
    if (coreCoords) {
      regionalSummaries
        .filter((s) => s.region.id !== 'ENCLAVE' && s.totalEvents > 0)
        .forEach((summary) => {
          const src = projection(summary.region.coords);
          if (!src) return;
          const midX = (src[0] + coreCoords[0]) / 2;
          const midY = Math.min(src[1], coreCoords[1]) - 24;
          const isSelected = inspectedCell.regionId === summary.region.id;

          svg
            .append('path')
            .attr('d', `M ${src[0]},${src[1]} Q ${midX},${midY} ${coreCoords[0]},${coreCoords[1]}`)
            .attr('fill', 'none')
            .attr('stroke', summary.dominantPhaseColor)
            .attr('stroke-width', isSelected ? 2 : 1.15)
            .attr('stroke-opacity', isSelected ? 0.95 : 0.45)
            .attr('stroke-dasharray', summary.dominantPhaseIndex >= 4 ? 'none' : '3,3');
        });
    }

    // Draw color-coded D3 regional heat halos & clickable nodes
    const nodes = svg
      .selectAll<SVGGElement, RegionalSummaryNode>('g.geo-region-node')
      .data(regionalSummaries)
      .enter()
      .append('g')
      .attr('class', 'geo-region-node')
      .style('cursor', 'pointer')
      .on('click', (_event, d) => {
        setSelectedCellKey(`${d.region.id}::${d.dominantPhaseIndex}`);
      })
      .on('mouseenter', (_event, d) => {
        setHoveredCellKey(`${d.region.id}::${d.dominantPhaseIndex}`);
      })
      .on('mouseleave', () => {
        setHoveredCellKey(null);
      });

    // Outer translucent D3 intensity halo
    nodes
      .filter((d) => d.totalEvents > 0)
      .append('circle')
      .attr('cx', (d) => projection(d.region.coords)?.[0] ?? 0)
      .attr('cy', (d) => projection(d.region.coords)?.[1] ?? 0)
      .attr('r', (d) => 8 + (d.peakIntensity / 100) * 14)
      .attr('fill', (d) => d.dominantPhaseColor)
      .attr('fill-opacity', (d) => (inspectedCell.regionId === d.region.id ? 0.34 : 0.18))
      .attr('stroke', (d) => d.dominantPhaseColor)
      .attr('stroke-width', (d) => (inspectedCell.regionId === d.region.id ? 1.5 : 0.7))
      .attr('stroke-opacity', 0.75);

    // Core node marker
    nodes
      .append('circle')
      .attr('cx', (d) => projection(d.region.coords)?.[0] ?? 0)
      .attr('cy', (d) => projection(d.region.coords)?.[1] ?? 0)
      .attr('r', (d) => (d.totalEvents > 0 ? 4.5 : 3))
      .attr('fill', (d) => (d.totalEvents > 0 ? d.dominantPhaseColor : '#475569'))
      .attr('stroke', (d) => (inspectedCell.regionId === d.region.id ? '#ffffff' : '#020617'))
      .attr('stroke-width', (d) => (inspectedCell.regionId === d.region.id ? 1.75 : 1));

    // Compact region code labels
    nodes
      .append('text')
      .attr('x', (d) => (projection(d.region.coords)?.[0] ?? 0) + 8)
      .attr('y', (d) => (projection(d.region.coords)?.[1] ?? 0) + 3)
      .attr('fill', (d) => (inspectedCell.regionId === d.region.id ? '#f8fafc' : '#cbd5e1'))
      .attr('font-size', '9.5px')
      .attr('font-weight', (d) => (inspectedCell.regionId === d.region.id ? '700' : '500'))
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => `${d.region.id} (${d.totalEvents})`);
  }, [regionalSummaries, inspectedCell.regionId]);

  const totalMappedEvents = useMemo(
    () => cells.reduce((acc, c) => acc + c.count, 0),
    [cells]
  );

  const hottestRegion = useMemo(
    () => regionalSummaries.reduce((best, cur) => (cur.peakIntensity > best.peakIntensity ? cur : best), regionalSummaries[0]),
    [regionalSummaries]
  );

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs font-mono text-cyan-400">
            <Globe className="w-4 h-4 shrink-0" />
            <span className="font-semibold">{t.predictiveOps.regionalHeatmapKicker}</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-300 tabular-nums">{totalMappedEvents} {t.predictiveOps.correlatedEventsLabel}</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-rose-300">
              Peak Origin: {hottestRegion.region.shortLabel} ({hottestRegion.dominantPhaseLabel})
            </span>
          </div>
          <h2 className="text-sm sm:text-base font-bold text-slate-100">
            {t.predictiveOps.regionalHeatmapTitle}
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            {t.predictiveOps.regionalHeatmapSubtitle}
          </p>
        </div>

        {/* Interactive Severity Filter Segmented Control */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setHighCriticalOnly(false)}
              className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                !highCriticalOnly
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.predictiveOps.allSeverities}
            </button>
            <button
              type="button"
              onClick={() => setHighCriticalOnly(true)}
              className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                highCriticalOnly
                  ? 'bg-slate-800 text-rose-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.predictiveOps.highCriticalOnly}
            </button>
          </div>
        </div>
      </div>

      {/* Main Split: Left D3 Region x Kill-Chain Heatmap Matrix + Right D3 World Geo Overlay & Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: D3 Matrix Heatmap */}
        <div className="lg:col-span-7 bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span className="flex items-center gap-1.5 text-slate-200 font-semibold">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>Source Region × Active Kill-Chain Phase</span>
            </span>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="inline-flex items-center gap-1.5 text-rose-300">
                <span className="w-2.5 h-2.5 rounded-sm border border-rose-400 bg-rose-500/20" />
                <span>{t.predictiveOps.activePhaseLegend}: {HEATMAP_KILL_CHAIN_PHASES[currentPhaseIndex].shortLabel}</span>
              </span>
              <span className="inline-flex items-center gap-1.5 text-amber-300">
                <span className="w-2.5 h-2.5 rounded-sm border border-dashed border-amber-400 bg-amber-500/15" />
                <span>{t.predictiveOps.projectedPhaseLegend}: {HEATMAP_KILL_CHAIN_PHASES[predictedPhaseIndex].shortLabel}</span>
              </span>
            </div>
          </div>

          <div className="w-full overflow-x-auto">
            <svg
              ref={matrixSvgRef}
              viewBox="0 0 760 340"
              className="w-full h-auto min-w-[540px] block"
              role="img"
              aria-label="Regional Threat Distribution D3 heatmap mapping telemetry source regions against kill-chain phases"
            />
          </div>

          {/* Numeric + Color Scale Legend (No hue-only signaling) */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[10px] font-mono text-slate-400 tabular-nums">
            <span>Intensity Scale (Count &amp; Heat Index):</span>
            <div className="flex flex-wrap items-center gap-3">
              {[
                { label: '0 (Idle)', color: '#090f1d', border: '#1e293b' },
                { label: '1–30% Low', color: '#0e7490', border: '#0891b2' },
                { label: '31–60% Elevated', color: '#d97706', border: '#f59e0b' },
                { label: '61–84% High', color: '#ea580c', border: '#f97316' },
                { label: '85–100% Critical', color: '#dc2626', border: '#ef4444' },
              ].map((step) => (
                <span key={step.label} className="inline-flex items-center gap-1.5">
                  <span
                    className="w-3 h-2.5 rounded-sm inline-block"
                    style={{ backgroundColor: step.color, border: `1px solid ${step.border}` }}
                  />
                  <span>{step.label}</span>
                </span>
              ))}
            </div>
          </div>
        </div>

        {/* Right: D3 Color-Coded Geographic Origin Overlay + Selected Cell Drilldown */}
        <div className="lg:col-span-5 flex flex-col justify-between bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
              <span className="text-slate-200 font-semibold flex items-center gap-1.5">
                <Crosshair className="w-3.5 h-3.5 text-rose-400" />
                <span>{t.predictiveOps.geoOverlayTitle}</span>
              </span>
              <span className="text-slate-400">Natural Earth 110m</span>
            </div>

            <div className="bg-slate-900/70 border border-slate-800/80 rounded-md overflow-hidden">
              <svg
                ref={geoSvgRef}
                viewBox="0 0 460 225"
                className="w-full h-auto block"
                role="img"
                aria-label="Color-coded D3 world map overlay showing regional threat origins by active kill-chain phase"
              />
            </div>
          </div>

          {/* Selected Cell Telemetry Breakdown (Clean unboxed metadata, tabular figures) */}
          <div className="pt-3 border-t border-slate-800 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
              <span className="text-slate-400">{t.predictiveOps.selectedCellLabel}</span>
              <span
                className={`font-bold uppercase ${
                  inspectedCell.maxSeverity === 'critical'
                    ? 'text-rose-400'
                    : inspectedCell.maxSeverity === 'high'
                      ? 'text-amber-300'
                      : inspectedCell.maxSeverity === 'medium'
                        ? 'text-cyan-300'
                        : 'text-slate-400'
                }`}
              >
                {inspectedCell.count > 0 ? inspectedCell.maxSeverity : 'NOMINAL'}
              </span>
            </div>

            <div>
              <div className="text-sm font-semibold text-slate-100">
                {inspectedCell.regionLabel}
              </div>
              <div className="text-[11px] font-mono text-cyan-300 mt-0.5 tabular-nums">
                Phase 0{inspectedCell.phaseIndex + 1}: {inspectedCell.phaseLabel} ·{' '}
                {t.predictiveOps.correlatedEventsLabel}: {inspectedCell.count} ·{' '}
                {t.predictiveOps.intensityLabel}: {inspectedCell.intensity}%
              </div>
            </div>

            {inspectedCell.count === 0 ? (
              <p className="text-[11px] text-slate-500 leading-relaxed">
                {t.predictiveOps.noCellEvents}
              </p>
            ) : (
              <div className="space-y-2 font-mono text-[11px]">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span className="text-slate-500">{t.predictiveOps.sourceIpsLabel}:</span>
                  <span className="text-slate-200 tabular-nums">
                    {inspectedCell.sourceIps.join(' · ') || '—'}
                  </span>
                </div>
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span className="text-slate-500">{t.predictiveOps.mitreTechniquesLabel}:</span>
                  <span className="text-amber-300">
                    {inspectedCell.mitreTechniques.join(' · ') || '—'}
                  </span>
                </div>
                {inspectedCell.sampleMessages.length > 0 && (
                  <ul className="space-y-1 pt-1 border-t border-slate-800/80 font-sans text-[11px] text-slate-300">
                    {inspectedCell.sampleMessages.map((msg, idx) => (
                      <li key={idx} className="leading-snug text-slate-300">
                        · {msg}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
