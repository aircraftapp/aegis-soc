import React, { useMemo, useState } from 'react';
import {
  Activity,
  Award,
  Download,
  RefreshCw,
  PlusCircle,
  SlidersHorizontal,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Gauge,
} from 'lucide-react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  LineChart,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';

interface SixSigmaQualityControlDashboardProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  playbooks: SoarPlaybook[];
  telemetryEvents: TelemetryEvent[];
}

type ProcessMetricKey = 'response_time' | 'firewall_throughput';
type ViewMode = ProcessMetricKey | 'comparison';

interface SpcSamplePoint {
  run: number;
  label: string;
  value: number;
  movingRange: number | null;
  outOfControl: boolean;
  ruleViolation: string | null;
}

interface HistogramBin {
  binLabel: string;
  midpoint: number;
  observed: number;
  normalExpected: number;
}

interface CapabilityStats {
  n: number;
  mean: number;
  sigmaWithin: number;
  sigmaOverall: number;
  mrBar: number;
  uclI: number;
  lclI: number;
  uclMr: number;
  cp: number;
  cpk: number;
  cpl: number;
  cpu: number;
  pp: number;
  ppk: number;
  dpmo: number;
  yieldPct: number;
  sigmaLevel: number;
  outOfControlCount: number;
  rating: 'WORLD CLASS (6σ)' | 'BLACK BELT CAPABLE' | 'CAPABLE' | 'MARGINAL' | 'INCAPABLE';
  ratingColorClass: string;
  samples: SpcSamplePoint[];
  histogram: HistogramBin[];
  nelsonAlerts: string[];
}

// High-precision Abramowitz & Stegun 7.1.26 normal CDF approximation
function normalCdf(z: number): number {
  const sign = z < 0 ? -1 : 1;
  const x = Math.abs(z) / Math.SQRT2;
  const t = 1 / (1 + 0.3275911 * x);
  const a1 = 0.254829592;
  const a2 = -0.284496736;
  const a3 = 1.421413741;
  const a4 = -1.453152027;
  const a5 = 1.061405429;
  const erf = 1 - (((((a5 * t + a4) * t + a3) * t + a2) * t + a1) * t) * Math.exp(-x * x);
  return 0.5 * (1 + sign * erf);
}

// Deterministic Box-Muller Gaussian sample generator so charts stay stable until user resamples
function generateGaussianSamples(
  count: number,
  mean: number,
  stdDev: number,
  seedStart: number,
  floorMin: number
): number[] {
  let seed = seedStart >>> 0;
  const nextRand = () => {
    seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
    return Math.max(1e-7, seed / 4294967296);
  };

  const values: number[] = [];
  for (let i = 0; i < count; i += 1) {
    const u1 = nextRand();
    const u2 = nextRand();
    const z0 = Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
    const val = Math.max(floorMin, Number((mean + z0 * stdDev).toFixed(2)));
    values.push(val);
  }
  return values;
}

function computeProcessCapability(
  rawValues: number[],
  lsl: number,
  usl: number,
  unit: string
): CapabilityStats {
  const n = Math.max(2, rawValues.length);
  const values = rawValues.length >= 2 ? rawValues : [lsl, usl];
  const mean = values.reduce((acc, v) => acc + v, 0) / n;

  // Overall standard deviation (s) for Pp / Ppk
  const varianceOverall =
    values.reduce((acc, v) => acc + (v - mean) * (v - mean), 0) / Math.max(1, n - 1);
  const sigmaOverall = Math.max(0.001, Math.sqrt(varianceOverall));

  // Moving Ranges (I-MR chart, d2 = 1.128 for n = 2)
  const movingRanges: number[] = [];
  for (let i = 1; i < values.length; i += 1) {
    movingRanges.push(Math.abs(values[i] - values[i - 1]));
  }
  const mrBar =
    movingRanges.length > 0
      ? movingRanges.reduce((acc, v) => acc + v, 0) / movingRanges.length
      : sigmaOverall * 1.128;
  const sigmaWithin = Math.max(0.001, mrBar / 1.128);

  const uclI = mean + 2.66 * mrBar;
  const lclI = Math.max(0, mean - 2.66 * mrBar);
  const uclMr = 3.267 * mrBar;

  const specWidth = Math.max(0.01, usl - lsl);
  const cp = specWidth / (6 * sigmaWithin);
  const cpu = (usl - mean) / (3 * sigmaWithin);
  const cpl = (mean - lsl) / (3 * sigmaWithin);
  const cpk = Math.min(cpu, cpl);

  const pp = specWidth / (6 * sigmaOverall);
  const ppk = Math.min((usl - mean) / (3 * sigmaOverall), (mean - lsl) / (3 * sigmaOverall));

  // Tail defect probability (based on overall process performance)
  const zUpper = (usl - mean) / sigmaOverall;
  const zLower = (mean - lsl) / sigmaOverall;
  const pOutUpper = 1 - normalCdf(zUpper);
  const pOutLower = 1 - normalCdf(zLower);
  const pDefect = Math.min(1, Math.max(0, pOutUpper + pOutLower));
  const dpmo = pDefect * 1_000_000;
  const yieldPct = (1 - pDefect) * 100;
  const sigmaLevel = Math.max(0, Math.min(6.5, cpk * 3));

  // Nelson / Western Electric rules check
  const nelsonAlerts: string[] = [];
  let consecutiveAbove = 0;
  let consecutiveBelow = 0;
  let rule1Violations = 0;

  const samples: SpcSamplePoint[] = values.map((val, idx) => {
    const mr = idx === 0 ? null : Number(Math.abs(val - values[idx - 1]).toFixed(2));
    if (val > mean) {
      consecutiveAbove += 1;
      consecutiveBelow = 0;
    } else if (val < mean) {
      consecutiveBelow += 1;
      consecutiveAbove = 0;
    } else {
      consecutiveAbove = 0;
      consecutiveBelow = 0;
    }

    let ruleViolation: string | null = null;
    if (val > uclI || val < lclI) {
      ruleViolation = 'Rule 1: Outside 3σ Control Limit';
      rule1Violations += 1;
    } else if (val > usl || val < lsl) {
      ruleViolation = 'Spec Limit Breach (USL/LSL)';
    } else if (consecutiveAbove >= 7 || consecutiveBelow >= 7) {
      ruleViolation = 'Rule 2: 7-Point Process Shift';
    }

    return {
      run: idx + 1,
      label: `S${String(idx + 1).padStart(2, '0')}`,
      value: Number(val.toFixed(2)),
      movingRange: mr,
      outOfControl: Boolean(ruleViolation),
      ruleViolation,
    };
  });

  if (rule1Violations > 0) {
    nelsonAlerts.push(
      `Western Electric Rule 1: ${rule1Violations} observation(s) exceeded ±3σ control boundaries (${lclI.toFixed(2)}–${uclI.toFixed(2)} ${unit}).`
    );
  }
  const specBreaches = values.filter((v) => v > usl || v < lsl).length;
  if (specBreaches > 0) {
    nelsonAlerts.push(
      `Specification Escape: ${specBreaches} sample(s) fell outside LSL/USL tolerance (${lsl}–${usl} ${unit}).`
    );
  }
  const hasRunShift = samples.some((s) => s.ruleViolation?.startsWith('Rule 2'));
  if (hasRunShift) {
    nelsonAlerts.push(
      'Western Electric Rule 2: 7+ consecutive samples drifted on one side of centerline (re-centering advised).'
    );
  }
  if (nelsonAlerts.length === 0) {
    nelsonAlerts.push(
      'Process is in statistical control: zero Western Electric / Nelson out-of-control violations detected.'
    );
  }

  // Build 12-bin capability histogram + Gaussian PDF expected frequency curve
  const minVal = Math.min(lsl, ...values) - sigmaOverall * 0.6;
  const maxVal = Math.max(usl, ...values) + sigmaOverall * 0.6;
  const binCount = 12;
  const binWidth = Math.max(0.05, (maxVal - minVal) / binCount);

  const histogram: HistogramBin[] = Array.from({ length: binCount }, (_, idx) => {
    const low = minVal + idx * binWidth;
    const high = low + binWidth;
    const midpoint = low + binWidth / 2;
    const observed = values.filter((v) =>
      idx === binCount - 1 ? v >= low && v <= high : v >= low && v < high
    ).length;
    const pdf =
      (1 / (sigmaOverall * Math.sqrt(2 * Math.PI))) *
      Math.exp(-0.5 * Math.pow((midpoint - mean) / sigmaOverall, 2));
    const normalExpected = Number((pdf * n * binWidth).toFixed(2));
    return {
      binLabel: midpoint.toFixed(1),
      midpoint: Number(midpoint.toFixed(2)),
      observed,
      normalExpected,
    };
  });

  let rating: CapabilityStats['rating'] = 'INCAPABLE';
  let ratingColorClass = 'text-rose-400';
  if (cpk >= 2.0) {
    rating = 'WORLD CLASS (6σ)';
    ratingColorClass = 'text-emerald-400';
  } else if (cpk >= 1.67) {
    rating = 'BLACK BELT CAPABLE';
    ratingColorClass = 'text-emerald-300';
  } else if (cpk >= 1.33) {
    rating = 'CAPABLE';
    ratingColorClass = 'text-cyan-300';
  } else if (cpk >= 1.0) {
    rating = 'MARGINAL';
    ratingColorClass = 'text-amber-300';
  }

  return {
    n,
    mean,
    sigmaWithin,
    sigmaOverall,
    mrBar,
    uclI,
    lclI,
    uclMr,
    cp,
    cpk,
    cpl,
    cpu,
    pp,
    ppk,
    dpmo,
    yieldPct,
    sigmaLevel,
    outOfControlCount: samples.filter((s) => s.outOfControl).length,
    rating,
    ratingColorClass,
    samples,
    histogram,
    nelsonAlerts,
  };
}

export const SixSigmaQualityControlDashboard: React.FC<SixSigmaQualityControlDashboardProps> = ({
  firewalls,
  edrSensors,
  playbooks,
  telemetryEvents,
}) => {
  const [viewMode, setViewMode] = useState<ViewMode>('response_time');
  const [spcChartKind, setSpcChartKind] = useState<'individuals' | 'moving_range'>('individuals');
  const [dmaicOptimized, setDmaicOptimized] = useState<boolean>(false);
  const [auditSeed, setAuditSeed] = useState<number>(202604);

  // Spec limits for Automated Incident Response Time (Seconds)
  const [rtLsl, setRtLsl] = useState<number>(2.0);
  const [rtTarget, setRtTarget] = useState<number>(14.0);
  const [rtUsl, setRtUsl] = useState<number>(30.0);

  // Spec limits for Multi-OS Firewall Throughput (Gbps)
  const [fwLsl, setFwLsl] = useState<number>(16.0);
  const [fwTarget, setFwTarget] = useState<number>(24.0);
  const [fwUsl, setFwUsl] = useState<number>(32.0);

  // Live injected extra samples
  const [extraRtSamples, setExtraRtSamples] = useState<number[]>([]);
  const [extraFwSamples, setExtraFwSamples] = useState<number[]>([]);

  // Anchor baselines directly to live application fleet & SOAR state
  const liveBaseResponseSec = useMemo(() => {
    if (playbooks.length === 0) return 15.2;
    const avgPb =
      playbooks.reduce((sum, pb) => sum + pb.estimatedContainmentSeconds, 0) / playbooks.length;
    const criticalRatio =
      telemetryEvents.filter((e) => e.severity === 'critical' || e.severity === 'high').length /
      Math.max(1, telemetryEvents.length);
    // Realistic mean response time scaled to DORA / SOAR playbook speeds
    return Number(Math.max(6.5, Math.min(22.0, avgPb * 0.42 + criticalRatio * 3.8)).toFixed(2));
  }, [playbooks, telemetryEvents]);

  const liveBaseThroughputGbps = useMemo(() => {
    if (firewalls.length === 0) return 24.4;
    const totalMbps = firewalls.reduce((sum, fw) => sum + fw.throughputMbps, 0);
    // Normalize aggregate fleet throughput to Gbps (around 22-26 Gbps in nominal ops)
    const gbps = totalMbps > 1000 ? totalMbps / 1000 : 23.8;
    return Number(Math.max(18.5, Math.min(29.5, gbps)).toFixed(2));
  }, [firewalls]);

  const rtSamples = useMemo(() => {
    const targetMean = dmaicOptimized ? rtTarget : liveBaseResponseSec + 1.8;
    const stdDev = dmaicOptimized ? 1.55 : 2.85;
    const base = generateGaussianSamples(30, targetMean, stdDev, auditSeed + 17, 1.2);
    return [...base, ...extraRtSamples];
  }, [dmaicOptimized, rtTarget, liveBaseResponseSec, auditSeed, extraRtSamples]);

  const fwSamples = useMemo(() => {
    const targetMean = dmaicOptimized ? fwTarget : liveBaseThroughputGbps - 1.1;
    const stdDev = dmaicOptimized ? 1.12 : 2.05;
    const base = generateGaussianSamples(30, targetMean, stdDev, auditSeed + 91, 8.0);
    return [...base, ...extraFwSamples];
  }, [dmaicOptimized, fwTarget, liveBaseThroughputGbps, auditSeed, extraFwSamples]);

  const rtStats = useMemo(
    () => computeProcessCapability(rtSamples, rtLsl, rtUsl, 's'),
    [rtSamples, rtLsl, rtUsl]
  );

  const fwStats = useMemo(
    () => computeProcessCapability(fwSamples, fwLsl, fwUsl, 'Gbps'),
    [fwSamples, fwLsl, fwUsl]
  );

  const activeMetric: ProcessMetricKey =
    viewMode === 'firewall_throughput' ? 'firewall_throughput' : 'response_time';
  const activeStats = activeMetric === 'response_time' ? rtStats : fwStats;
  const activeUnit = activeMetric === 'response_time' ? 's' : 'Gbps';
  const activeLsl = activeMetric === 'response_time' ? rtLsl : fwLsl;
  const activeTarget = activeMetric === 'response_time' ? rtTarget : fwTarget;
  const activeUsl = activeMetric === 'response_time' ? rtUsl : fwUsl;

  // Per-Node & Per-Playbook Six Sigma Breakdown Table
  const componentBreakdown = useMemo(() => {
    const fwRows = firewalls.map((fw, idx) => {
      const nodeBaseGbps = Number(Math.max(2.0, fw.throughputMbps / 1000).toFixed(2));
      const lslNode = Number((nodeBaseGbps * 0.72).toFixed(2));
      const uslNode = Number((nodeBaseGbps * 1.28).toFixed(2));
      const sigma = dmaicOptimized ? nodeBaseGbps * 0.042 : nodeBaseGbps * 0.068;
      const samples = generateGaussianSamples(20, nodeBaseGbps, sigma, auditSeed + idx * 31, 0.5);
      const cap = computeProcessCapability(samples, lslNode, uslNode, 'Gbps');
      return {
        id: fw.id,
        name: fw.name,
        category: `Firewall (${fw.osVersion})`,
        metricLabel: 'Throughput (Gbps)',
        mean: `${cap.mean.toFixed(2)} Gbps`,
        sigma: `${cap.sigmaWithin.toFixed(3)}`,
        cp: cap.cp,
        cpk: cap.cpk,
        dpmo: cap.dpmo,
        rating: cap.rating,
        ratingColorClass: cap.ratingColorClass,
      };
    });

    const pbRows = playbooks.map((pb, idx) => {
      const meanSec = dmaicOptimized
        ? Math.max(4.5, pb.estimatedContainmentSeconds * 0.34)
        : Math.max(6.0, pb.estimatedContainmentSeconds * 0.44);
      const sigma = dmaicOptimized ? 1.35 : 2.4;
      const samples = generateGaussianSamples(20, meanSec, sigma, auditSeed + 200 + idx * 19, 1.0);
      const cap = computeProcessCapability(samples, rtLsl, rtUsl, 's');
      return {
        id: pb.playbookId,
        name: `${pb.playbookId} · ${pb.title}`,
        category: 'SOAR Playbook',
        metricLabel: 'MTTC Response (s)',
        mean: `${cap.mean.toFixed(2)} s`,
        sigma: `${cap.sigmaWithin.toFixed(3)}`,
        cp: cap.cp,
        cpk: cap.cpk,
        dpmo: cap.dpmo,
        rating: cap.rating,
        ratingColorClass: cap.ratingColorClass,
      };
    });

    return [...pbRows, ...fwRows];
  }, [firewalls, playbooks, dmaicOptimized, auditSeed, rtLsl, rtUsl]);

  const handleInjectLiveSample = () => {
    const jitterRt = (Math.random() - 0.5) * (dmaicOptimized ? 2.4 : 4.8);
    const nextRt = Number(
      Math.max(1.2, (dmaicOptimized ? rtTarget : liveBaseResponseSec + 1.5) + jitterRt).toFixed(2)
    );
    const jitterFw = (Math.random() - 0.5) * (dmaicOptimized ? 1.8 : 3.8);
    const nextFw = Number(
      Math.max(10.0, (dmaicOptimized ? fwTarget : liveBaseThroughputGbps - 0.8) + jitterFw).toFixed(
        2
      )
    );
    setExtraRtSamples((prev) => [...prev.slice(-19), nextRt]);
    setExtraFwSamples((prev) => [...prev.slice(-19), nextFw]);
  };

  const handleResampleAudit = () => {
    setAuditSeed((prev) => prev + 137);
    setExtraRtSamples([]);
    setExtraFwSamples([]);
  };

  const handleExportSpcCsv = () => {
    const headers = [
      'Run',
      'Incident_Response_Time_s',
      'Response_Time_MR',
      'Firewall_Throughput_Gbps',
      'Firewall_Throughput_MR',
    ];
    const maxLen = Math.max(rtStats.samples.length, fwStats.samples.length);
    const rows = Array.from({ length: maxLen }, (_, idx) => {
      const r = rtStats.samples[idx];
      const f = fwStats.samples[idx];
      return [
        idx + 1,
        r ? r.value.toFixed(2) : '',
        r?.movingRange != null ? r.movingRange.toFixed(2) : '',
        f ? f.value.toFixed(2) : '',
        f?.movingRange != null ? f.movingRange.toFixed(2) : '',
      ].join(',');
    });
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-SixSigma-SPC-Capability-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportBlackBeltPdf = () => {
    const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
    const pageW = doc.internal.pageSize.getWidth();
    const marginX = 38;

    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, pageW, 74, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13.5);
    doc.setTextColor(248, 250, 252);
    doc.text('AEGISCORE XDR — SIX SIGMA BLACK BELT PROCESS CAPABILITY AUDIT', marginX, 32);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(148, 163, 184);
    doc.text(
      `ISO 22514 / Six Sigma SPC (I-MR)  |  Mode: ${dmaicOptimized ? 'Post-DMAIC Optimized' : 'Live Operational Baseline'}  |  Generated UTC: ${new Date().toISOString().slice(0, 19)}Z`,
      marginX,
      52
    );

    autoTable(doc, {
      startY: 92,
      margin: { left: marginX, right: marginX },
      head: [['CTQ Process Metric', 'Spec (LSL–USL)', 'Mean', 'Within σ', 'Cp', 'Cpk', 'Ppk', 'DPMO', 'Sigma', 'Rating']],
      body: [
        [
          'Automated Incident Response Time',
          `${rtLsl}–${rtUsl} s`,
          `${rtStats.mean.toFixed(2)} s`,
          rtStats.sigmaWithin.toFixed(3),
          rtStats.cp.toFixed(2),
          rtStats.cpk.toFixed(2),
          rtStats.ppk.toFixed(2),
          Math.round(rtStats.dpmo).toLocaleString(),
          `${rtStats.sigmaLevel.toFixed(2)}σ`,
          rtStats.rating,
        ],
        [
          'Multi-OS Firewall Throughput',
          `${fwLsl}–${fwUsl} Gbps`,
          `${fwStats.mean.toFixed(2)} Gbps`,
          fwStats.sigmaWithin.toFixed(3),
          fwStats.cp.toFixed(2),
          fwStats.cpk.toFixed(2),
          fwStats.ppk.toFixed(2),
          Math.round(fwStats.dpmo).toLocaleString(),
          `${fwStats.sigmaLevel.toFixed(2)}σ`,
          fwStats.rating,
        ],
      ],
      theme: 'grid',
      styles: { fontSize: 7.4, cellPadding: 4.5, textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
    });

    const afterSummaryY =
      ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY || 180) + 20;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text('Subgroup Capability Breakdown (SOAR Playbooks & Multi-OS Firewall Fleet)', marginX, afterSummaryY);

    autoTable(doc, {
      startY: afterSummaryY + 10,
      margin: { left: marginX, right: marginX },
      head: [['Component', 'Domain', 'Observed Mean', 'Within σ', 'Cp', 'Cpk', 'Est. DPMO', 'Capability Rating']],
      body: componentBreakdown.map((row) => [
        row.name,
        row.category,
        row.mean,
        row.sigma,
        row.cp.toFixed(2),
        row.cpk.toFixed(2),
        Math.round(row.dpmo).toLocaleString(),
        row.rating,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.4, cellPadding: 4, textColor: [30, 41, 59] },
      headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
    });

    doc.save(`AegisCore-SixSigma-BlackBelt-Capability-${new Date().toISOString().slice(0, 10)}.pdf`);
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
            Six Sigma Black Belt SPC · ISO 22514 · Individuals-Moving Range (I-MR) · {edrSensors.length} EDR · {firewalls.length} Firewalls
          </div>
          <h1 className="text-2xl font-bold text-slate-100 mt-0.5 flex items-center gap-2.5">
            <Award className="w-6 h-6 text-emerald-400 shrink-0" />
            <span>Six Sigma Quality Control &amp; Process Capability</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Calculates real-time process capability indices (Cp, Cpk, Pp, Ppk), DPMO, sigma yield, and Western Electric out-of-control telemetry across automated SOAR incident response times and multi-OS firewall fleet throughput.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setDmaicOptimized((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-semibold transition-colors whitespace-nowrap ${
              dmaicOptimized
                ? 'bg-emerald-950/70 border-emerald-600/80 text-emerald-200'
                : 'bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800'
            }`}
          >
            <Gauge className="w-3.5 h-3.5 text-emerald-400" />
            <span>{dmaicOptimized ? 'Post-DMAIC Optimized Active' : 'Simulate DMAIC Optimization'}</span>
          </button>

          <button
            type="button"
            onClick={handleInjectLiveSample}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-cyan-300 transition-colors whitespace-nowrap"
          >
            <PlusCircle className="w-3.5 h-3.5" />
            <span>Inject Live Sample</span>
          </button>

          <button
            type="button"
            onClick={handleResampleAudit}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-300 transition-colors whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>New 30-Run Audit</span>
          </button>

          <button
            type="button"
            onClick={handleExportSpcCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>SPC CSV</span>
          </button>

          <button
            type="button"
            onClick={handleExportBlackBeltPdf}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Capability PDF</span>
          </button>
        </div>
      </div>

      {/* Process Selector & Spec Limits Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          <button
            type="button"
            onClick={() => setViewMode('response_time')}
            className={`px-3 py-1.5 rounded-md transition-colors ${
              viewMode === 'response_time'
                ? 'bg-slate-800 text-cyan-200 font-semibold border border-slate-700'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Automated Incident Response Time (s)
          </button>
          <button
            type="button"
            onClick={() => setViewMode('firewall_throughput')}
            className={`px-3 py-1.5 rounded-md transition-colors ${
              viewMode === 'firewall_throughput'
                ? 'bg-slate-800 text-emerald-200 font-semibold border border-slate-700'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Multi-OS Firewall Throughput (Gbps)
          </button>
          <button
            type="button"
            onClick={() => setViewMode('comparison')}
            className={`px-3 py-1.5 rounded-md transition-colors ${
              viewMode === 'comparison'
                ? 'bg-slate-800 text-amber-200 font-semibold border border-slate-700'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Dual CTQ Comparison
          </button>
        </div>

        {/* Spec Limit Interactive Sliders for Active Process */}
        {viewMode !== 'comparison' && (
          <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
            <div className="flex items-center gap-1.5 text-slate-400">
              <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
              <span>Spec Limits ({activeUnit}):</span>
            </div>

            <label className="flex items-center gap-2">
              <span className="text-slate-400">LSL</span>
              <input
                type="number"
                step="0.5"
                value={activeLsl}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  if (Number.isNaN(val)) return;
                  if (activeMetric === 'response_time') {
                    setRtLsl(Math.max(0, Math.min(rtUsl - 2, val)));
                  } else {
                    setFwLsl(Math.max(1, Math.min(fwUsl - 2, val)));
                  }
                }}
                className="w-16 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100 tabular-nums"
              />
            </label>

            <label className="flex items-center gap-2">
              <span className="text-slate-400">Target</span>
              <input
                type="number"
                step="0.5"
                value={activeTarget}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  if (Number.isNaN(val)) return;
                  if (activeMetric === 'response_time') {
                    setRtTarget(Math.max(rtLsl + 0.5, Math.min(rtUsl - 0.5, val)));
                  } else {
                    setFwTarget(Math.max(fwLsl + 0.5, Math.min(fwUsl - 0.5, val)));
                  }
                }}
                className="w-16 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-cyan-300 tabular-nums"
              />
            </label>

            <label className="flex items-center gap-2">
              <span className="text-slate-400">USL</span>
              <input
                type="number"
                step="0.5"
                value={activeUsl}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  if (Number.isNaN(val)) return;
                  if (activeMetric === 'response_time') {
                    setRtUsl(Math.max(rtLsl + 2, val));
                  } else {
                    setFwUsl(Math.max(fwLsl + 2, val));
                  }
                }}
                className="w-16 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100 tabular-nums"
              />
            </label>
          </div>
        )}
      </div>

      {/* Dual Comparison View OR Single CTQ Deep Dive */}
      {viewMode === 'comparison' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {(
            [
              {
                key: 'response_time',
                title: 'Automated Incident Response Time (SOAR MTTC)',
                unit: 's',
                lsl: rtLsl,
                usl: rtUsl,
                stats: rtStats,
                accentColor: '#38bdf8',
              },
              {
                key: 'firewall_throughput',
                title: 'Multi-OS Firewall Fleet Throughput',
                unit: 'Gbps',
                lsl: fwLsl,
                usl: fwUsl,
                stats: fwStats,
                accentColor: '#34d399',
              },
            ] as const
          ).map((proc) => (
            <div
              key={proc.key}
              className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
            >
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <h2 className="text-sm font-bold text-slate-100">{proc.title}</h2>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                    LSL {proc.lsl} {proc.unit} · USL {proc.usl} {proc.unit} · n = {proc.stats.n}
                  </div>
                </div>
                <span className={`text-xs font-mono font-bold ${proc.stats.ratingColorClass}`}>
                  {proc.stats.rating}
                </span>
              </div>

              <div className="grid grid-cols-4 gap-2 font-mono">
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Cp</div>
                  <div className="text-base font-bold text-slate-100 tabular-nums">
                    {proc.stats.cp.toFixed(2)}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Cpk</div>
                  <div className={`text-base font-bold tabular-nums ${proc.stats.ratingColorClass}`}>
                    {proc.stats.cpk.toFixed(2)}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Sigma</div>
                  <div className="text-base font-bold text-cyan-300 tabular-nums">
                    {proc.stats.sigmaLevel.toFixed(2)}σ
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">DPMO</div>
                  <div className="text-base font-bold text-amber-300 tabular-nums">
                    {Math.round(proc.stats.dpmo).toLocaleString()}
                  </div>
                </div>
              </div>

              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={proc.stats.histogram} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="binLabel" tick={{ fill: '#94a3b8', fontSize: 10 }} />
                    <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    <Bar dataKey="observed" name="Observed Samples" fill={proc.accentColor} fillOpacity={0.35} radius={[3, 3, 0, 0]} />
                    <Line
                      type="monotone"
                      dataKey="normalExpected"
                      name="Normal PDF Fit"
                      stroke={proc.accentColor}
                      strokeWidth={2}
                      dot={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <>
          {/* 4-Card Capability KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Cp · Potential Capability</div>
              <div className="text-2xl font-bold font-mono text-slate-100 tabular-nums mt-1">
                {activeStats.cp.toFixed(2)}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                Pp = {activeStats.pp.toFixed(2)} · σ_within = {activeStats.sigmaWithin.toFixed(2)} {activeUnit}
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Cpk · Centered Capability</div>
              <div className={`text-2xl font-bold font-mono tabular-nums mt-1 ${activeStats.ratingColorClass}`}>
                {activeStats.cpk.toFixed(2)}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                {activeStats.rating} · Ppk = {activeStats.ppk.toFixed(2)}
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Process Sigma &amp; Yield</div>
              <div className="text-2xl font-bold font-mono text-cyan-300 tabular-nums mt-1">
                {activeStats.sigmaLevel.toFixed(2)}σ
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                Yield {activeStats.yieldPct.toFixed(4)}% · Mean {activeStats.mean.toFixed(2)} {activeUnit}
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
              <div className="text-xs text-slate-400">Estimated DPMO &amp; Control</div>
              <div className="text-2xl font-bold font-mono text-amber-300 tabular-nums mt-1">
                {Math.round(activeStats.dpmo).toLocaleString()}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                {activeStats.outOfControlCount} OOC points · n = {activeStats.n} runs
              </div>
            </div>
          </div>

          {/* Primary Charts Grid: Capability Histogram + SPC Control Chart */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            {/* Process Capability Histogram + Gaussian Overlay */}
            <section className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <h2 className="text-sm font-bold text-slate-100">
                    Process Capability Distribution (Histogram + Normal Curve)
                  </h2>
                  <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                    LSL {activeLsl}{activeUnit} · Target {activeTarget}{activeUnit} · Mean {activeStats.mean.toFixed(2)}{activeUnit} · USL {activeUsl}{activeUnit}
                  </p>
                </div>
                <span className={`text-xs font-mono font-semibold ${activeStats.ratingColorClass}`}>
                  Cpk {activeStats.cpk.toFixed(2)}
                </span>
              </div>

              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={activeStats.histogram}
                    margin={{ top: 14, right: 18, left: -12, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="midpoint"
                      type="number"
                      domain={['dataMin', 'dataMax']}
                      tick={{ fill: '#94a3b8', fontSize: 10 }}
                      tickFormatter={(v) => `${Number(v).toFixed(1)}`}
                    />
                    <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                      formatter={(val, name) => [
                        typeof val === 'number' ? val.toFixed(2) : String(val ?? ''),
                        String(name ?? ''),
                      ]}
                      labelFormatter={(lbl) => `Bin Center: ${lbl} ${activeUnit}`}
                    />
                    <ReferenceLine
                      x={activeLsl}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{ value: 'LSL', fill: '#fb7185', fontSize: 10, position: 'top' }}
                    />
                    <ReferenceLine
                      x={activeTarget}
                      stroke="#34d399"
                      strokeDasharray="3 3"
                      label={{ value: 'Target', fill: '#34d399', fontSize: 10, position: 'top' }}
                    />
                    <ReferenceLine
                      x={Number(activeStats.mean.toFixed(2))}
                      stroke="#38bdf8"
                      label={{ value: 'Mean', fill: '#38bdf8', fontSize: 10, position: 'insideTopRight' }}
                    />
                    <ReferenceLine
                      x={activeUsl}
                      stroke="#f43f5e"
                      strokeDasharray="4 4"
                      label={{ value: 'USL', fill: '#fb7185', fontSize: 10, position: 'top' }}
                    />
                    <Bar
                      dataKey="observed"
                      name="Observed Count"
                      fill="#38bdf8"
                      fillOpacity={0.35}
                      barSize={24}
                      radius={[3, 3, 0, 0]}
                    />
                    <Line
                      type="monotone"
                      dataKey="normalExpected"
                      name="Fitted Normal Bell"
                      stroke="#fbbf24"
                      strokeWidth={2.2}
                      dot={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>

              <div className="grid grid-cols-3 gap-2 pt-1 font-mono text-[11px] text-slate-400">
                <div className="p-2 rounded bg-slate-950 border border-slate-800">
                  <span className="text-slate-500 block">Cpl (Lower)</span>
                  <span className="text-slate-100 font-semibold tabular-nums">
                    {activeStats.cpl.toFixed(2)}
                  </span>
                </div>
                <div className="p-2 rounded bg-slate-950 border border-slate-800">
                  <span className="text-slate-500 block">Cpu (Upper)</span>
                  <span className="text-slate-100 font-semibold tabular-nums">
                    {activeStats.cpu.toFixed(2)}
                  </span>
                </div>
                <div className="p-2 rounded bg-slate-950 border border-slate-800">
                  <span className="text-slate-500 block">σ_overall</span>
                  <span className="text-slate-100 font-semibold tabular-nums">
                    {activeStats.sigmaOverall.toFixed(3)} {activeUnit}
                  </span>
                </div>
              </div>
            </section>

            {/* SPC Individuals (I-Chart) & Moving Range (MR-Chart) */}
            <section className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <h2 className="text-sm font-bold text-slate-100">
                    {spcChartKind === 'individuals'
                      ? 'SPC Individuals Control Chart (I-Chart)'
                      : 'SPC Moving Range Chart (MR-Chart)'}
                  </h2>
                  <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                    {spcChartKind === 'individuals'
                      ? `UCL ${activeStats.uclI.toFixed(2)} · CL ${activeStats.mean.toFixed(2)} · LCL ${activeStats.lclI.toFixed(2)} ${activeUnit}`
                      : `UCL_MR ${activeStats.uclMr.toFixed(2)} · MR-Bar ${activeStats.mrBar.toFixed(2)} ${activeUnit}`}
                  </p>
                </div>

                <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-[11px] font-mono">
                  <button
                    type="button"
                    onClick={() => setSpcChartKind('individuals')}
                    className={`px-2.5 py-1 rounded ${
                      spcChartKind === 'individuals'
                        ? 'bg-slate-800 text-cyan-200 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    I-Chart
                  </button>
                  <button
                    type="button"
                    onClick={() => setSpcChartKind('moving_range')}
                    className={`px-2.5 py-1 rounded ${
                      spcChartKind === 'moving_range'
                        ? 'bg-slate-800 text-emerald-200 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    MR-Chart
                  </button>
                </div>
              </div>

              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart
                    data={activeStats.samples}
                    margin={{ top: 14, right: 18, left: -12, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" tick={{ fill: '#94a3b8', fontSize: 10 }} />
                    <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} domain={['auto', 'auto']} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    {spcChartKind === 'individuals' ? (
                      <>
                        <ReferenceLine
                          y={activeStats.uclI}
                          stroke="#f59e0b"
                          strokeDasharray="4 4"
                          label={{ value: 'UCL', fill: '#f59e0b', fontSize: 10, position: 'right' }}
                        />
                        <ReferenceLine
                          y={activeStats.mean}
                          stroke="#34d399"
                          label={{ value: 'CL', fill: '#34d399', fontSize: 10, position: 'right' }}
                        />
                        <ReferenceLine
                          y={activeStats.lclI}
                          stroke="#f59e0b"
                          strokeDasharray="4 4"
                          label={{ value: 'LCL', fill: '#f59e0b', fontSize: 10, position: 'right' }}
                        />
                        <Line
                          type="monotone"
                          dataKey="value"
                          name={`Observation (${activeUnit})`}
                          stroke="#38bdf8"
                          strokeWidth={2}
                          dot={(dotProps) => {
                            const { cx, cy, payload } = dotProps as {
                              cx?: number;
                              cy?: number;
                              payload?: SpcSamplePoint;
                            };
                            if (typeof cx !== 'number' || typeof cy !== 'number') return <g />;
                            return (
                              <circle
                                key={`dot-${payload?.run}`}
                                cx={cx}
                                cy={cy}
                                r={payload?.outOfControl ? 4.5 : 2.5}
                                fill={payload?.outOfControl ? '#f43f5e' : '#38bdf8'}
                                stroke="#0f172a"
                                strokeWidth={1}
                              />
                            );
                          }}
                        />
                      </>
                    ) : (
                      <>
                        <ReferenceLine
                          y={activeStats.uclMr}
                          stroke="#f43f5e"
                          strokeDasharray="4 4"
                          label={{ value: 'UCL_MR', fill: '#fb7185', fontSize: 10, position: 'right' }}
                        />
                        <ReferenceLine
                          y={activeStats.mrBar}
                          stroke="#34d399"
                          label={{ value: 'MR-Bar', fill: '#34d399', fontSize: 10, position: 'right' }}
                        />
                        <Line
                          type="monotone"
                          dataKey="movingRange"
                          name={`Moving Range (${activeUnit})`}
                          stroke="#a78bfa"
                          strokeWidth={2}
                          connectNulls
                          dot={{ r: 2.5, fill: '#a78bfa' }}
                        />
                      </>
                    )}
                  </LineChart>
                </ResponsiveContainer>
              </div>

              {/* Western Electric / Nelson Diagnostics */}
              <div className="space-y-1.5 pt-1">
                {activeStats.nelsonAlerts.map((alert, idx) => {
                  const isHealthy = alert.startsWith('Process is in statistical control');
                  return (
                    <div
                      key={idx}
                      className={`p-2.5 rounded-lg border text-xs flex items-start gap-2 ${
                        isHealthy
                          ? 'bg-emerald-950/35 border-emerald-800/70 text-emerald-200'
                          : 'bg-amber-950/35 border-amber-800/70 text-amber-200'
                      }`}
                    >
                      {isHealthy ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      )}
                      <span>{alert}</span>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        </>
      )}

      {/* Subgroup Capability Matrix Table (SOAR Playbooks & Multi-OS Firewalls) */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>Black Belt Capability Matrix — SOAR Playbooks &amp; Multi-OS Firewall Fleet</span>
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Component-level Cp / Cpk capability audit benchmarking automated containment speed and packet-processing throughput against Six Sigma Black Belt (Cpk &gt;= 1.67) targets
            </p>
          </div>
          <div className="text-[11px] font-mono text-slate-400 flex items-center gap-2">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>Target: Cpk &gt;= 1.67 (5σ–6σ Operational Excellence)</span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-[11px] font-mono uppercase text-slate-400">
                <th className="py-3 px-4">Control Component</th>
                <th className="py-3 px-4">Domain</th>
                <th className="py-3 px-4">CTQ Metric</th>
                <th className="py-3 px-4 text-right">Observed Mean</th>
                <th className="py-3 px-4 text-right">Within σ</th>
                <th className="py-3 px-4 text-right">Cp</th>
                <th className="py-3 px-4 text-right">Cpk</th>
                <th className="py-3 px-4 text-right">Est. DPMO</th>
                <th className="py-3 px-4 text-right">Black Belt Rating</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono">
              {componentBreakdown.map((row) => (
                <tr key={row.id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-4 font-sans font-medium text-slate-100">{row.name}</td>
                  <td className="py-3 px-4 text-slate-400">{row.category}</td>
                  <td className="py-3 px-4 text-slate-300">{row.metricLabel}</td>
                  <td className="py-3 px-4 text-right text-slate-100 tabular-nums">{row.mean}</td>
                  <td className="py-3 px-4 text-right text-slate-300 tabular-nums">{row.sigma}</td>
                  <td className="py-3 px-4 text-right text-slate-200 tabular-nums">
                    {row.cp.toFixed(2)}
                  </td>
                  <td
                    className={`py-3 px-4 text-right font-bold tabular-nums ${row.ratingColorClass}`}
                  >
                    {row.cpk.toFixed(2)}
                  </td>
                  <td className="py-3 px-4 text-right text-amber-300 tabular-nums">
                    {Math.round(row.dpmo).toLocaleString()}
                  </td>
                  <td className={`py-3 px-4 text-right font-semibold ${row.ratingColorClass}`}>
                    {row.rating}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
