import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Cpu,
  Play,
  Square,
  RotateCcw,
  Download,
  CheckCircle2,
  AlertTriangle,
  Gauge,
  Zap,
  Thermometer,
  HardDrive,
  Activity,
  Lock,
  Crosshair,
  ShieldAlert,
} from 'lucide-react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { FirewallNode, EdrSensor } from '../types/security';
import { useI18n } from '../i18n/translations';

interface ComputePerformanceProfilerProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

type ClusterProfileId = 'h100_quad' | 'l40s_quad' | 'bf3_hybrid';
type WorkloadProfileId = 'autonomous_soar' | 'line_rate_dpi' | 'combined_storm';
type PrecisionMode = 'FP8' | 'INT8' | 'FP16';
type TaskPriorityLevel = 'P0_BLACKOPS' | 'P1_HIGH' | 'P2_STANDARD';
type DedicatedGpuCoreSlot =
  | 'AUTO'
  | 'GPU0_H100_SM_0_63'
  | 'GPU0_H100_SM_64_131'
  | 'GPU1_H100_SM_0_63'
  | 'GPU2_L40S_EDGE'
  | 'GPU3_L40S_ENCLAVE';

interface InferenceTaskPinning {
  id: string;
  modelName: string;
  engine: string;
  role: string;
  priority: TaskPriorityLevel;
  pinnedCore: DedicatedGpuCoreSlot;
  smQuotaPct: number;
  baseJitterUs: number;
}

interface ClusterProfile {
  id: ClusterProfileId;
  label: string;
  gpus: number;
  vramTotalGb: number;
  baseThroughputK: number;
  baseLatencyMs: number;
  thermalHeadroomC: number;
  tdpWatts: number;
  interconnect: string;
}

interface WorkloadProfile {
  id: WorkloadProfileId;
  label: string;
  description: string;
  computeWeight: number;
  vramWeight: number;
  slaLatencyMs: number;
}

interface ProfilerSample {
  step: number;
  timeLabel: string;
  phase: 'Idle' | 'Warm-up' | 'Ramp' | 'Peak Load' | 'Cooldown';
  throughputK: number;
  p99LatencyMs: number;
  gpuUtilPct: number;
  vramUsedGb: number;
  peakTempC: number;
}

const CORE_SLOT_OPTIONS: { id: DedicatedGpuCoreSlot; label: string; hardwareTag: string }[] = [
  { id: 'AUTO', label: 'Auto-Schedule (Shared Pool)', hardwareTag: 'Dynamic CUDA MPS' },
  { id: 'GPU0_H100_SM_0_63', label: 'GPU-0 · H100 Dedicated SM 0–63', hardwareTag: 'MIG 3g.40gb Pin' },
  { id: 'GPU0_H100_SM_64_131', label: 'GPU-0 · H100 Dedicated SM 64–131', hardwareTag: 'MIG 4g.40gb Pin' },
  { id: 'GPU1_H100_SM_0_63', label: 'GPU-1 · H100 Dedicated SM 0–63', hardwareTag: 'NVLink Priority Pin' },
  { id: 'GPU2_L40S_EDGE', label: 'GPU-2 · L40S Inline DPI Core', hardwareTag: 'GPUDirect RDMA Pin' },
  { id: 'GPU3_L40S_ENCLAVE', label: 'GPU-3 · L40S Confidential Enclave', hardwareTag: 'Isolated Sandbox Pin' },
];

const INITIAL_PINNING_TASKS: InferenceTaskPinning[] = [
  {
    id: 'task-killchain',
    modelName: 'Kill-Chain Behavioral Z-Score',
    engine: 'TensorRT FP8 Transformer',
    role: 'Real-time lateral progression & exfil containment',
    priority: 'P0_BLACKOPS',
    pinnedCore: 'GPU0_H100_SM_0_63',
    smQuotaPct: 40,
    baseJitterUs: 42,
  },
  {
    id: 'task-soar-synth',
    modelName: 'Autonomous SOAR Quarantine Engine',
    engine: 'PF/nftables + eBPF Policy Graph',
    role: 'Deterministic sub-ms host isolation & rule push',
    priority: 'P0_BLACKOPS',
    pinnedCore: 'GPU0_H100_SM_64_131',
    smQuotaPct: 30,
    baseJitterUs: 38,
  },
  {
    id: 'task-cugraph',
    modelName: 'East-West cuGraph Lateral Hunter',
    engine: 'RAPIDS cuGraph BFS/PageRank',
    role: 'Multi-hop credential & Kerberos pivot traversal',
    priority: 'P1_HIGH',
    pinnedCore: 'GPU1_H100_SM_0_63',
    smQuotaPct: 35,
    baseJitterUs: 95,
  },
  {
    id: 'task-dpi-fft',
    modelName: 'Encrypted TLS DPI & C2 FFT Classifier',
    engine: 'NVIDIA DOCA + TensorRT INT8',
    role: '100G dark fiber JA4 fingerprinting & beacon FFT',
    priority: 'P1_HIGH',
    pinnedCore: 'GPU2_L40S_EDGE',
    smQuotaPct: 45,
    baseJitterUs: 65,
  },
  {
    id: 'task-blackops-sweep',
    modelName: 'BlackOps Deep Memory & YARA Sweeper',
    engine: 'CUDA Warp Regex + Sandbox Detonation',
    role: 'Continuous covert implant & rootkit sweep',
    priority: 'P2_STANDARD',
    pinnedCore: 'AUTO',
    smQuotaPct: 25,
    baseJitterUs: 180,
  },
];

const CLUSTER_PROFILES: Record<ClusterProfileId, ClusterProfile> = {
  h100_quad: {
    id: 'h100_quad',
    label: '4x NVIDIA H100 SXM (80GB HBM3)',
    gpus: 4,
    vramTotalGb: 320,
    baseThroughputK: 168,
    baseLatencyMs: 1.45,
    thermalHeadroomC: 83,
    tdpWatts: 2800,
    interconnect: 'NVLink 4.0 (900 GB/s)',
  },
  l40s_quad: {
    id: 'l40s_quad',
    label: '4x NVIDIA L40S PCIe (48GB GDDR6)',
    gpus: 4,
    vramTotalGb: 192,
    baseThroughputK: 108,
    baseLatencyMs: 2.35,
    thermalHeadroomC: 82,
    tdpWatts: 1400,
    interconnect: 'PCIe Gen4 x16 + GPUDirect RDMA',
  },
  bf3_hybrid: {
    id: 'bf3_hybrid',
    label: '2x BlueField-3 DPU + 2x L40S TensorRT',
    gpus: 2,
    vramTotalGb: 96,
    baseThroughputK: 86,
    baseLatencyMs: 1.9,
    thermalHeadroomC: 80,
    tdpWatts: 920,
    interconnect: '400GbE DOCA RDMA Inline',
  },
};

const WORKLOAD_PROFILES: Record<WorkloadProfileId, WorkloadProfile> = {
  autonomous_soar: {
    id: 'autonomous_soar',
    label: 'Autonomous SOAR & Predictive Kill-Chain',
    description:
      'Behavioral Z-score anomaly scoring + cuGraph lateral movement traversal + quarantine policy dispatch.',
    computeWeight: 1.0,
    vramWeight: 0.58,
    slaLatencyMs: 5.0,
  },
  line_rate_dpi: {
    id: 'line_rate_dpi',
    label: 'Line-Rate Encrypted DPI & C2 FFT',
    description:
      '100 Gbps TLS 1.3 JA4 fingerprinting, packet inter-arrival FFT beaconing, and encrypted entropy classification.',
    computeWeight: 1.18,
    vramWeight: 0.44,
    slaLatencyMs: 3.5,
  },
  combined_storm: {
    id: 'combined_storm',
    label: 'Combined Surge (DDoS + Lateral + Threat Sweep)',
    description:
      'Simultaneous volumetric ingress surge, full-fleet eBPF behavioral scoring, and automated YARA/IoC sweep.',
    computeWeight: 1.38,
    vramWeight: 0.78,
    slaLatencyMs: 5.0,
  },
};

const PRECISION_FACTORS: Record<
  PrecisionMode,
  { throughputMult: number; vramMult: number; latencyMult: number }
> = {
  FP8: { throughputMult: 1.0, vramMult: 1.0, latencyMult: 1.0 },
  INT8: { throughputMult: 1.14, vramMult: 0.84, latencyMult: 0.91 },
  FP16: { throughputMult: 0.64, vramMult: 1.42, latencyMult: 1.48 },
};

const TOTAL_TEST_STEPS = 24;

function buildIdleBaseline(cluster: ClusterProfile, precision: PrecisionMode): ProfilerSample[] {
  const pf = PRECISION_FACTORS[precision];
  const baseVram = Math.min(cluster.vramTotalGb * 0.92, cluster.vramTotalGb * 0.24 * pf.vramMult);
  return Array.from({ length: 8 }, (_, idx) => ({
    step: idx,
    timeLabel: `-${(8 - idx) * 2}s`,
    phase: 'Idle',
    throughputK: Number((cluster.baseThroughputK * 0.14 * pf.throughputMult + (idx % 3) * 0.8).toFixed(1)),
    p99LatencyMs: Number((cluster.baseLatencyMs * 0.62 * pf.latencyMult).toFixed(2)),
    gpuUtilPct: 16 + (idx % 3) * 2,
    vramUsedGb: Number(baseVram.toFixed(1)),
    peakTempC: 44 + (idx % 2),
  }));
}

export const ComputePerformanceProfiler: React.FC<ComputePerformanceProfilerProps> = ({
  firewalls,
  edrSensors,
}) => {
  const { t } = useI18n();
  const [clusterId, setClusterId] = useState<ClusterProfileId>('h100_quad');
  const [workloadId, setWorkloadId] = useState<WorkloadProfileId>('autonomous_soar');
  const [precision, setPrecision] = useState<PrecisionMode>('FP8');
  const [concurrencyStreams, setConcurrencyStreams] = useState<number>(256);

  // Real-time GPU inference priority mode & per-model core pinning state
  const [blackOpsPriorityEnabled, setBlackOpsPriorityEnabled] = useState<boolean>(true);
  const [inferenceTasks, setInferenceTasks] = useState<InferenceTaskPinning[]>(INITIAL_PINNING_TASKS);

  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [currentStep, setCurrentStep] = useState<number>(0);
  const [hasCompletedRun, setHasCompletedRun] = useState<boolean>(false);
  const [samples, setSamples] = useState<ProfilerSample[]>(() =>
    buildIdleBaseline(CLUSTER_PROFILES.h100_quad, 'FP8')
  );
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const cluster = CLUSTER_PROFILES[clusterId];
  const workload = WORKLOAD_PROFILES[workloadId];
  const precFactor = PRECISION_FACTORS[precision];
  const stepRef = useRef<number>(0);

  // Quantify latency & determinism impact of dedicated core pinning + BlackOps real-time preemption
  const pinningMetrics = useMemo(() => {
    const pinnedCount = inferenceTasks.filter((t) => t.pinnedCore !== 'AUTO').length;
    const p0Count = inferenceTasks.filter((t) => t.priority === 'P0_BLACKOPS').length;
    const p0PinnedCount = inferenceTasks.filter(
      (t) => t.priority === 'P0_BLACKOPS' && t.pinnedCore !== 'AUTO'
    ).length;

    // Dedicated core pinning + BlackOps RT scheduling trims queueing jitter and context-switch overhead
    const latencyGainFactor = blackOpsPriorityEnabled
      ? Math.max(0.72, 0.9 - p0PinnedCount * 0.045 - pinnedCount * 0.015)
      : Math.max(0.88, 1.0 - pinnedCount * 0.02);

    const throughputGainFactor = blackOpsPriorityEnabled
      ? 1.0 + p0PinnedCount * 0.025
      : 1.0;

    const preemptionJitterUs = blackOpsPriorityEnabled
      ? Math.max(18, 46 - p0PinnedCount * 7)
      : Math.max(85, 220 - pinnedCount * 22);

    return {
      pinnedCount,
      p0Count,
      p0PinnedCount,
      latencyGainFactor,
      throughputGainFactor,
      preemptionJitterUs,
    };
  }, [inferenceTasks, blackOpsPriorityEnabled]);

  useEffect(() => {
    if (!isRunning && !hasCompletedRun) {
      setSamples(buildIdleBaseline(cluster, precision));
    }
  }, [cluster, precision, isRunning, hasCompletedRun]);

  // Execute synthetic GPU inference stress test progression
  useEffect(() => {
    if (!isRunning) return;

    const timer = window.setInterval(() => {
      stepRef.current += 1;
      const step = stepRef.current;

      if (step > TOTAL_TEST_STEPS) {
        setIsRunning(false);
        setHasCompletedRun(true);
        return;
      }

      setCurrentStep(step);

      let phase: ProfilerSample['phase'] = 'Warm-up';
      let loadMultiplier = 0.35;
      if (step <= 4) {
        phase = 'Warm-up';
        loadMultiplier = 0.28 + step * 0.12;
      } else if (step <= 9) {
        phase = 'Ramp';
        loadMultiplier = 0.72 + (step - 4) * 0.056;
      } else if (step <= 20) {
        phase = 'Peak Load';
        loadMultiplier = 0.98 + Math.sin(step * 1.1) * 0.04;
      } else {
        phase = 'Cooldown';
        loadMultiplier = Math.max(0.28, 0.95 - (step - 20) * 0.17);
      }

      const streamPressure = concurrencyStreams / 256;
      const fleetDemandFactor = 1 + (firewalls.length + edrSensors.length) * 0.012;
      const rawSaturation = loadMultiplier * streamPressure * workload.computeWeight * fleetDemandFactor;

      const maxHardwareThroughputK =
        cluster.baseThroughputK * precFactor.throughputMult * pinningMetrics.throughputGainFactor;
      const effectiveThroughputK =
        maxHardwareThroughputK *
        (1 - Math.exp(-1.65 * rawSaturation)) *
        (0.97 + Math.cos(step * 0.9) * 0.025);

      const queueOverhead = rawSaturation > 0.9 ? Math.pow(rawSaturation - 0.85, 2.15) * 4.6 : 0;
      const p99LatencyMs =
        (cluster.baseLatencyMs *
          precFactor.latencyMult *
          (0.75 + 0.55 * loadMultiplier) *
          (0.88 + 0.18 * streamPressure) +
          queueOverhead) *
        pinningMetrics.latencyGainFactor;

      const gpuUtilPct = Math.min(99, Math.round(18 + rawSaturation * 74));
      const vramUsedGb = Math.min(
        cluster.vramTotalGb * 0.97,
        cluster.vramTotalGb *
          (0.22 + workload.vramWeight * 0.52 * loadMultiplier) *
          precFactor.vramMult *
          (0.9 + streamPressure * 0.14)
      );
      const peakTempC = Math.min(
        cluster.thermalHeadroomC + 4,
        Math.round(45 + (gpuUtilPct / 100) * 33 + (phase === 'Peak Load' ? 3 : 0))
      );

      const newSample: ProfilerSample = {
        step,
        timeLabel: `T+${(step * 0.5).toFixed(1)}s`,
        phase,
        throughputK: Number(effectiveThroughputK.toFixed(1)),
        p99LatencyMs: Number(p99LatencyMs.toFixed(2)),
        gpuUtilPct,
        vramUsedGb: Number(vramUsedGb.toFixed(1)),
        peakTempC,
      };

      setSamples((prev) => [...prev.slice(-27), newSample]);
    }, 500);

    return () => window.clearInterval(timer);
  }, [
    isRunning,
    cluster,
    workload,
    precFactor,
    concurrencyStreams,
    firewalls.length,
    edrSensors.length,
    pinningMetrics,
  ]);

  const handleStartStressTest = () => {
    stepRef.current = 0;
    setCurrentStep(0);
    setHasCompletedRun(false);
    setExportNotice(null);
    setSamples(buildIdleBaseline(cluster, precision));
    setIsRunning(true);
  };

  const handleStopStressTest = () => {
    setIsRunning(false);
  };

  const handleResetProfiler = () => {
    stepRef.current = 0;
    setIsRunning(false);
    setCurrentStep(0);
    setHasCompletedRun(false);
    setExportNotice(null);
    setSamples(buildIdleBaseline(cluster, precision));
  };

  const handleCycleTaskPriority = (taskId: string) => {
    const order: TaskPriorityLevel[] = ['P0_BLACKOPS', 'P1_HIGH', 'P2_STANDARD'];
    setInferenceTasks((prev) =>
      prev.map((task) => {
        if (task.id !== taskId) return task;
        const nextIdx = (order.indexOf(task.priority) + 1) % order.length;
        return { ...task, priority: order[nextIdx] };
      })
    );
  };

  const handlePinTaskCore = (taskId: string, coreSlot: DedicatedGpuCoreSlot) => {
    setInferenceTasks((prev) =>
      prev.map((task) => (task.id === taskId ? { ...task, pinnedCore: coreSlot } : task))
    );
  };

  const handleApplyBlackOpsPreset = () => {
    setBlackOpsPriorityEnabled(true);
    setInferenceTasks([
      { ...INITIAL_PINNING_TASKS[0], priority: 'P0_BLACKOPS', pinnedCore: 'GPU0_H100_SM_0_63' },
      { ...INITIAL_PINNING_TASKS[1], priority: 'P0_BLACKOPS', pinnedCore: 'GPU0_H100_SM_64_131' },
      { ...INITIAL_PINNING_TASKS[2], priority: 'P0_BLACKOPS', pinnedCore: 'GPU1_H100_SM_0_63' },
      { ...INITIAL_PINNING_TASKS[3], priority: 'P1_HIGH', pinnedCore: 'GPU2_L40S_EDGE' },
      { ...INITIAL_PINNING_TASKS[4], priority: 'P1_HIGH', pinnedCore: 'GPU3_L40S_ENCLAVE' },
    ]);
  };

  const handleResetAffinity = () => {
    setBlackOpsPriorityEnabled(false);
    setInferenceTasks(
      INITIAL_PINNING_TASKS.map((t) => ({
        ...t,
        priority: 'P2_STANDARD',
        pinnedCore: 'AUTO',
      }))
    );
  };

  const runSummary = useMemo(() => {
    const activeSamples = samples.filter((s) => s.phase !== 'Idle');
    const source = activeSamples.length > 0 ? activeSamples : samples;
    const peakThroughputK = source.reduce((max, s) => Math.max(max, s.throughputK), 0);
    const peakP99Ms = source.reduce((max, s) => Math.max(max, s.p99LatencyMs), 0);
    const peakUtilPct = source.reduce((max, s) => Math.max(max, s.gpuUtilPct), 0);
    const peakVramGb = source.reduce((max, s) => Math.max(max, s.vramUsedGb), 0);
    const peakTempC = source.reduce((max, s) => Math.max(max, s.peakTempC), 0);
    const latest = samples[samples.length - 1];

    const slaPassed = peakP99Ms <= workload.slaLatencyMs && peakTempC <= cluster.thermalHeadroomC;
    const requiredFleetBaselineK = Math.max(12, (firewalls.length + edrSensors.length) * 3.4);
    const surgeSafetyMargin = peakThroughputK / requiredFleetBaselineK;

    return {
      peakThroughputK,
      peakP99Ms,
      peakUtilPct,
      peakVramGb,
      peakTempC,
      latest,
      slaPassed,
      surgeSafetyMargin,
      requiredFleetBaselineK,
    };
  }, [samples, workload.slaLatencyMs, cluster.thermalHeadroomC, firewalls.length, edrSensors.length]);

  const pipelineStages = useMemo(() => {
    const totalMs = runSummary.latest?.p99LatencyMs ?? cluster.baseLatencyMs;
    const util = runSummary.latest?.gpuUtilPct ?? 18;
    const stageShares = [
      {
        stage: '01. eBPF / SmartNIC Flow Tensorization',
        share: 0.14,
        engine: 'GPUDirect RDMA Ring',
        budgetMs: 0.75,
      },
      {
        stage: '02. Predictive Behavioral Z-Score Inference',
        share: 0.31,
        engine: `TensorRT ${precision} Transformer`,
        budgetMs: 1.6,
      },
      {
        stage: '03. East-West cuGraph Lateral Traversal',
        share: 0.27,
        engine: 'RAPIDS cuGraph Kernel',
        budgetMs: 1.4,
      },
      {
        stage: '04. IoC / YARA Parallel Pattern Sweep',
        share: 0.16,
        engine: 'CUDA Warp Regex Matcher',
        budgetMs: 0.85,
      },
      {
        stage: '05. Autonomous SOAR Quarantine Dispatch',
        share: 0.12,
        engine: 'PF/nftables + eBPF LSM Push',
        budgetMs: 0.6,
      },
    ];

    return stageShares.map((s) => {
      const observedMs = Number((totalMs * s.share).toFixed(2));
      const status = observedMs <= s.budgetMs ? 'PASS' : 'SATURATED';
      return {
        ...s,
        observedMs,
        smAllocPct: Math.min(99, Math.round(util * (0.75 + s.share))),
        status,
      };
    });
  }, [runSummary.latest, cluster.baseLatencyMs, precision]);

  const handleExportBenchmark = () => {
    const report = {
      generatedAt: new Date().toISOString(),
      profiler: 'AegisCore Compute Performance Profiler',
      schedulingMode: blackOpsPriorityEnabled
        ? 'BLACKOPS_REALTIME_PREEMPTION'
        : 'STANDARD_FAIR_SHARE',
      corePinningMatrix: inferenceTasks,
      clusterProfile: cluster,
      workloadProfile: workload,
      precision,
      concurrencyStreams,
      fleetContext: {
        firewallsCount: firewalls.length,
        edrSensorsCount: edrSensors.length,
      },
      summary: {
        peakThroughputInferencesPerSec: Math.round(runSummary.peakThroughputK * 1000),
        peakP99LatencyMs: runSummary.peakP99Ms,
        slaLatencyBudgetMs: workload.slaLatencyMs,
        slaValidationPassed: runSummary.slaPassed,
        preemptionJitterUs: pinningMetrics.preemptionJitterUs,
        surgeSafetyMarginX: Number(runSummary.surgeSafetyMargin.toFixed(2)),
        peakGpuUtilPct: runSummary.peakUtilPct,
        peakVramUsedGb: runSummary.peakVramGb,
        peakTempC: runSummary.peakTempC,
      },
      pipelineStages,
      telemetrySeries: samples,
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore-gpu-profiler-${cluster.id}-${precision.toLowerCase()}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    setExportNotice(`Exported benchmark artifact (${anchor.download})`);
  };

  const progressPct = isRunning
    ? Math.min(100, Math.round((currentStep / TOTAL_TEST_STEPS) * 100))
    : hasCompletedRun
    ? 100
    : 0;

  const getPriorityDisplay = (p: TaskPriorityLevel) => {
    if (p === 'P0_BLACKOPS') {
      return {
        label: 'P0 · BlackOps RT',
        btnCls: 'bg-red-950/60 border-red-700/80 text-red-300 hover:bg-red-900/60',
      };
    }
    if (p === 'P1_HIGH') {
      return {
        label: 'P1 · High Priority',
        btnCls: 'bg-amber-950/50 border-amber-700/80 text-amber-300 hover:bg-amber-900/50',
      };
    }
    return {
      label: 'P2 · Fair-Share',
      btnCls: 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700',
    };
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-emerald-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5" />
              {t.gpuOps.profilerKicker}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">{cluster.interconnect}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {pinningMetrics.pinnedCount}/{inferenceTasks.length} Models Core-Pinned
            </span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            {t.gpuOps.profilerHeading}
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Pin mission-critical autonomous response models directly onto dedicated GPU SM/MIG slices for zero-jitter preemption, then stress-test sustained throughput and p99 latency under peak attack surges.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {!isRunning ? (
            <button
              type="button"
              onClick={handleStartStressTest}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{hasCompletedRun ? t.gpuOps.rerunStressTest : t.gpuOps.startStressTest}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={handleStopStressTest}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-red-600 hover:bg-red-500 rounded-lg transition-colors whitespace-nowrap"
            >
              <Square className="w-3.5 h-3.5" />
              <span>
                {t.gpuOps.stopStressTest} ({progressPct}%)
              </span>
            </button>
          )}

          <button
            type="button"
            onClick={handleResetProfiler}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>{t.gpuOps.reset}</span>
          </button>

          <button
            type="button"
            onClick={handleExportBenchmark}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-300 bg-cyan-950/60 hover:bg-cyan-900/60 border border-cyan-800/70 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{t.gpuOps.exportJson}</span>
          </button>
        </div>
      </div>

      {/* BlackOps Real-Time GPU Priority Toggle & Dedicated Core Pinning Workbench */}
      <div className="bg-slate-950/85 border border-slate-800 rounded-xl p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800/90">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Crosshair className="w-4 h-4 text-red-400 shrink-0" />
              <span className="font-bold text-slate-100">
                {t.gpuOps.prioritySectionTitle}
              </span>
              <span className="text-slate-600" aria-hidden="true">
                ·
              </span>
              <span
                className={`font-mono text-[11px] font-semibold tabular-nums ${
                  blackOpsPriorityEnabled ? 'text-red-400' : 'text-slate-400'
                }`}
              >
                {blackOpsPriorityEnabled
                  ? `BlackOps RT Preemption Active · Jitter ${pinningMetrics.preemptionJitterUs} µs`
                  : `Standard Fair-Share · Jitter ${pinningMetrics.preemptionJitterUs} µs`}
              </span>
            </div>
            <p className="text-[11.5px] text-slate-400">
              Lock P0 autonomous containment models onto dedicated H100/L40S streaming multiprocessors (MIG/MPS) to eliminate scheduling contention during live intrusions.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {/* Master Priority Mode Segmented Toggle */}
            <div className="inline-flex p-0.5 bg-slate-900 border border-slate-800 rounded-lg text-[11px] font-mono">
              <button
                type="button"
                onClick={() => setBlackOpsPriorityEnabled(false)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                  !blackOpsPriorityEnabled
                    ? 'bg-slate-800 text-slate-100 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {t.gpuOps.fairShareQueue}
              </button>
              <button
                type="button"
                onClick={() => setBlackOpsPriorityEnabled(true)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap flex items-center gap-1.5 ${
                  blackOpsPriorityEnabled
                    ? 'bg-red-950/80 text-red-300 font-bold border border-red-800/80'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>{t.gpuOps.blackOpsPriority}</span>
              </button>
            </div>

            <button
              type="button"
              onClick={handleApplyBlackOpsPreset}
              className="px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-semibold bg-emerald-950/50 hover:bg-emerald-900/60 text-emerald-300 border border-emerald-800/70 transition-colors whitespace-nowrap"
            >
              {t.gpuOps.pinAllCritical}
            </button>

            <button
              type="button"
              onClick={handleResetAffinity}
              className="px-2.5 py-1.5 rounded-lg text-[11px] font-mono text-slate-400 hover:text-slate-200 bg-slate-900 border border-slate-800 transition-colors whitespace-nowrap"
            >
              {t.gpuOps.unpinAll}
            </button>
          </div>
        </div>

        {/* Model -> Dedicated Core Pinning Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10.5px] font-mono text-slate-500">
                <th className="py-2 pr-3">Autonomous Response Model</th>
                <th className="py-2 px-3">Task Priority Tier</th>
                <th className="py-2 px-3">Dedicated GPU Core / MIG Slice Affinity</th>
                <th className="py-2 px-3 text-right">SM Quota</th>
                <th className="py-2 pl-3 text-right">Dispatch Jitter</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {inferenceTasks.map((task) => {
                const prio = getPriorityDisplay(task.priority);
                const isPinned = task.pinnedCore !== 'AUTO';
                const liveJitterUs = Math.round(
                  task.baseJitterUs *
                    (isPinned ? 0.42 : 1.0) *
                    (blackOpsPriorityEnabled && task.priority === 'P0_BLACKOPS' ? 0.65 : 1.0)
                );

                return (
                  <tr key={task.id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                        {isPinned && <Lock className="w-3 h-3 text-emerald-400 shrink-0" />}
                        <span>{task.modelName}</span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {task.engine} · {task.role}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleCycleTaskPriority(task.id)}
                        title="Click to cycle inference task scheduling priority"
                        className={`px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors whitespace-nowrap ${prio.btnCls}`}
                      >
                        {prio.label}
                      </button>
                    </td>

                    <td className="py-2.5 px-3">
                      <select
                        aria-label={`Select GPU core affinity for ${task.modelName}`}
                        value={task.pinnedCore}
                        onChange={(e) =>
                          handlePinTaskCore(task.id, e.target.value as DedicatedGpuCoreSlot)
                        }
                        className="w-full min-w-[230px] bg-slate-900 border border-slate-700 hover:border-cyan-700 text-slate-200 rounded-md px-2.5 py-1.5 text-[11.5px] font-mono focus:outline-none focus:border-cyan-400"
                      >
                        {CORE_SLOT_OPTIONS.map((slot) => (
                          <option key={slot.id} value={slot.id}>
                            {slot.label}
                          </option>
                        ))}
                      </select>
                    </td>

                    <td className="py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                      <span className={isPinned ? 'text-cyan-300 font-semibold' : 'text-slate-400'}>
                        {task.smQuotaPct}% SM
                      </span>
                    </td>

                    <td className="py-2.5 pl-3 text-right font-mono tabular-nums whitespace-nowrap">
                      <span
                        className={
                          liveJitterUs <= 30
                            ? 'text-emerald-400 font-bold'
                            : liveJitterUs <= 80
                            ? 'text-cyan-300'
                            : 'text-amber-400'
                        }
                      >
                        {liveJitterUs} µs
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Live Impact Summary Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono tabular-nums text-slate-400">
          <span>
            Active Latency Multiplier:{' '}
            <strong className="text-emerald-400">
              -{Math.round((1 - pinningMetrics.latencyGainFactor) * 100)}% p99 overhead
            </strong>{' '}
            · P0 Pinned Models: <strong className="text-slate-100">{pinningMetrics.p0PinnedCount}</strong>
          </span>
          <span className="text-cyan-300">
            Core affinity updates apply live to stress-test latency &amp; SLA validation
          </span>
        </div>
      </div>

      {/* Stress Test Parameter Controls */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 bg-slate-950/70 border border-slate-800 rounded-xl p-4">
        {/* Hardware Target */}
        <div className="lg:col-span-4 space-y-2">
          <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
            Target GPU Cluster Profile
          </div>
          <div className="space-y-1.5">
            {(Object.values(CLUSTER_PROFILES) as ClusterProfile[]).map((item) => (
              <button
                key={item.id}
                type="button"
                disabled={isRunning}
                onClick={() => setClusterId(item.id)}
                className={`w-full text-left px-3 py-2 rounded-lg text-xs border transition-colors flex items-center justify-between gap-2 disabled:opacity-60 ${
                  clusterId === item.id
                    ? 'bg-cyan-950/50 border-cyan-700/80 text-cyan-200 font-semibold'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                <span className="truncate">{item.label}</span>
                <span className="font-mono text-[10.5px] tabular-nums shrink-0 text-slate-400">
                  {item.vramTotalGb} GB
                </span>
              </button>
            ))}
          </div>
        </div>

        {/* Workload Profile */}
        <div className="lg:col-span-5 space-y-2">
          <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
            Synthetic Threat Inference Workload
          </div>
          <div className="space-y-1.5">
            {(Object.values(WORKLOAD_PROFILES) as WorkloadProfile[]).map((item) => (
              <button
                key={item.id}
                type="button"
                disabled={isRunning}
                onClick={() => setWorkloadId(item.id)}
                className={`w-full text-left px-3 py-2 rounded-lg text-xs border transition-colors disabled:opacity-60 ${
                  workloadId === item.id
                    ? 'bg-emerald-950/40 border-emerald-700/80 text-emerald-200'
                    : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold truncate">{item.label}</span>
                  <span className="font-mono text-[10.5px] tabular-nums text-slate-400 shrink-0">
                    SLA &le; {item.slaLatencyMs.toFixed(1)} ms
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{item.description}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Precision & Concurrency */}
        <div className="lg:col-span-3 space-y-3 flex flex-col justify-between">
          <div className="space-y-2">
            <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
              TensorRT Precision
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {(['FP8', 'INT8', 'FP16'] as PrecisionMode[]).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  disabled={isRunning}
                  onClick={() => setPrecision(mode)}
                  className={`py-1.5 rounded-lg text-xs font-mono font-semibold border transition-colors disabled:opacity-60 ${
                    precision === mode
                      ? 'bg-cyan-950/60 border-cyan-700 text-cyan-300'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-semibold text-slate-400 uppercase tracking-wider">
                Concurrent Streams
              </span>
              <span className="font-mono tabular-nums font-bold text-cyan-300">
                {concurrencyStreams} streams
              </span>
            </div>
            <div className="grid grid-cols-4 gap-1.5">
              {[64, 128, 256, 512].map((val) => (
                <button
                  key={val}
                  type="button"
                  disabled={isRunning}
                  onClick={() => setConcurrencyStreams(val)}
                  className={`py-1.5 rounded-lg text-xs font-mono tabular-nums border transition-colors disabled:opacity-60 ${
                    concurrencyStreams === val
                      ? 'bg-amber-950/50 border-amber-700/80 text-amber-300 font-bold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {val}
                </button>
              ))}
            </div>
            <div className="text-[10.5px] font-mono text-slate-500 tabular-nums">
              TDP Envelope: {cluster.tdpWatts.toLocaleString()} W · Thermal Cap: {cluster.thermalHeadroomC}°C
            </div>
          </div>
        </div>
      </div>

      {/* Live Progress & Capacity Verdict Bar */}
      {(isRunning || hasCompletedRun) && (
        <div
          className={`p-3.5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
            isRunning
              ? 'bg-cyan-950/20 border-cyan-800/70'
              : runSummary.slaPassed
              ? 'bg-emerald-950/25 border-emerald-800/70'
              : 'bg-amber-950/25 border-amber-800/70'
          }`}
        >
          <div className="flex items-start sm:items-center gap-2.5 text-xs">
            {isRunning ? (
              <Activity className="w-4 h-4 text-cyan-400 shrink-0" />
            ) : runSummary.slaPassed ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            )}
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-100">
                {isRunning
                  ? `Running Synthetic GPU Stress Test — Phase: ${runSummary.latest?.phase ?? 'Warm-up'} (${progressPct}%)`
                  : runSummary.slaPassed
                  ? `Capacity Validated: Autonomous Response SLA Passed (${runSummary.surgeSafetyMargin.toFixed(1)}x Surge Headroom)`
                  : `SLA Warning: p99 Latency (${runSummary.peakP99Ms.toFixed(2)} ms) or Thermal Ceiling Exceeded under ${concurrencyStreams} Streams`}
              </div>
              <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                Peak {Math.round(runSummary.peakThroughputK * 1000).toLocaleString()} inf/s · p99{' '}
                {runSummary.peakP99Ms.toFixed(2)} ms (SLA &le; {workload.slaLatencyMs.toFixed(1)} ms) ·
                VRAM {runSummary.peakVramGb.toFixed(1)} / {cluster.vramTotalGb} GB · Peak Temp{' '}
                {runSummary.peakTempC}°C
              </div>
            </div>
          </div>

          <div className="w-full sm:w-44 h-2 bg-slate-800 rounded-full overflow-hidden shrink-0">
            <div
              className={`h-full transition-all duration-300 ${
                isRunning ? 'bg-cyan-400' : runSummary.slaPassed ? 'bg-emerald-400' : 'bg-amber-400'
              }`}
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>
      )}

      {exportNotice && (
        <div className="p-2.5 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* Key Profiler Telemetry Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
        <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400 flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5 text-cyan-400" />
            <span>Sustained Inference Rate</span>
          </div>
          <div className="text-xl font-bold text-cyan-300">
            {(runSummary.latest?.throughputK ?? 0).toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">k inf/s</span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            Peak: {runSummary.peakThroughputK.toFixed(1)}k inf/s
          </div>
        </div>

        <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400 flex items-center gap-1.5">
            <Gauge className="w-3.5 h-3.5 text-emerald-400" />
            <span>p99 Inference Latency</span>
          </div>
          <div
            className={`text-xl font-bold ${
              (runSummary.latest?.p99LatencyMs ?? 0) <= workload.slaLatencyMs
                ? 'text-emerald-400'
                : 'text-amber-400'
            }`}
          >
            {(runSummary.latest?.p99LatencyMs ?? 0).toFixed(2)}{' '}
            <span className="text-xs font-normal text-slate-400">ms</span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            SLA Ceiling: &le; {workload.slaLatencyMs.toFixed(1)} ms
          </div>
        </div>

        <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400 flex items-center gap-1.5">
            <HardDrive className="w-3.5 h-3.5 text-indigo-400" />
            <span>Cluster VRAM Footprint</span>
          </div>
          <div className="text-xl font-bold text-slate-100">
            {(runSummary.latest?.vramUsedGb ?? 0).toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">/ {cluster.vramTotalGb} GB</span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            Util: {Math.round(((runSummary.latest?.vramUsedGb ?? 0) / cluster.vramTotalGb) * 100)}% HBM/GDDR
          </div>
        </div>

        <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400 flex items-center gap-1.5">
            <Thermometer className="w-3.5 h-3.5 text-amber-400" />
            <span>GPU SM Util &amp; Thermal</span>
          </div>
          <div className="text-xl font-bold text-slate-100">
            {runSummary.latest?.gpuUtilPct ?? 0}%{' '}
            <span className="text-xs font-normal text-slate-400">
              · {runSummary.latest?.peakTempC ?? 44}°C
            </span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            Margin: {runSummary.surgeSafetyMargin.toFixed(1)}x fleet demand
          </div>
        </div>
      </div>

      {/* Real-Time Stress Test Dual-Axis Chart + Per-Stage Latency Table */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="font-semibold text-slate-200">
              Throughput (k inf/s) vs. p99 Response Latency (ms)
            </div>
            <div className="flex items-center gap-3 font-mono text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-sm bg-cyan-400" />
                Throughput (k inf/s)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-amber-400" />
                p99 Latency (ms)
              </span>
            </div>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={samples} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="profilerThroughputFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.38} />
                    <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis
                  dataKey="timeLabel"
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                />
                <YAxis
                  yAxisId="left"
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  domain={[0, Math.max(8, Math.ceil(runSummary.peakP99Ms + 1.5))]}
                  tick={{ fill: '#f59e0b', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                  formatter={(value: unknown, name?: string | number) => {
                    if (name === 'throughputK') return [`${value}k inf/s`, 'Throughput'];
                    if (name === 'p99LatencyMs') return [`${value} ms`, 'p99 Latency'];
                    return [String(value ?? ''), String(name ?? '')];
                  }}
                />
                <ReferenceLine
                  yAxisId="right"
                  y={workload.slaLatencyMs}
                  stroke="#ef4444"
                  strokeDasharray="4 4"
                  strokeOpacity={0.8}
                />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="throughputK"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="url(#profilerThroughputFill)"
                  isAnimationActive={false}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="p99LatencyMs"
                  stroke="#fbbf24"
                  strokeWidth={2}
                  dot={false}
                  isAnimationActive={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-5 bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">
              Autonomous Threat Pipeline Breakdown
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              Phase: {runSummary.latest?.phase ?? 'Idle'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10.5px] font-mono text-slate-500">
                  <th className="py-2 pr-2">Pipeline Stage</th>
                  <th className="py-2 px-2 text-right">Latency</th>
                  <th className="py-2 px-2 text-right">SM %</th>
                  <th className="py-2 pl-2 text-right">SLA</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                {pipelineStages.map((row) => (
                  <tr key={row.stage} className="hover:bg-slate-900/60">
                    <td className="py-2.5 pr-2 font-sans">
                      <div className="text-slate-200 font-medium text-[11.5px]">{row.stage}</div>
                      <div className="text-[10.5px] font-mono text-slate-500">{row.engine}</div>
                    </td>
                    <td className="py-2.5 px-2 text-right text-cyan-300 whitespace-nowrap">
                      {row.observedMs.toFixed(2)} ms
                    </td>
                    <td className="py-2.5 px-2 text-right text-slate-300 whitespace-nowrap">
                      {row.smAllocPct}%
                    </td>
                    <td className="py-2.5 pl-2 text-right whitespace-nowrap">
                      <span
                        className={`text-[10.5px] font-bold ${
                          row.status === 'PASS' ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
};
