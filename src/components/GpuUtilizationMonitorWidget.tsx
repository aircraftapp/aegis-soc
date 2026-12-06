import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Cpu,
  Thermometer,
  HardDrive,
  Activity,
  Zap,
  Play,
  Pause,
  Radar,
  CheckCircle2,
  AlertTriangle,
  Flame,
  Wind,
  ShieldAlert,
  Clock,
  Grid,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  LineChart,
  Line,
  ComposedChart,
  Bar,
  ScatterChart,
  Scatter,
  ZAxis,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { FirewallNode, EdrSensor, TelemetryEvent } from '../types/security';
import { useI18n } from '../i18n/translations';

interface GpuUtilizationMonitorWidgetProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents?: TelemetryEvent[];
}

interface GpuNodeTelemetry {
  id: string;
  slot: string;
  model: string;
  datacenter: string;
  primaryRole: 'behavioral' | 'sweeping' | 'hybrid';
  roleLabel: string;
  behavioralLoadPct: number;
  sweepingLoadPct: number;
  totalUtilPct: number;
  tempC: number;
  thermalThrottleC: number;
  vramUsedGb: number;
  vramTotalGb: number;
  modelWeightsGb: number;
  powerWatts: number;
  tdpWatts: number;
  inferencesPerSec: number;
  migProfile: string;
  activeKernel: string;
  eccErrors: number;
}

interface InferenceHistoryPoint {
  label: string;
  behavioralPct: number;
  sweepingPct: number;
  behavioralLatencyMs: number;
  sweepingLatencyMs: number;
  telemetrySpikeCount: number;
  gpu0TempC: number;
  gpu1TempC: number;
  gpu2TempC: number;
  gpu3TempC: number;
  peakTempC: number;
}

interface ThermalAlertEvent {
  id: string;
  timestamp: string;
  gpuSlot: string;
  tempC: number;
  severity: 'OVERHEAT' | 'WARNING' | 'MITIGATED';
  message: string;
}

interface ThermalHeatmapCell {
  xIndex: number;
  yIndex: number;
  zoneLabel: string;
  zoneFullName: string;
  gpuId: string;
  gpuSlot: string;
  gpuModel: string;
  datacenter: string;
  tempC: number;
  deltaVsNodeMean: number;
  status: 'HOTSPOT' | 'WARNING' | 'WARM' | 'NOMINAL' | 'COOL';
}

interface HeatmapShapeProps {
  cx?: number;
  cy?: number;
  payload?: ThermalHeatmapCell;
}

const TEMP_WARNING_THRESHOLD_C = 75;
const TEMP_OVERHEAT_THRESHOLD_C = 82;
const LATENCY_SLA_MS = 5.0;

const CORE_ZONES: { label: string; fullName: string; baseOffsetC: number; surgeExtraC: number }[] = [
  { label: 'SM-00', fullName: 'Tensor SM Cluster 00 (Edge)', baseOffsetC: -2.0, surgeExtraC: 0.5 },
  { label: 'SM-01', fullName: 'Tensor SM Cluster 01 (Ingest)', baseOffsetC: 0.5, surgeExtraC: 1.5 },
  { label: 'SM-02', fullName: 'Tensor SM Cluster 02 (Core)', baseOffsetC: 2.8, surgeExtraC: 3.4 },
  { label: 'SM-03', fullName: 'Tensor SM Cluster 03 (Core)', baseOffsetC: 3.6, surgeExtraC: 4.5 },
  { label: 'SM-04', fullName: 'Tensor SM Cluster 04 (cuGraph)', baseOffsetC: 1.8, surgeExtraC: 2.6 },
  { label: 'SM-05', fullName: 'Tensor SM Cluster 05 (Edge)', baseOffsetC: -1.4, surgeExtraC: 1.0 },
  { label: 'HBM/Mem', fullName: 'HBM3 / GDDR6 Memory Stack', baseOffsetC: 1.2, surgeExtraC: 3.1 },
  { label: 'NVLink', fullName: 'NVLink / PCIe IO Bridge', baseOffsetC: -3.2, surgeExtraC: 0.8 },
];

const INITIAL_GPUS: GpuNodeTelemetry[] = [
  {
    id: 'gpu-0',
    slot: 'GPU-0',
    model: 'NVIDIA H100 SXM',
    datacenter: 'Paris-DC1 (SecNumCloud)',
    primaryRole: 'behavioral',
    roleLabel: 'Predictive Behavioral Primary',
    behavioralLoadPct: 54,
    sweepingLoadPct: 14,
    totalUtilPct: 68,
    tempC: 65,
    thermalThrottleC: 83,
    vramUsedGb: 51.4,
    vramTotalGb: 80,
    modelWeightsGb: 34.0,
    powerWatts: 465,
    tdpWatts: 700,
    inferencesPerSec: 46200,
    migProfile: 'Full Instance (1g.80gb)',
    activeKernel: 'trt_fp8_killchain_transformer_v4',
    eccErrors: 0,
  },
  {
    id: 'gpu-1',
    slot: 'GPU-1',
    model: 'NVIDIA H100 SXM',
    datacenter: 'Paris-DC1 (SecNumCloud)',
    primaryRole: 'sweeping',
    roleLabel: 'Automated Threat Sweeping',
    behavioralLoadPct: 18,
    sweepingLoadPct: 48,
    totalUtilPct: 66,
    tempC: 68,
    thermalThrottleC: 83,
    vramUsedGb: 56.8,
    vramTotalGb: 80,
    modelWeightsGb: 29.5,
    powerWatts: 488,
    tdpWatts: 700,
    inferencesPerSec: 39400,
    migProfile: '2x MIG (3g.40gb) · YARA + cuGraph',
    activeKernel: 'cugraph_ebpf_lateral_sweep_kernel',
    eccErrors: 0,
  },
  {
    id: 'gpu-2',
    slot: 'GPU-2',
    model: 'NVIDIA L40S PCIe',
    datacenter: 'Frankfurt-DC2 (Edge SOC)',
    primaryRole: 'behavioral',
    roleLabel: 'Behavioral Flow & TLS DPI',
    behavioralLoadPct: 46,
    sweepingLoadPct: 12,
    totalUtilPct: 58,
    tempC: 61,
    thermalThrottleC: 82,
    vramUsedGb: 28.6,
    vramTotalGb: 48,
    modelWeightsGb: 18.2,
    powerWatts: 224,
    tdpWatts: 350,
    inferencesPerSec: 28900,
    migProfile: 'PCIe Gen4 · GPUDirect RDMA',
    activeKernel: 'doca_ja4_entropy_fft_classifier',
    eccErrors: 0,
  },
  {
    id: 'gpu-3',
    slot: 'GPU-3',
    model: 'NVIDIA L40S PCIe',
    datacenter: 'Stockholm-DC3 (Nordic Failover)',
    primaryRole: 'sweeping',
    roleLabel: 'Threat Sweep & Sandbox Enclave',
    behavioralLoadPct: 16,
    sweepingLoadPct: 35,
    totalUtilPct: 51,
    tempC: 57,
    thermalThrottleC: 82,
    vramUsedGb: 24.1,
    vramTotalGb: 48,
    modelWeightsGb: 15.0,
    powerWatts: 196,
    tdpWatts: 350,
    inferencesPerSec: 21800,
    migProfile: 'Confidential Enclave · Sandbox',
    activeKernel: 'cuda_yara_ioc_batch_sweeper',
    eccErrors: 0,
  },
];

function buildInitialHistory(): InferenceHistoryPoint[] {
  return Array.from({ length: 20 }, (_, idx) => {
    const secAgo = (19 - idx) * 3;
    const isHistSpike = idx === 6 || idx === 13 || idx === 14;
    const telemetrySpikeCount = isHistSpike ? 14 + (idx % 4) * 3 : 3 + (idx % 4);
    const behavioralPct = Math.round(32 + Math.sin(idx * 0.45) * 5 + (isHistSpike ? 10 : 0));
    const sweepingPct = Math.round(25 + Math.cos(idx * 0.38) * 6 + (isHistSpike ? 9 : 0));
    const behavioralLatencyMs = Number(
      (1.42 + behavioralPct * 0.022 + (isHistSpike ? 0.85 : 0)).toFixed(2)
    );
    const sweepingLatencyMs = Number(
      (2.05 + sweepingPct * 0.031 + (isHistSpike ? 1.15 : 0)).toFixed(2)
    );
    const gpu0TempC = Math.round(63 + Math.sin(idx * 0.35) * 3.5);
    const gpu1TempC = Math.round(66 + Math.cos(idx * 0.32) * 4.5 + (idx === 14 ? 5 : 0));
    const gpu2TempC = Math.round(60 + Math.sin(idx * 0.28 + 1) * 2.5);
    const gpu3TempC = Math.round(56 + Math.cos(idx * 0.25) * 2.5);
    return {
      label: secAgo === 0 ? 'Now' : `-${secAgo}s`,
      behavioralPct,
      sweepingPct,
      behavioralLatencyMs,
      sweepingLatencyMs,
      telemetrySpikeCount,
      gpu0TempC,
      gpu1TempC,
      gpu2TempC,
      gpu3TempC,
      peakTempC: Math.max(gpu0TempC, gpu1TempC, gpu2TempC, gpu3TempC),
    };
  });
}

function getHeatmapCellColor(tempC: number): { fill: string; stroke: string; text: string } {
  if (tempC >= TEMP_OVERHEAT_THRESHOLD_C) {
    return { fill: '#b91c1c', stroke: '#fca5a5', text: '#ffffff' };
  }
  if (tempC >= TEMP_WARNING_THRESHOLD_C) {
    return { fill: '#c2410c', stroke: '#fdba74', text: '#ffffff' };
  }
  if (tempC >= 70) {
    return { fill: '#a16207', stroke: '#fde047', text: '#fefce8' };
  }
  if (tempC >= 60) {
    return { fill: '#0369a1', stroke: '#38bdf8', text: '#f0f9ff' };
  }
  return { fill: '#0f766e', stroke: '#2dd4bf', text: '#f0fdfa' };
}

export const GpuUtilizationMonitorWidget: React.FC<GpuUtilizationMonitorWidgetProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents = [],
}) => {
  const { t } = useI18n();
  const [gpus, setGpus] = useState<GpuNodeTelemetry[]>(INITIAL_GPUS);
  const [history, setHistory] = useState<InferenceHistoryPoint[]>(buildInitialHistory);
  const [isLive, setIsLive] = useState<boolean>(true);
  const [sweepBurstTicks, setSweepBurstTicks] = useState<number>(0);
  const [blackOpsSurgeTicks, setBlackOpsSurgeTicks] = useState<number>(0);
  const [liquidCoolingBoost, setLiquidCoolingBoost] = useState<boolean>(false);
  const [thermalEvents, setThermalEvents] = useState<ThermalAlertEvent[]>([
    {
      id: 'init-thermal-0',
      timestamp: 'Baseline',
      gpuSlot: 'CLUSTER',
      tempC: 68,
      severity: 'MITIGATED',
      message: `Real-time thermal watch armed · Warn >= ${TEMP_WARNING_THRESHOLD_C}°C · Overheat >= ${TEMP_OVERHEAT_THRESHOLD_C}°C`,
    },
  ]);

  const [roleFilter, setRoleFilter] = useState<'all' | 'behavioral' | 'sweeping' | 'thermal'>('all');
  const [selectedGpuId, setSelectedGpuId] = useState<string>('gpu-0');

  // Track real incoming telemetry events between intervals so stream spikes directly perturb Model Inference Latency
  const seenTelemetryIdsRef = useRef<Set<string>>(new Set(telemetryEvents.map((e) => e.id)));
  const pendingTelemetryDeltaRef = useRef<number>(0);

  useEffect(() => {
    if (telemetryEvents.length === 0) {
      seenTelemetryIdsRef.current.clear();
      pendingTelemetryDeltaRef.current = 0;
      return;
    }
    let newlyArrived = 0;
    for (const evt of telemetryEvents) {
      if (!seenTelemetryIdsRef.current.has(evt.id)) {
        seenTelemetryIdsRef.current.add(evt.id);
        newlyArrived += evt.severity === 'critical' || evt.severity === 'high' ? 2 : 1;
      }
    }
    if (newlyArrived > 0) {
      pendingTelemetryDeltaRef.current += newlyArrived;
    }
  }, [telemetryEvents]);

  const fleetAnomalyPressure = useMemo(() => {
    const elevatedEdr = edrSensors.filter((e) => e.anomalyScore >= 55 || e.status !== 'online').length;
    const degradedFw = firewalls.filter((f) => f.status === 'degraded' || f.cpuUsage > 70).length;
    return Math.min(14, elevatedEdr * 3 + degradedFw * 2);
  }, [firewalls, edrSensors]);

  useEffect(() => {
    if (!isLive) return;

    const timer = window.setInterval(() => {
      const isSweepBurst = sweepBurstTicks > 0;
      const isBlackOpsSurge = blackOpsSurgeTicks > 0;

      if (isSweepBurst) {
        setSweepBurstTicks((prev) => Math.max(0, prev - 1));
      }
      if (isBlackOpsSurge) {
        setBlackOpsSurgeTicks((prev) => Math.max(0, prev - 1));
      }

      const incomingStreamEvents = pendingTelemetryDeltaRef.current;
      pendingTelemetryDeltaRef.current = 0;
      const effectiveSpikeCount = Math.min(
        36,
        incomingStreamEvents +
          (isBlackOpsSurge ? 18 : isSweepBurst ? 11 : Math.round(2 + Math.random() * 4))
      );

      setGpus((prevGpus) => {
        const nextGpus = prevGpus.map((gpu, idx) => {
          const jitterB = Math.round((Math.random() - 0.48) * 5);
          const jitterS = Math.round((Math.random() - 0.48) * 6);
          const streamLoadBoost = Math.min(12, Math.round(effectiveSpikeCount * 0.4));

          const baseBehav =
            gpu.primaryRole === 'behavioral'
              ? (isBlackOpsSurge ? 64 : 48) + fleetAnomalyPressure + Math.round(streamLoadBoost * 0.6)
              : (isBlackOpsSurge ? 32 : 17) + Math.round(fleetAnomalyPressure * 0.4);
          const baseSweep =
            gpu.primaryRole === 'sweeping'
              ? (isBlackOpsSurge ? 68 : isSweepBurst ? 64 : 42) + Math.round(streamLoadBoost * 0.5)
              : isBlackOpsSurge
              ? 36
              : isSweepBurst
              ? 28
              : 13;

          const behavioralLoadPct = Math.max(8, Math.min(76, baseBehav + jitterB));
          const sweepingLoadPct = Math.max(6, Math.min(78, baseSweep + jitterS));
          const totalUtilPct = Math.min(99, behavioralLoadPct + sweepingLoadPct);

          const surgeThermalBoost = isBlackOpsSurge ? (idx <= 1 ? 12 : 8) : isSweepBurst ? 6 : 0;
          const coolingOffset = liquidCoolingBoost ? -10 : 0;
          const targetTemp = Math.round(
            44 + (totalUtilPct / 100) * 33 + surgeThermalBoost + coolingOffset + (idx === 1 ? 3 : 0)
          );
          const tempC = Math.max(
            42,
            Math.min(89, Math.round(gpu.tempC * 0.45 + targetTemp * 0.55))
          );

          const activeCacheGb =
            (gpu.vramTotalGb - gpu.modelWeightsGb) *
            Math.min(
              0.94,
              0.24 + (totalUtilPct / 100) * 0.54 + (isBlackOpsSurge ? 0.18 : isSweepBurst ? 0.14 : 0)
            );
          const vramUsedGb = Number(
            Math.min(gpu.vramTotalGb * 0.96, gpu.modelWeightsGb + activeCacheGb).toFixed(1)
          );

          const powerCapMult = liquidCoolingBoost ? 0.88 : 1.0;
          const powerWatts = Math.round(
            gpu.tdpWatts * (0.28 + (totalUtilPct / 100) * 0.68) * powerCapMult
          );
          const maxInf = gpu.model.includes('H100') ? 68000 : 44000;
          const inferencesPerSec = Math.round(maxInf * (totalUtilPct / 100));

          return {
            ...gpu,
            behavioralLoadPct,
            sweepingLoadPct,
            totalUtilPct,
            tempC,
            vramUsedGb,
            powerWatts,
            inferencesPerSec,
          };
        });

        const avgBehavioral = Math.round(
          nextGpus.reduce((s, g) => s + g.behavioralLoadPct, 0) / nextGpus.length
        );
        const avgSweeping = Math.round(
          nextGpus.reduce((s, g) => s + g.sweepingLoadPct, 0) / nextGpus.length
        );
        const g0 = nextGpus[0]?.tempC ?? 64;
        const g1 = nextGpus[1]?.tempC ?? 67;
        const g2 = nextGpus[2]?.tempC ?? 61;
        const g3 = nextGpus[3]?.tempC ?? 57;
        const peakTempC = Math.max(g0, g1, g2, g3);

        // Compute real-time millisecond latency of predictive behavioral model & automated threat sweeping agents
        const thermalThrottlePenaltyMs = peakTempC >= TEMP_OVERHEAT_THRESHOLD_C ? 0.72 : 0;
        const behavioralLatencyMs = Number(
          (
            1.15 +
            avgBehavioral * 0.024 +
            effectiveSpikeCount * 0.048 +
            thermalThrottlePenaltyMs +
            (Math.random() - 0.5) * 0.18
          ).toFixed(2)
        );
        const sweepingLatencyMs = Number(
          (
            1.68 +
            avgSweeping * 0.036 +
            effectiveSpikeCount * 0.068 +
            thermalThrottlePenaltyMs * 1.15 +
            (Math.random() - 0.5) * 0.22
          ).toFixed(2)
        );

        setHistory((prevHist) => {
          const shifted = prevHist.slice(1).map((pt, i) => ({
            ...pt,
            label: `-${(prevHist.length - 1 - i) * 3}s`,
          }));
          return [
            ...shifted,
            {
              label: 'Now',
              behavioralPct: avgBehavioral,
              sweepingPct: avgSweeping,
              behavioralLatencyMs: Math.max(0.8, behavioralLatencyMs),
              sweepingLatencyMs: Math.max(1.2, sweepingLatencyMs),
              telemetrySpikeCount: effectiveSpikeCount,
              gpu0TempC: g0,
              gpu1TempC: g1,
              gpu2TempC: g2,
              gpu3TempC: g3,
              peakTempC,
            },
          ];
        });

        const hottestGpu = [...nextGpus].sort((a, b) => b.tempC - a.tempC)[0];
        if (hottestGpu && hottestGpu.tempC >= TEMP_WARNING_THRESHOLD_C) {
          const isCritical = hottestGpu.tempC >= TEMP_OVERHEAT_THRESHOLD_C;
          const nowStr = new Date().toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
          });
          setThermalEvents((prev) => {
            const latest = prev[0];
            if (
              latest &&
              latest.gpuSlot === hottestGpu.slot &&
              latest.severity === (isCritical ? 'OVERHEAT' : 'WARNING') &&
              Math.abs(latest.tempC - hottestGpu.tempC) <= 1
            ) {
              return prev;
            }
            const nextAlert: ThermalAlertEvent = {
              id: `therm-${Date.now()}-${hottestGpu.slot}`,
              timestamp: nowStr,
              gpuSlot: hottestGpu.slot,
              tempC: hottestGpu.tempC,
              severity: isCritical ? 'OVERHEAT' : 'WARNING',
              message: isCritical
                ? `${hottestGpu.slot} (${hottestGpu.model}) breached ${TEMP_OVERHEAT_THRESHOLD_C}°C overheat limit (${hottestGpu.tempC}°C) — throttle risk`
                : `${hottestGpu.slot} (${hottestGpu.model}) exceeded ${TEMP_WARNING_THRESHOLD_C}°C thermal warning (${hottestGpu.tempC}°C)`,
            };
            return [nextAlert, ...prev].slice(0, 5);
          });
        }

        return nextGpus;
      });
    }, 1500);

    return () => window.clearInterval(timer);
  }, [isLive, sweepBurstTicks, blackOpsSurgeTicks, liquidCoolingBoost, fleetAnomalyPressure]);

  const handleTriggerThreatSweep = () => {
    setLiquidCoolingBoost(false);
    setSweepBurstTicks(6);
    if (!isLive) setIsLive(true);
  };

  const handleTriggerBlackOpsSurge = () => {
    setLiquidCoolingBoost(false);
    setBlackOpsSurgeTicks(8);
    if (!isLive) setIsLive(true);
  };

  const handleToggleLiquidCooling = () => {
    setLiquidCoolingBoost((prev) => {
      const next = !prev;
      const nowStr = new Date().toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
      setThermalEvents((evts) =>
        [
          {
            id: `cool-${Date.now()}`,
            timestamp: nowStr,
            gpuSlot: 'CDU-COOL',
            tempC: Math.max(...gpus.map((g) => g.tempC)),
            severity: 'MITIGATED' as const,
            message: next
              ? 'Direct-to-chip liquid cooling boost + 88% TDP power cap engaged across H100/L40S rails'
              : 'Liquid cooling boost returned to nominal closed-loop PID profile',
          },
          ...evts,
        ].slice(0, 5)
      );
      if (next) {
        setBlackOpsSurgeTicks(0);
      }
      return next;
    });
  };

  const clusterTotals = useMemo(() => {
    const avgBehavioralPct = Math.round(
      gpus.reduce((sum, g) => sum + g.behavioralLoadPct, 0) / gpus.length
    );
    const avgSweepingPct = Math.round(
      gpus.reduce((sum, g) => sum + g.sweepingLoadPct, 0) / gpus.length
    );
    const totalVramUsedGb = gpus.reduce((sum, g) => sum + g.vramUsedGb, 0);
    const totalVramCapGb = gpus.reduce((sum, g) => sum + g.vramTotalGb, 0);
    const maxTempC = gpus.reduce((max, g) => Math.max(max, g.tempC), 0);
    const totalInferencesPerSec = gpus.reduce((sum, g) => sum + g.inferencesPerSec, 0);
    const totalPowerW = gpus.reduce((sum, g) => sum + g.powerWatts, 0);

    const overheatingGpus = gpus.filter((g) => g.tempC >= TEMP_OVERHEAT_THRESHOLD_C);
    const warningGpus = gpus.filter(
      (g) => g.tempC >= TEMP_WARNING_THRESHOLD_C && g.tempC < TEMP_OVERHEAT_THRESHOLD_C
    );

    const latestHist = history[history.length - 1];
    const peakBehavioralLatencyMs = history.reduce(
      (m, h) => Math.max(m, h.behavioralLatencyMs),
      0
    );
    const peakSweepingLatencyMs = history.reduce(
      (m, h) => Math.max(m, h.sweepingLatencyMs),
      0
    );

    return {
      avgBehavioralPct,
      avgSweepingPct,
      avgCompositePct: Math.min(100, avgBehavioralPct + avgSweepingPct),
      totalVramUsedGb,
      totalVramCapGb,
      vramPct: Math.round((totalVramUsedGb / totalVramCapGb) * 100),
      maxTempC,
      totalInferencesPerSec,
      totalPowerW,
      overheatingGpus,
      warningGpus,
      liveBehavioralLatencyMs: latestHist?.behavioralLatencyMs ?? 1.85,
      liveSweepingLatencyMs: latestHist?.sweepingLatencyMs ?? 2.65,
      liveStreamSpikeCount: latestHist?.telemetrySpikeCount ?? 4,
      peakBehavioralLatencyMs,
      peakSweepingLatencyMs,
    };
  }, [gpus, history]);

  // Build 32-cell (4 GPU nodes x 8 SM/die zones) real-time Thermal Distribution Heatmap dataset for Recharts
  const { heatmapCells, hottestCell, hotspotCount } = useMemo(() => {
    const cells: ThermalHeatmapCell[] = [];
    const surgeRatio = blackOpsSurgeTicks > 0 ? 1.0 : sweepBurstTicks > 0 ? 0.55 : 0.15;

    gpus.forEach((gpu, yIndex) => {
      const roleHotZoneBoost = gpu.primaryRole === 'sweeping' ? 1.4 : 0.8;
      CORE_ZONES.forEach((zone, xIndex) => {
        const loadBias = (gpu.totalUtilPct / 100) * zone.surgeExtraC * (0.45 + surgeRatio * 0.7);
        const zoneSpecificBias =
          zone.label === 'SM-03' && gpu.id === 'gpu-1'
            ? 2.2 * roleHotZoneBoost
            : zone.label === 'HBM/Mem' && gpu.vramUsedGb / gpu.vramTotalGb > 0.72
            ? 2.4
            : 0;
        const localizedTemp = Math.max(
          42,
          Math.min(
            91,
            Number((gpu.tempC + zone.baseOffsetC + loadBias + zoneSpecificBias).toFixed(1))
          )
        );
        const deltaVsNodeMean = Number((localizedTemp - gpu.tempC).toFixed(1));
        const status: ThermalHeatmapCell['status'] =
          localizedTemp >= TEMP_OVERHEAT_THRESHOLD_C
            ? 'HOTSPOT'
            : localizedTemp >= TEMP_WARNING_THRESHOLD_C
            ? 'WARNING'
            : localizedTemp >= 70
            ? 'WARM'
            : localizedTemp >= 60
            ? 'NOMINAL'
            : 'COOL';

        cells.push({
          xIndex,
          yIndex,
          zoneLabel: zone.label,
          zoneFullName: zone.fullName,
          gpuId: gpu.id,
          gpuSlot: gpu.slot,
          gpuModel: gpu.model,
          datacenter: gpu.datacenter,
          tempC: localizedTemp,
          deltaVsNodeMean,
          status,
        });
      });
    });

    const sorted = [...cells].sort((a, b) => b.tempC - a.tempC);
    const hotspots = cells.filter((c) => c.tempC >= TEMP_OVERHEAT_THRESHOLD_C).length;
    return {
      heatmapCells: cells,
      hottestCell: sorted[0],
      hotspotCount: hotspots,
    };
  }, [gpus, blackOpsSurgeTicks, sweepBurstTicks]);

  const filteredGpus = useMemo(() => {
    if (roleFilter === 'behavioral') return gpus.filter((g) => g.primaryRole === 'behavioral');
    if (roleFilter === 'sweeping') return gpus.filter((g) => g.primaryRole === 'sweeping');
    if (roleFilter === 'thermal') return [...gpus].sort((a, b) => b.tempC - a.tempC);
    return gpus;
  }, [gpus, roleFilter]);

  const selectedGpu = gpus.find((g) => g.id === selectedGpuId) || gpus[0];

  const getThermalLabel = (tempC: number) => {
    if (tempC >= TEMP_OVERHEAT_THRESHOLD_C) return { text: 'Overheat Alert', cls: 'text-red-400' };
    if (tempC >= TEMP_WARNING_THRESHOLD_C) return { text: 'Thermal Warn', cls: 'text-amber-400' };
    return { text: 'Nominal', cls: 'text-emerald-400' };
  };

  // Custom Recharts Scatter shape renderer for Thermal Distribution Heatmap tiles
  const renderHeatmapTile = (rawProps: unknown) => {
    const { cx = 0, cy = 0, payload } = (rawProps || {}) as HeatmapShapeProps;
    if (!payload) return <g />;
    const colors = getHeatmapCellColor(payload.tempC);
    const tileW = 56;
    const tileH = 30;
    const isHotspot = payload.tempC >= TEMP_OVERHEAT_THRESHOLD_C;
    const isNodeSelected = payload.gpuId === selectedGpuId;

    return (
      <g
        transform={`translate(${cx - tileW / 2}, ${cy - tileH / 2})`}
        onClick={() => setSelectedGpuId(payload.gpuId)}
        style={{ cursor: 'pointer' }}
      >
        <rect
          width={tileW}
          height={tileH}
          rx={5}
          ry={5}
          fill={colors.fill}
          fillOpacity={isNodeSelected ? 0.96 : 0.84}
          stroke={isHotspot ? '#fecaca' : isNodeSelected ? '#e0f2fe' : colors.stroke}
          strokeWidth={isHotspot ? 1.8 : isNodeSelected ? 1.3 : 0.75}
        />
        <text
          x={tileW / 2}
          y={tileH / 2 + 4}
          textAnchor="middle"
          fill={colors.text}
          fontSize={10.5}
          fontFamily="monospace"
          fontWeight={isHotspot ? 700 : 600}
        >
          {Math.round(payload.tempC)}°C
        </text>
      </g>
    );
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-emerald-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5" />
              {t.gpuOps.monitorKicker}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-300">
              {gpus.length} Sovereign Accelerators
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-cyan-300">
              {(clusterTotals.totalInferencesPerSec / 1000).toFixed(1)}k inf/s live
            </span>
            {blackOpsSurgeTicks > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono font-semibold text-red-400">
                  BlackOps Surge Active
                </span>
              </>
            )}
            {sweepBurstTicks > 0 && blackOpsSurgeTicks === 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono font-semibold text-amber-300">
                  Threat Sweep Burst Active
                </span>
              </>
            )}
          </div>
          <h2 className="text-base font-bold text-slate-100">
            {t.gpuOps.monitorHeading}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleTriggerBlackOpsSurge}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-red-950/60 hover:bg-red-900/70 text-red-300 border border-red-800/80 rounded-lg transition-colors whitespace-nowrap"
          >
            <Flame className="w-3.5 h-3.5" />
            <span>{blackOpsSurgeTicks > 0 ? 'BlackOps Surge Live...' : t.gpuOps.simulateBlackOpsSurge}</span>
          </button>

          <button
            type="button"
            onClick={handleTriggerThreatSweep}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-amber-950/50 hover:bg-amber-900/60 text-amber-300 border border-amber-800/80 rounded-lg transition-colors whitespace-nowrap"
          >
            <Radar className="w-3.5 h-3.5" />
            <span>{sweepBurstTicks > 0 ? 'Sweep Running...' : t.gpuOps.triggerThreatSweep}</span>
          </button>

          <button
            type="button"
            onClick={handleToggleLiquidCooling}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${
              liquidCoolingBoost
                ? 'bg-cyan-950/70 border-cyan-700 text-cyan-200'
                : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Wind className="w-3.5 h-3.5" />
            <span>{liquidCoolingBoost ? t.gpuOps.coolingBoostOn : t.gpuOps.coolingBoostOff}</span>
          </button>

          <button
            type="button"
            onClick={() => setIsLive((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
              isLive
                ? 'bg-emerald-950/50 border-emerald-800 text-emerald-300'
                : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
            }`}
          >
            {isLive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isLive ? t.gpuOps.liveStream : t.gpuOps.paused}</span>
          </button>
        </div>
      </div>

      {/* Real-Time Overheating / Thermal Threshold Alert Banner */}
      {(clusterTotals.overheatingGpus.length > 0 || clusterTotals.warningGpus.length > 0) && (
        <div
          className={`p-3.5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
            clusterTotals.overheatingGpus.length > 0
              ? 'bg-red-950/35 border-red-700/80'
              : 'bg-amber-950/30 border-amber-700/80'
          }`}
        >
          <div className="flex items-start sm:items-center gap-2.5 text-xs">
            {clusterTotals.overheatingGpus.length > 0 ? (
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5 sm:mt-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
            )}
            <div className="space-y-0.5">
              <div className="font-bold text-slate-100">
                {clusterTotals.overheatingGpus.length > 0
                  ? `CRITICAL OVERHEAT ALERT: ${clusterTotals.overheatingGpus
                      .map((g) => `${g.slot} (${g.tempC}°C)`)
                      .join(', ')} exceeded ${TEMP_OVERHEAT_THRESHOLD_C}°C throttle ceiling`
                  : `THERMAL WARNING: ${clusterTotals.warningGpus
                      .map((g) => `${g.slot} (${g.tempC}°C)`)
                      .join(', ')} crossed ${TEMP_WARNING_THRESHOLD_C}°C advisory threshold`}
              </div>
              <div className="text-[11px] font-mono text-slate-300">
                Engage direct-to-chip liquid cooling boost + 88% TDP cap to preserve autonomous SOAR inference SLA without thermal clock throttling.
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={handleToggleLiquidCooling}
            className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-400 hover:bg-cyan-300 text-slate-950 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Wind className="w-3.5 h-3.5" />
            <span>{liquidCoolingBoost ? 'Cooling Active' : 'Engage Liquid Cooling Boost'}</span>
          </button>
        </div>
      )}

      {/* Top Cluster Summary KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
        <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400">
            Behavioral Model Load
          </div>
          <div className="text-2xl font-bold text-cyan-300">
            {clusterTotals.avgBehavioralPct}%{' '}
            <span className="text-xs font-normal text-slate-400">
              · {clusterTotals.liveBehavioralLatencyMs.toFixed(2)} ms
            </span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            Kill-chain Z-score &amp; flow inference
          </div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400">
            Automated Threat Sweep
          </div>
          <div className="text-2xl font-bold text-indigo-300">
            {clusterTotals.avgSweepingPct}%{' '}
            <span className="text-xs font-normal text-slate-400">
              · {clusterTotals.liveSweepingLatencyMs.toFixed(2)} ms
            </span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            YARA, eBPF graph &amp; KEV correlation
          </div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400 flex items-center gap-1">
            <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
            <span>Aggregate VRAM Used</span>
          </div>
          <div className="text-xl font-bold text-slate-100">
            {clusterTotals.totalVramUsedGb.toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">
              / {clusterTotals.totalVramCapGb} GB
            </span>
          </div>
          <div className="text-[10.5px] text-emerald-400">{clusterTotals.vramPct}% HBM3 / GDDR6</div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-3.5 space-y-1">
          <div className="text-[11px] font-sans font-medium text-slate-400 flex items-center gap-1">
            <Thermometer className="w-3.5 h-3.5 text-amber-400" />
            <span>Peak GPU Thermal</span>
          </div>
          <div
            className={`text-xl font-bold ${
              clusterTotals.maxTempC >= TEMP_OVERHEAT_THRESHOLD_C
                ? 'text-red-400'
                : clusterTotals.maxTempC >= TEMP_WARNING_THRESHOLD_C
                ? 'text-amber-300'
                : 'text-emerald-400'
            }`}
          >
            {clusterTotals.maxTempC}°C{' '}
            <span className="text-xs font-normal text-slate-400">
              · {clusterTotals.totalPowerW} W
            </span>
          </div>
          <div className="text-[10.5px] text-slate-500">
            {getThermalLabel(clusterTotals.maxTempC).text} · Limit {TEMP_OVERHEAT_THRESHOLD_C}°C
          </div>
        </div>
      </div>

      {/* Model Inference Latency Trend Line (ms) vs Incoming Telemetry Stream Spikes */}
      <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 text-xs">
          <div className="space-y-0.5">
            <div className="font-semibold text-slate-100 flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>{t.gpuOps.latencyChartTitle}</span>
            </div>
            <div className="text-[11px] font-mono tabular-nums text-slate-400">
              Live Behavioral:{' '}
              <strong className="text-cyan-300">
                {clusterTotals.liveBehavioralLatencyMs.toFixed(2)} ms
              </strong>{' '}
              · Live Sweep Agent:{' '}
              <strong className="text-violet-300">
                {clusterTotals.liveSweepingLatencyMs.toFixed(2)} ms
              </strong>{' '}
              · Stream Burst:{' '}
              <strong className="text-slate-200">{clusterTotals.liveStreamSpikeCount} evt/tick</strong>{' '}
              · SLA:{' '}
              <strong
                className={
                  clusterTotals.liveSweepingLatencyMs <= LATENCY_SLA_MS &&
                  clusterTotals.liveBehavioralLatencyMs <= LATENCY_SLA_MS
                    ? 'text-emerald-400'
                    : 'text-amber-400'
                }
              >
                {clusterTotals.liveSweepingLatencyMs <= LATENCY_SLA_MS &&
                clusterTotals.liveBehavioralLatencyMs <= LATENCY_SLA_MS
                  ? `NOMINAL (<= ${LATENCY_SLA_MS.toFixed(1)} ms)`
                  : `SPIKE (> ${LATENCY_SLA_MS.toFixed(1)} ms)`}
              </strong>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 font-mono text-[10.5px] text-slate-400 shrink-0">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-0.5 bg-cyan-400" />
              Behavioral Model (ms)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-0.5 bg-violet-400" />
              Threat Sweep Agent (ms)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2 rounded-sm bg-slate-700" />
              Telemetry Spikes
            </span>
            <span className="text-red-400">SLA {LATENCY_SLA_MS.toFixed(1)} ms</span>
          </div>
        </div>

        <div className="h-44 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart data={history} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis
                dataKey="label"
                tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                axisLine={{ stroke: '#1e293b' }}
                tickLine={false}
                interval={3}
              />
              <YAxis
                yAxisId="latency"
                domain={[0, Math.max(7, Math.ceil(clusterTotals.peakSweepingLatencyMs + 1))]}
                tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                yAxisId="spikes"
                orientation="right"
                domain={[0, 40]}
                tick={{ fill: '#475569', fontSize: 10, fontFamily: 'monospace' }}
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
                  if (name === 'behavioralLatencyMs') {
                    return [`${value} ms`, 'Predictive Behavioral Model'];
                  }
                  if (name === 'sweepingLatencyMs') {
                    return [`${value} ms`, 'Automated Threat Sweeping Agent'];
                  }
                  if (name === 'telemetrySpikeCount') {
                    return [`${value} events`, 'Incoming Telemetry Stream Spike'];
                  }
                  return [String(value ?? ''), String(name ?? '')];
                }}
              />
              <ReferenceLine
                yAxisId="latency"
                y={LATENCY_SLA_MS}
                stroke="#ef4444"
                strokeDasharray="4 4"
                strokeOpacity={0.85}
              />
              <Bar
                yAxisId="spikes"
                dataKey="telemetrySpikeCount"
                fill="#334155"
                fillOpacity={0.65}
                barSize={10}
                radius={[2, 2, 0, 0]}
                isAnimationActive={false}
              />
              <Line
                yAxisId="latency"
                type="monotone"
                dataKey="behavioralLatencyMs"
                stroke="#22d3ee"
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
              <Line
                yAxisId="latency"
                type="monotone"
                dataKey="sweepingLatencyMs"
                stroke="#a78bfa"
                strokeWidth={2}
                dot={false}
                isAnimationActive={false}
              />
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Dual Real-Time Charts: AI Inference Load Distribution + Thermal Load History */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Real-Time AI Inference Load Stacked Area Chart */}
        <div className="xl:col-span-6 bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="font-semibold text-slate-200 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              <span>{t.gpuOps.loadChartTitle}</span>
            </div>
            <div className="flex items-center gap-3 font-mono text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-sm bg-cyan-400" />
                Behavioral
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2 rounded-sm bg-indigo-400" />
                Threat Sweep
              </span>
            </div>
          </div>

          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 6, right: 6, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="gpuBehavFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.05} />
                  </linearGradient>
                  <linearGradient id="gpuSweepFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#818cf8" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#818cf8" stopOpacity={0.05} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                  interval={4}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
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
                    if (name === 'behavioralPct') return [`${value}%`, 'Predictive Behavioral Model'];
                    if (name === 'sweepingPct') return [`${value}%`, 'Automated Threat Sweeping'];
                    return [String(value ?? ''), String(name ?? '')];
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="behavioralPct"
                  stackId="1"
                  stroke="#22d3ee"
                  strokeWidth={1.75}
                  fill="url(#gpuBehavFill)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="sweepingPct"
                  stackId="1"
                  stroke="#818cf8"
                  strokeWidth={1.75}
                  fill="url(#gpuSweepFill)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right: Real-Time Thermal Load History Line Chart with Threshold Alerts */}
        <div className="xl:col-span-6 bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="font-semibold text-slate-200 flex items-center gap-1.5">
              <Thermometer className="w-3.5 h-3.5 text-amber-400" />
              <span>{t.gpuOps.thermalHistoryTitle}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2.5 font-mono text-[10.5px] text-slate-400">
              <span className="flex items-center gap-1">
                <span className="w-2 h-0.5 bg-cyan-400" />
                GPU-0
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-0.5 bg-rose-400" />
                GPU-1
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-0.5 bg-amber-300" />
                GPU-2
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-0.5 bg-emerald-400" />
                GPU-3
              </span>
              <span className="text-amber-400">Warn {TEMP_WARNING_THRESHOLD_C}°C</span>
              <span className="text-red-400 font-semibold">Max {TEMP_OVERHEAT_THRESHOLD_C}°C</span>
            </div>
          </div>

          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={history} margin={{ top: 6, right: 8, left: -24, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={{ stroke: '#1e293b' }}
                  tickLine={false}
                  interval={4}
                />
                <YAxis
                  domain={[40, 92]}
                  tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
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
                    const labels: Record<string, string> = {
                      gpu0TempC: 'GPU-0 (H100 Behavioral)',
                      gpu1TempC: 'GPU-1 (H100 Threat Sweep)',
                      gpu2TempC: 'GPU-2 (L40S Edge DPI)',
                      gpu3TempC: 'GPU-3 (L40S Sandbox)',
                    };
                    const key = String(name ?? '');
                    return [`${value}°C`, labels[key] || key];
                  }}
                />
                <ReferenceLine
                  y={TEMP_WARNING_THRESHOLD_C}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  strokeOpacity={0.85}
                />
                <ReferenceLine
                  y={TEMP_OVERHEAT_THRESHOLD_C}
                  stroke="#ef4444"
                  strokeWidth={1.5}
                  strokeDasharray="2 2"
                  strokeOpacity={0.95}
                />
                <Line
                  type="monotone"
                  dataKey="gpu0TempC"
                  stroke="#22d3ee"
                  strokeWidth={1.8}
                  dot={false}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="gpu1TempC"
                  stroke="#fb7185"
                  strokeWidth={2}
                  dot={false}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="gpu2TempC"
                  stroke="#fcd34d"
                  strokeWidth={1.5}
                  dot={false}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="gpu3TempC"
                  stroke="#34d399"
                  strokeWidth={1.5}
                  dot={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recharts Thermal Distribution Heatmap — Localized GPU Core Hotspot Matrix */}
      <div className="bg-slate-950/85 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-xs">
          <div className="space-y-0.5">
            <div className="font-semibold text-slate-100 flex items-center gap-1.5">
              <Grid className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>{t.gpuOps.thermalHeatmapTitle}</span>
            </div>
            <div className="text-[11px] font-mono tabular-nums text-slate-400">
              Peak Core:{' '}
              <strong
                className={
                  hottestCell && hottestCell.tempC >= TEMP_OVERHEAT_THRESHOLD_C
                    ? 'text-red-400'
                    : hottestCell && hottestCell.tempC >= TEMP_WARNING_THRESHOLD_C
                    ? 'text-amber-300'
                    : 'text-cyan-300'
                }
              >
                {hottestCell
                  ? `${hottestCell.gpuSlot} · ${hottestCell.zoneLabel} @ ${hottestCell.tempC.toFixed(1)}°C (${
                      hottestCell.deltaVsNodeMean >= 0 ? '+' : ''
                    }${hottestCell.deltaVsNodeMean.toFixed(1)}°C vs node mean)`
                  : 'Nominal'}
              </strong>{' '}
              · Active Hotspots (&ge;{TEMP_OVERHEAT_THRESHOLD_C}°C):{' '}
              <strong className={hotspotCount > 0 ? 'text-red-400' : 'text-emerald-400'}>
                {hotspotCount} core zone{hotspotCount === 1 ? '' : 's'}
              </strong>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 font-mono text-[10.5px] text-slate-400 shrink-0">
            <span className="flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm bg-teal-700" />
              &lt;60°C
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm bg-sky-700" />
              60–69°C
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm bg-yellow-700" />
              70–74°C
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm bg-orange-700" />
              75–81°C
            </span>
            <span className="flex items-center gap-1 text-red-300 font-semibold">
              <span className="w-2.5 h-2.5 rounded-sm bg-red-700 border border-red-300" />
              &ge;82°C Hotspot
            </span>
          </div>
        </div>

        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <ScatterChart margin={{ top: 14, right: 24, bottom: 8, left: 26 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis
                type="number"
                dataKey="xIndex"
                domain={[-0.6, 7.6]}
                ticks={[0, 1, 2, 3, 4, 5, 6, 7]}
                tickFormatter={(val: number) => CORE_ZONES[val]?.label ?? ''}
                tick={{ fill: '#94a3b8', fontSize: 10.5, fontFamily: 'monospace' }}
                axisLine={{ stroke: '#1e293b' }}
                tickLine={false}
              />
              <YAxis
                type="number"
                dataKey="yIndex"
                domain={[-0.6, 3.6]}
                ticks={[0, 1, 2, 3]}
                reversed
                tickFormatter={(val: number) => {
                  const gpu = gpus[val];
                  return gpu ? `${gpu.slot} (${gpu.model.includes('H100') ? 'H100' : 'L40S'})` : '';
                }}
                tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'monospace' }}
                axisLine={{ stroke: '#1e293b' }}
                tickLine={false}
                width={94}
              />
              <ZAxis type="number" dataKey="tempC" range={[400, 400]} />
              <Tooltip
                cursor={{ strokeDasharray: '3 3', stroke: '#475569' }}
                content={({ active, payload }) => {
                  if (!active || !payload || payload.length === 0) return null;
                  const cell = payload[0]?.payload as ThermalHeatmapCell | undefined;
                  if (!cell) return null;
                  return (
                    <div className="bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-[11px] font-mono shadow-lg space-y-1">
                      <div className="font-bold text-slate-100">
                        {cell.gpuSlot} ({cell.gpuModel}) · {cell.zoneLabel}
                      </div>
                      <div className="text-slate-400">{cell.zoneFullName}</div>
                      <div className="flex items-center justify-between gap-4 pt-1 border-t border-slate-800">
                        <span className="text-slate-400">Core Temp:</span>
                        <span
                          className={`font-bold ${
                            cell.status === 'HOTSPOT'
                              ? 'text-red-400'
                              : cell.status === 'WARNING'
                              ? 'text-amber-300'
                              : 'text-cyan-300'
                          }`}
                        >
                          {cell.tempC.toFixed(1)}°C ({cell.status})
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-slate-400">Delta vs Node:</span>
                        <span className="text-slate-200">
                          {cell.deltaVsNodeMean >= 0 ? '+' : ''}
                          {cell.deltaVsNodeMean.toFixed(1)}°C
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500">{cell.datacenter}</div>
                    </div>
                  );
                }}
              />
              <Scatter
                data={heatmapCells}
                shape={renderHeatmapTile}
                isAnimationActive={false}
              />
            </ScatterChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Live Thermal Threshold Event Stream */}
      <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 space-y-2">
        <div className="flex items-center justify-between text-[11px] font-mono">
          <span className="font-semibold text-slate-300 uppercase tracking-wider">
            {t.gpuOps.thermalLogTitle}
          </span>
          <span className="text-slate-500 tabular-nums">
            Warn &ge; {TEMP_WARNING_THRESHOLD_C}°C · Overheat &ge; {TEMP_OVERHEAT_THRESHOLD_C}°C
          </span>
        </div>
        <div className="space-y-1.5 font-mono text-[11px]">
          {thermalEvents.map((evt) => (
            <div
              key={evt.id}
              className="flex flex-wrap items-center justify-between gap-2 py-1 border-t border-slate-800/60 first:border-t-0 first:pt-0"
            >
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-slate-500 tabular-nums shrink-0">{evt.timestamp}</span>
                <span
                  className={`font-bold shrink-0 ${
                    evt.severity === 'OVERHEAT'
                      ? 'text-red-400'
                      : evt.severity === 'WARNING'
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                  }`}
                >
                  {evt.severity}
                </span>
                <span className="text-slate-300 truncate">{evt.message}</span>
              </div>
              <span className="text-slate-400 tabular-nums shrink-0">
                {evt.gpuSlot} · {evt.tempC}°C
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Filter Controls + Per-GPU Telemetry Grid */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold text-slate-300">
            {t.gpuOps.perGpuTelemetryTitle}
          </div>
          <div className="inline-flex flex-wrap p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-[11px] font-mono">
            {(
              [
                { id: 'all', label: 'All GPUs (4)' },
                { id: 'behavioral', label: 'Behavioral Model' },
                { id: 'sweeping', label: 'Threat Sweeping' },
                { id: 'thermal', label: 'Sort by Temp' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setRoleFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap ${
                  roleFilter === opt.id
                    ? 'bg-slate-800 text-cyan-300 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {filteredGpus.map((gpu) => {
            const vramPct = Math.round((gpu.vramUsedGb / gpu.vramTotalGb) * 100);
            const thermal = getThermalLabel(gpu.tempC);
            const isSelected = gpu.id === selectedGpu.id;

            return (
              <button
                key={gpu.id}
                type="button"
                onClick={() => setSelectedGpuId(gpu.id)}
                className={`text-left bg-slate-950/80 border rounded-xl p-3.5 space-y-3 transition-colors ${
                  gpu.tempC >= TEMP_OVERHEAT_THRESHOLD_C
                    ? 'border-red-700/90 bg-red-950/20'
                    : isSelected
                    ? 'border-cyan-700/80 bg-slate-950'
                    : 'border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                    <span className="font-bold text-slate-100">
                      {gpu.slot} · {gpu.model}
                    </span>
                    <span className={`font-semibold ${thermal.cls}`}>{gpu.tempC}°C</span>
                  </div>
                  <div className="text-[11px] text-slate-400 truncate">
                    {gpu.roleLabel} · {gpu.datacenter}
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                    <span className="text-slate-400 font-sans">AI Inference Load</span>
                    <span className="text-slate-100 font-bold">{gpu.totalUtilPct}%</span>
                  </div>
                  <div className="h-2 w-full bg-slate-800 rounded-full overflow-hidden flex">
                    <div
                      className="h-full bg-cyan-400 transition-all duration-300"
                      style={{ width: `${gpu.behavioralLoadPct}%` }}
                      title={`Behavioral Model: ${gpu.behavioralLoadPct}%`}
                    />
                    <div
                      className="h-full bg-indigo-400 transition-all duration-300"
                      style={{ width: `${gpu.sweepingLoadPct}%` }}
                      title={`Automated Threat Sweeping: ${gpu.sweepingLoadPct}%`}
                    />
                  </div>
                  <div className="flex items-center justify-between text-[10px] font-mono tabular-nums text-slate-500">
                    <span className="text-cyan-400/90">Behav {gpu.behavioralLoadPct}%</span>
                    <span className="text-indigo-300/90">Sweep {gpu.sweepingLoadPct}%</span>
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                    <span className="text-slate-400 font-sans">VRAM Usage</span>
                    <span className="text-slate-200">
                      {gpu.vramUsedGb.toFixed(1)} / {gpu.vramTotalGb} GB ({vramPct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className={`h-full transition-all duration-300 ${
                        vramPct >= 88
                          ? 'bg-red-400'
                          : vramPct >= 75
                          ? 'bg-amber-400'
                          : 'bg-emerald-400'
                      }`}
                      style={{ width: `${vramPct}%` }}
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-[10.5px] font-mono tabular-nums text-slate-400">
                  <span className="flex items-center gap-1 text-slate-300">
                    <Zap className="w-3 h-3 text-cyan-400" />
                    {(gpu.inferencesPerSec / 1000).toFixed(1)}k inf/s
                  </span>
                  <span className={thermal.cls}>{thermal.text}</span>
                  <span>
                    {gpu.powerWatts}W/{gpu.tdpWatts}W
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Selected GPU Inspector Strip */}
        <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs font-mono">
          <div className="flex flex-wrap items-center gap-2 text-slate-300">
            <span className="font-bold text-cyan-300">
              {selectedGpu.slot} Inspector ({selectedGpu.model})
            </span>
            <span className="text-slate-600" aria-hidden="true">
              ·
            </span>
            <span>Kernel: {selectedGpu.activeKernel}</span>
            <span className="text-slate-600" aria-hidden="true">
              ·
            </span>
            <span>{selectedGpu.migProfile}</span>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-[11px] tabular-nums shrink-0">
            <span className="text-slate-400">
              Weights:{' '}
              <strong className="text-slate-200">{selectedGpu.modelWeightsGb.toFixed(1)} GB</strong>
            </span>
            <span className="text-slate-400">
              Batch Cache:{' '}
              <strong className="text-cyan-300">
                {(selectedGpu.vramUsedGb - selectedGpu.modelWeightsGb).toFixed(1)} GB
              </strong>
            </span>
            <span className="flex items-center gap-1 text-emerald-400">
              {selectedGpu.eccErrors === 0 ? (
                <CheckCircle2 className="w-3.5 h-3.5" />
              ) : (
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              )}
              <span>ECC DBE: {selectedGpu.eccErrors}</span>
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
