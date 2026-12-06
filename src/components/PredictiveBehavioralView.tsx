import React, { useState } from 'react';
import { 
  Activity, 
  TrendingUp, 
  AlertTriangle, 
  Sparkles, 
  Layers, 
  Clock, 
  ShieldCheck, 
  Target,
  RefreshCw,
  Binary,
  Download,
  CheckCircle2,
  LineChart as LineChartIcon
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ReferenceLine,
} from 'recharts';
import { IncidentAnalysisResult, TelemetryEvent } from '../types/security';
import { NetworkStabilityTrend } from './NetworkStabilityTrend';
import { IncidentEvolutionTimeline, IncidentSeverityFilter } from './IncidentEvolutionTimeline';
import {
  RegionalThreatDistributionHeatmap,
  buildRegionalThreatMatrix,
  inferSourceRegionFromIp,
  inferKillChainPhaseIndex,
  HEATMAP_KILL_CHAIN_PHASES,
} from './RegionalThreatDistributionHeatmap';
import { useI18n } from '../i18n/translations';
import { formatNatoDtg, formatZuluIso, useZuluClock } from '../utils/zuluTime';
import { AutonomousAnomalyReplayPanel } from './AutonomousAnomalyReplayPanel';
import { PredictiveIncidentGeoHeatmapD3 } from './PredictiveIncidentGeoHeatmapD3';

interface PredictiveBehavioralViewProps {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  onTriggerReanalysis: () => void;
  isAnalyzing: boolean;
  onNavigateTab: (tab: any) => void;
}

const CORRELATION_TIME_SERIES = [
  { time: 'T-15m', incidentSeverity: 14, predictedProgression: 16, anomalyZScoreWeighted: 18, baselineCeiling: 35 },
  { time: 'T-12m', incidentSeverity: 22, predictedProgression: 25, anomalyZScoreWeighted: 24, baselineCeiling: 35 },
  { time: 'T-9m', incidentSeverity: 32, predictedProgression: 42, anomalyZScoreWeighted: 36, baselineCeiling: 35 },
  { time: 'T-6m', incidentSeverity: 58, predictedProgression: 62, anomalyZScoreWeighted: 64, baselineCeiling: 35 },
  { time: 'T-3m', incidentSeverity: 78, predictedProgression: 76, anomalyZScoreWeighted: 84, baselineCeiling: 35 },
  { time: 'NOW', incidentSeverity: 88, predictedProgression: 88, anomalyZScoreWeighted: 96, baselineCeiling: 35 },
  { time: '+3m (Proj)', incidentSeverity: 94, predictedProgression: 92, anomalyZScoreWeighted: 98, baselineCeiling: 35 },
  { time: '+6m (Proj)', incidentSeverity: 98, predictedProgression: 96, anomalyZScoreWeighted: 100, baselineCeiling: 35 },
];

export const PredictiveBehavioralView: React.FC<PredictiveBehavioralViewProps> = ({
  latestAnalysis,
  telemetryEvents,
  onTriggerReanalysis,
  isAnalyzing,
  onNavigateTab,
}) => {
  const { t } = useI18n();
  const zuluClock = useZuluClock();
  const [incidentSeverityFilter, setIncidentSeverityFilter] = useState<IncidentSeverityFilter>('ALL');
  const [isExportingSnapshot, setIsExportingSnapshot] = useState(false);
  const [snapshotExportNotice, setSnapshotExportNotice] = useState<string | null>(null);
  const model = latestAnalysis?.predictiveBehaviorModel;

  const computeSha256Hex = async (payload: string): Promise<string> => {
    try {
      if (typeof window !== 'undefined' && window.crypto?.subtle) {
        const bytes = new TextEncoder().encode(payload);
        const hashBuffer = await window.crypto.subtle.digest('SHA-256', bytes);
        return Array.from(new Uint8Array(hashBuffer))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
    } catch {
      // Fallback below if Web Crypto is unavailable in restricted context
    }
    let h1 = 0xdeadbeef;
    let h2 = 0x41c6ce57;
    for (let i = 0; i < payload.length; i++) {
      const ch = payload.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    return `fallback-${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
  };

  const handleExportPredictiveSnapshot = async () => {
    setIsExportingSnapshot(true);
    try {
      const exportedAt = new Date().toISOString();
      const incidentId = latestAnalysis?.incidentId || 'LIVE-STREAM';
      const regionalMatrix = buildRegionalThreatMatrix(telemetryEvents, latestAnalysis, false);

      const correlatedTelemetry = telemetryEvents.map((ev, idx) => {
        const regionId = inferSourceRegionFromIp(ev.srcIp, ev.device);
        const phaseIndex = inferKillChainPhaseIndex(
          `${ev.mitreTactic || ''} ${ev.mitreTechnique || ''} ${ev.message}`,
          ev.severity === 'critical' ? regionalMatrix.currentPhaseIndex : idx % 4
        );
        return {
          ...ev,
          inferredSourceRegion: regionId,
          mappedKillChainPhaseIndex: phaseIndex,
          mappedKillChainPhase: HEATMAP_KILL_CHAIN_PHASES[phaseIndex].label,
        };
      });

      const anomalies = model?.behavioralAnomalies ?? [];
      const maxZScore = anomalies.length > 0 ? Math.max(...anomalies.map((a) => a.zScore)) : 4.82;
      const highCriticalCount = telemetryEvents.filter(
        (e) => e.severity === 'critical' || e.severity === 'high'
      ).length;

      const snapshotCore = {
        snapshotMeta: {
          schemaVersion: '2.0.0',
          artifactType: 'PREDICTIVE_BEHAVIORAL_TRAINING_SNAPSHOT',
          snapshotId: `SNAP-PRED-${incidentId}-${exportedAt.replace(/[:.]/g, '-')}`,
          incidentId,
          exportedAtUtc: exportedAt,
          exportedAtZulu: formatZuluIso(exportedAt),
          natoDtg: formatNatoDtg(exportedAt),
          activeSeverityFilter: incidentSeverityFilter,
          verificationPurpose: 'Offline Behavioral ML Model Training & Drift Verification',
        },
        behavioralAnalysisModelState: {
          currentKillChainPhase: model?.currentKillChainPhase ?? 'Phase 5: Command & Control Establishment',
          projectedNextPhase: model?.projectedNextPhase ?? 'Phase 6: Encrypted Exfiltration via Port 443',
          likelihoodOfProgressionPct: model?.likelihoodOfProgression ?? 88.4,
          timeToProgressionWindow: model?.timeToProgressionWindow ?? '< 3m 45s',
          exfiltrationRisk: model?.exfiltrationRisk ?? 'HIGH',
          predictedTargetAssets: model?.predictedTargetAssets ?? [],
          behavioralAnomalies: anomalies,
          c2BeaconingFft: {
            dominantFrequencyHz: 0.017,
            estimatedPeriodSeconds: 58.4,
            jitterTolerancePct: 14,
            nonRandomPulseConfidencePct: 94.2,
          },
          temporalCorrelationSeries: CORRELATION_TIME_SERIES,
        },
        incidentAnalysisContext: latestAnalysis
          ? {
              incidentId: latestAnalysis.incidentId,
              threatClassification: latestAnalysis.threatClassification,
              severity: latestAnalysis.severity,
              confidenceScore: latestAnalysis.confidenceScore,
              mitreAttacks: latestAnalysis.mitreAttacks,
              executiveSummary: latestAnalysis.executiveSummary,
              aiAgentRationale: latestAnalysis.aiAgentRationale,
              automatedRemediations: latestAnalysis.automatedRemediations,
            }
          : null,
        regionalThreatDistribution: {
          activeKillChainPhase: HEATMAP_KILL_CHAIN_PHASES[regionalMatrix.currentPhaseIndex].label,
          projectedNextPhase: HEATMAP_KILL_CHAIN_PHASES[regionalMatrix.predictedPhaseIndex].label,
          regionalSummaries: regionalMatrix.regionalSummaries.map((s) => ({
            regionId: s.region.id,
            regionLabel: s.region.label,
            totalEvents: s.totalEvents,
            peakIntensity: s.peakIntensity,
            dominantKillChainPhase: s.dominantPhaseLabel,
            maxSeverity: s.maxSeverity,
            sourceIps: s.sourceIps,
          })),
          matrixCells: regionalMatrix.cells.filter((c) => c.count > 0),
        },
        correlatedTelemetry,
        offlineTrainingVerification: {
          totalTelemetrySamples: correlatedTelemetry.length,
          highCriticalSampleCount: highCriticalCount,
          highCriticalRatio:
            correlatedTelemetry.length > 0
              ? Number((highCriticalCount / correlatedTelemetry.length).toFixed(4))
              : 0,
          maxObservedEntityZScore: maxZScore,
          killChainClasses: HEATMAP_KILL_CHAIN_PHASES.map((p) => p.label),
          featureColumns: [
            'srcIp',
            'dstPort',
            'proto',
            'severity',
            'anomalyDelta',
            'inferredSourceRegion',
            'mappedKillChainPhaseIndex',
          ],
        },
      };

      const canonicalPayload = JSON.stringify(snapshotCore, null, 2);
      const sha256 = await computeSha256Hex(canonicalPayload);

      const finalArtifact = {
        ...snapshotCore,
        integrityAttestation: {
          algorithm: 'SHA-256',
          digest: sha256,
          verifiedAtUtc: exportedAt,
        },
      };

      const fileName = `aegiscore_predictive_snapshot_${incidentId.toLowerCase()}_${exportedAt.slice(0, 19).replace(/[:T]/g, '-')}.json`;
      const blob = new Blob([JSON.stringify(finalArtifact, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = fileName;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      setSnapshotExportNotice(
        `${t.predictiveOps.snapshotExportedPrefix}: ${fileName} (SHA-256: ${sha256.slice(0, 12)}…)`
      );
      setTimeout(() => setSnapshotExportNotice(null), 5000);
    } finally {
      setIsExportingSnapshot(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Activity className="w-5 h-5 text-cyan-400" />
            Predictive Behavioral Modeling &amp; Kill-Chain Forecasting
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Statistical Gaussian Z-score modeling, TLS jitter autocorrelation, and trajectory forecasting across fleet telemetry ·{' '}
            <span className="font-mono text-cyan-300 tabular-nums">
              {zuluClock.natoDtg} ({zuluClock.zuluTime})
            </span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 self-start sm:self-auto shrink-0">
          <button
            type="button"
            onClick={() => void handleExportPredictiveSnapshot()}
            disabled={isExportingSnapshot}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-slate-100 bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-cyan-500/60 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>
              {isExportingSnapshot
                ? t.predictiveOps.exportingSnapshot
                : t.predictiveOps.exportSnapshot}
            </span>
          </button>

          <button
            type="button"
            onClick={onTriggerReanalysis}
            disabled={isAnalyzing}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>
              {isAnalyzing ? t.predictiveOps.recalculating : t.predictiveOps.recalculateForecast}
            </span>
          </button>
        </div>
      </div>

      {snapshotExportNotice && (
        <div
          role="status"
          className="px-3.5 py-2.5 rounded-lg bg-emerald-950/50 border border-emerald-800/80 text-emerald-200 text-xs font-mono flex items-center gap-2"
        >
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span className="truncate">{snapshotExportNotice}</span>
        </div>
      )}

      {/* Main KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400">Progression Likelihood</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-red-400">
            {model?.likelihoodOfProgression ?? 88.4}%
          </div>
          <div className="text-[11px] text-slate-400 font-mono">Statistical probability of next phase</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400">Estimated Progression Window</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-400">
            {model?.timeToProgressionWindow ?? '< 3m 45s'}
          </div>
          <div className="text-[11px] text-slate-400 font-mono">Time until lateral egress breach</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400">Maximum Entity Z-Score</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-400">
            +4.82σ
          </div>
          <div className="text-[11px] text-slate-400 font-mono">Gaussian baseline standard deviation</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-[11px] font-medium text-slate-400">Data Exfiltration Risk</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-red-400">
            {model?.exfiltrationRisk ?? 'HIGH'}
          </div>
          <div className="text-[11px] text-slate-400 font-mono">Egress velocity model</div>
        </div>
      </div>

      {/* AUTONOMOUS ANOMALY REPLAY: Historical Incident Telemetry Re-Simulation & Instability Index Evolution */}
      <AutonomousAnomalyReplayPanel
        latestAnalysis={latestAnalysis}
        telemetryEvents={telemetryEvents}
      />

      {/* RECHARTS DATA VISUALIZATION PANEL: Incident Severity vs Threat Progression Over Time */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2">
              <LineChartIcon className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-slate-100">
                Temporal Severity & Projected Threat Progression Correlation
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Correlating real-time incident severity score against the AI Agent's forward kill-chain probability & Gaussian anomaly vector
            </p>
          </div>

          <div className="flex items-center gap-4 text-xs font-mono text-slate-400">
            <span>Projection Horizon: <strong className="text-amber-400">+6m Forward</strong></span>
            <span>Convergence: <strong className="text-emerald-400">94.6%</strong></span>
          </div>
        </div>

        {/* Recharts Chart Viewport */}
        <div className="w-full h-72 pt-2">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart
              data={CORRELATION_TIME_SERIES}
              margin={{ top: 10, right: 30, left: 0, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis 
                dataKey="time" 
                stroke="#64748b" 
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }} 
              />
              <YAxis 
                stroke="#64748b" 
                domain={[0, 100]} 
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }} 
                unit="%"
              />
              <Tooltip 
                contentStyle={{ 
                  backgroundColor: '#020617', 
                  borderColor: '#334155', 
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                  fontFamily: 'JetBrains Mono' 
                }}
                itemStyle={{ padding: '2px 0' }}
              />
              <Legend 
                wrapperStyle={{ 
                  paddingTop: '10px', 
                  fontSize: '11px', 
                  fontFamily: 'JetBrains Mono' 
                }} 
              />
              <ReferenceLine 
                y={35} 
                label={{ value: 'Normal Baseline Ceiling (35%)', fill: '#10b981', fontSize: 10, position: 'top' }} 
                stroke="#10b981" 
                strokeDasharray="4 4" 
              />
              <Line 
                type="monotone" 
                dataKey="incidentSeverity" 
                name="Incident Severity (0-100)" 
                stroke="#ef4444" 
                strokeWidth={2.5} 
                dot={{ r: 4, fill: '#ef4444' }} 
                activeDot={{ r: 6 }} 
              />
              <Line 
                type="monotone" 
                dataKey="predictedProgression" 
                name="Projected Progression Likelihood (%)" 
                stroke="#f59e0b" 
                strokeWidth={2} 
                strokeDasharray="4 2"
                dot={{ r: 3.5, fill: '#f59e0b' }} 
              />
              <Line 
                type="monotone" 
                dataKey="anomalyZScoreWeighted" 
                name="Gaussian Z-Score Anomaly (x20)" 
                stroke="#06b6d4" 
                strokeWidth={2} 
                dot={{ r: 3, fill: '#06b6d4' }} 
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* D3.js Geographic Predictive Incident Heatmap (Threat Intel Feeds Clustering) */}
      <PredictiveIncidentGeoHeatmapD3
        latestAnalysis={latestAnalysis}
        telemetryEvents={telemetryEvents}
        onNavigateTab={onNavigateTab}
      />

      {/* Regional Threat Distribution Heatmap (D3 Matrix + Color-Coded Geographic Origin Overlay) */}
      <RegionalThreatDistributionHeatmap
        latestAnalysis={latestAnalysis}
        telemetryEvents={telemetryEvents}
      />

      {/* Network Stability Moving Average Trend (Global Aggregate vs Individual Platforms) */}
      <NetworkStabilityTrend 
        telemetryEvents={telemetryEvents}
        title="Network Stability Trend & Kernel anomalyDelta Trajectory"
        description="Temporal moving average smoothing (SMA) and statistical variance tracking across telemetry events. Toggle between global aggregate or individual platform curves."
      />

      {/* Vertical Incident Evolution Timeline with Predicted Kill-Chain Phase Progress Bar & Severity Level Filter */}
      <IncidentEvolutionTimeline
        latestAnalysis={latestAnalysis}
        telemetryEvents={telemetryEvents}
        onNavigateTab={onNavigateTab}
        severityFilter={incidentSeverityFilter}
        onSeverityFilterChange={setIncidentSeverityFilter}
      />

      {/* Kill Chain Progression Step Tracker */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-400" />
            MITRE ATT&CK Kill-Chain Phase Progression & Forward Projection
          </h2>
          <span className="text-xs font-mono text-cyan-400">Markov Chain Prediction Engine</span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2.5 text-xs">
          {[
            { phase: '1. Reconnaissance', status: 'completed', desc: 'Port sweep detected on OpenBSD' },
            { phase: '2. Initial Access', status: 'completed', desc: 'Exploit attempted on DMZ port 443' },
            { phase: '3. Execution', status: 'completed', desc: 'memfd_create intercepted via eBPF' },
            { phase: '4. Credential Access', status: 'completed', desc: 'SSH & PAM key spray across bastions' },
            { phase: '5. Command & Control', status: 'active', desc: 'Jittered TLS beaconing active' },
            { phase: '6. Exfiltration', status: 'predicted', desc: 'Projected next phase (< 4m window)' },
            { phase: '7. Impact / Encrypt', status: 'prevented', desc: 'SOAR mitigation scheduled' },
          ].map((item, idx) => {
            const isCompleted = item.status === 'completed';
            const isActive = item.status === 'active';
            const isPredicted = item.status === 'predicted';

            return (
              <div
                key={idx}
                className={`p-3 rounded-lg border flex flex-col justify-between space-y-2 ${
                  isActive
                    ? 'bg-red-950/40 border-red-700/80 ring-1 ring-red-600/40'
                    : isPredicted
                      ? 'bg-amber-950/30 border-amber-800/60 border-dashed'
                      : isCompleted
                        ? 'bg-slate-950 border-slate-800'
                        : 'bg-slate-950/40 border-slate-900 opacity-60'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-[10px] font-mono text-slate-400">Step {idx + 1}</span>
                    <span className={`text-[9px] font-mono uppercase px-1.5 py-0.2 rounded ${
                      isActive
                        ? 'bg-red-900 text-red-200'
                        : isPredicted
                          ? 'bg-amber-900 text-amber-200'
                          : isCompleted
                            ? 'bg-slate-800 text-slate-300'
                            : 'bg-slate-900 text-slate-500'
                    }`}>
                      {item.status}
                    </span>
                  </div>
                  <div className={`font-semibold text-xs ${isActive ? 'text-red-300' : isPredicted ? 'text-amber-300' : 'text-slate-200'}`}>
                    {item.phase}
                  </div>
                </div>
                <div className="text-[11px] text-slate-400 leading-tight">
                  {item.desc}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Two Column Section: Left Entity Anomaly Deviations + Right C2 Beaconing Spectrum */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Entity Deviations Table */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Target className="w-4 h-4 text-red-400" />
                Observed Behavioral Deviations vs 30-Day Baselines
              </h3>
              <p className="text-xs text-slate-400">Statistical anomalies calculated by Aegis Predictive Agent</p>
            </div>
          </div>

          <div className="space-y-3">
            {(model?.behavioralAnomalies ?? [
              {
                entity: '198.51.100.187',
                baselineProfile: '0.2 conn/min (Historical: Never accessed DMZ)',
                observedDeviation: '142 syn/sec with TCP window size spoofing',
                zScore: 4.82,
                indicator: 'TCP SYN Flood & Ephemeral Port Sweep',
              },
              {
                entity: 'pid:49102 (/usr/bin/python3)',
                baselineProfile: 'Zero spawned outbound sockets during off-hours',
                observedDeviation: 'Established outbound TLS to rogue external endpoint',
                zScore: 3.91,
                indicator: 'Living-off-the-Land Binary Egress',
              },
              {
                entity: 'Host: fbsd-router-dummynet (ix1)',
                baselineProfile: 'Egress traffic average: 40-50 KB/min',
                observedDeviation: 'Sudden spike to 18.4 MB/min via raw socket',
                zScore: 3.65,
                indicator: 'Lateral Database Exfiltration Probe',
              },
            ]).map((anomaly, idx) => (
              <div key={idx} className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono font-bold text-cyan-300">{anomaly.entity}</span>
                  <span className="font-mono text-xs px-2 py-0.5 rounded bg-red-950 text-red-300 border border-red-800 tabular-nums">
                    Z-Score: +{anomaly.zScore}σ
                  </span>
                </div>

                <div className="text-xs text-slate-300 font-medium">
                  Indicator: {anomaly.indicator}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono text-slate-400 pt-1 border-t border-slate-900">
                  <div>
                    <span className="text-slate-500">Historical Baseline: </span>
                    <span className="text-slate-300">{anomaly.baselineProfile}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Observed Ingress: </span>
                    <span className="text-red-300">{anomaly.observedDeviation}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right: C2 Beaconing Spectrum & Target Asset Forecasting */}
        <div className="lg:col-span-5 space-y-5">
          {/* C2 Beaconing Spectrum Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <Binary className="w-3.5 h-3.5 text-cyan-400" />
                C2 Jitter & Beaconing Periodicity FFT
              </span>
              <span className="text-[11px] font-mono text-emerald-400">Non-Random Pulse: 94.2%</span>
            </div>

            <p className="text-xs text-slate-400 leading-relaxed">
              Fast Fourier Transform analysis of inter-packet arrival times identifies periodic pulses centered around <strong className="text-slate-200">58.4s ± 14% jitter</strong>, characteristic of Malleable C2 payloads.
            </p>

            {/* Visual Frequency Histogram Bars */}
            <div className="space-y-1.5 pt-1">
              <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                <span>0.005 Hz (200s)</span>
                <span>0.017 Hz (60s C2 Spike)</span>
                <span>0.1 Hz (10s)</span>
              </div>
              <div className="h-16 flex items-end gap-1.5 bg-slate-950 p-2 rounded-lg border border-slate-800">
                {[15, 20, 22, 18, 25, 30, 92, 85, 40, 24, 18, 14, 12, 10, 8, 12, 15, 10].map((h, i) => (
                  <div
                    key={i}
                    style={{ height: `${h}%` }}
                    className={`flex-1 rounded-t transition-all ${
                      i === 6 || i === 7 ? 'bg-red-500' : 'bg-cyan-900/60'
                    }`}
                    title={`Frequency Bin ${i}: Magnitude ${h}%`}
                  />
                ))}
              </div>
              <div className="text-[10px] text-center font-mono text-slate-500">
                Fourier Magnitude Distribution (Beaconing harmonic at 0.017 Hz)
              </div>
            </div>
          </div>

          {/* Predicted Next Target Assets */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-amber-400" />
              Predicted Next Target Assets & Proactive Quarantine
            </span>
            <div className="space-y-2">
              {(model?.predictedTargetAssets ?? [
                'db-core-cluster-01.internal (FreeBSD)',
                'gateway-edge-pf01 (OpenBSD)',
                'k8s-ingress-ebpf-02 (Linux)',
              ]).map((asset, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
                >
                  <span className="text-slate-200">{asset}</span>
                  <span className="text-[11px] text-amber-400">High Probability Target</span>
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={() => onNavigateTab('soar')}
              className="w-full py-2 text-xs font-medium text-cyan-300 bg-slate-800 hover:bg-slate-700/80 rounded-lg border border-slate-700 transition-colors"
            >
              Dispatch Preemptive SOAR Shield
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
