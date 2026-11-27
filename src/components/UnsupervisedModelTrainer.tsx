import React, { useState } from 'react';
import { 
  Binary, 
  Sparkles, 
  Play, 
  RotateCcw, 
  Layers, 
  Cpu, 
  Activity, 
  CheckCircle2, 
  SlidersHorizontal,
  Workflow,
  Radio,
  ArrowRight
} from 'lucide-react';
import { UnsupervisedTrainingState, UnsupervisedAlgorithm, TelemetryEvent } from '../types/security';

interface UnsupervisedModelTrainerProps {
  trainingState: UnsupervisedTrainingState;
  onTrainModel: (algorithm: UnsupervisedAlgorithm, contaminationRate: number, sigma: number) => Promise<void>;
  telemetryEvents: TelemetryEvent[];
  onTriggerSoarPlaybook: (scenario: string) => void;
}

export const UnsupervisedModelTrainer: React.FC<UnsupervisedModelTrainerProps> = ({
  trainingState,
  onTrainModel,
  telemetryEvents,
  onTriggerSoarPlaybook,
}) => {
  const [selectedAlgo, setSelectedAlgo] = useState<UnsupervisedAlgorithm>(trainingState.algorithm);
  const [contamination, setContamination] = useState<number>(trainingState.contaminationRate);
  const [thresholdSigma, setThresholdSigma] = useState<number>(trainingState.anomalyThresholdSigma);
  const [isTrainingLocal, setIsTrainingLocal] = useState<boolean>(false);
  const [trainingEpoch, setTrainingEpoch] = useState<number>(0);

  const handleStartTraining = async () => {
    setIsTrainingLocal(true);
    setTrainingEpoch(1);

    // Simulate multi-epoch convergence
    for (let e = 1; e <= 10; e++) {
      await new Promise(r => setTimeout(r, 180));
      setTrainingEpoch(e);
    }

    await onTrainModel(selectedAlgo, contamination, thresholdSigma);
    setIsTrainingLocal(false);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Binary className="w-5 h-5 text-cyan-400" />
            Unsupervised AI Baseline Modeling & Anomaly Detection Engine
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Continuous ingestion streams across BSD, Linux, commercial firewalls, EDR sensors, and SOAR event loops
          </p>
        </div>

        <button
          type="button"
          onClick={handleStartTraining}
          disabled={isTrainingLocal}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors disabled:opacity-50 whitespace-nowrap self-start sm:self-auto"
        >
          <Sparkles className="w-3.5 h-3.5" />
          {isTrainingLocal ? `Training Epoch ${trainingEpoch}/10...` : 'Train Baseline on Live Telemetry'}
        </button>
      </div>

      {/* Continuous Telemetry Ingestion Streams Matrix */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
            <h2 className="text-sm font-bold text-slate-100">
              Active Continuous Telemetry Streams (Kernel · Firewall · EDR · SOAR)
            </h2>
          </div>
          <span className="text-xs font-mono text-emerald-400">7 Ingestion Channels Active</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-cyan-400 font-bold">OpenBSD pflog0</span>
              <span className="text-[10px] text-emerald-400">Active</span>
            </div>
            <div className="text-[11px] text-slate-300">BPF raw packet stream + table counters</div>
            <div className="text-[10px] text-slate-500">14,200 pkts/sec ingested</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-cyan-400 font-bold">FreeBSD ipfw_log</span>
              <span className="text-[10px] text-emerald-400">Active</span>
            </div>
            <div className="text-[11px] text-slate-300">Dummynet queue delay + audit pipe</div>
            <div className="text-[10px] text-slate-500">8,900 pkts/sec ingested</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-cyan-400 font-bold">Linux eBPF XDP</span>
              <span className="text-[10px] text-emerald-400">Active</span>
            </div>
            <div className="text-[11px] text-slate-300">Kernel ring buffer + syscall hooks</div>
            <div className="text-[10px] text-slate-500">32,400 events/sec ingested</div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-indigo-400 font-bold">SOAR Feedback Loop</span>
              <span className="text-[10px] text-emerald-400">Closed Loop</span>
            </div>
            <div className="text-[11px] text-slate-300">Post-mitigation anomaly re-evaluation</div>
            <div className="text-[10px] text-slate-500">Autonomous convergence verified</div>
          </div>
        </div>
      </div>

      {/* Model Training Controls & Hyperparameters */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Algorithm & Training Config */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
              <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
              Unsupervised Algorithm & Hyperparameters
            </span>
            <span className="text-[11px] font-mono text-slate-400">v4.8-Model Engine</span>
          </div>

          {/* Algorithm selection */}
          <div className="space-y-2">
            <label className="text-xs font-medium text-slate-300 block">Anomaly Detection Technique:</label>
            <div className="space-y-2">
              {[
                {
                  id: 'Gaussian Mixture Model' as const,
                  title: 'Gaussian Mixture Model (GMM)',
                  desc: 'Fits multi-modal Gaussian probability distributions over inter-packet arrival times and protocol entropy.',
                },
                {
                  id: 'Isolation Forest' as const,
                  title: 'Isolation Forest (iForest)',
                  desc: 'Recursive tree partitioning to isolate sparse outliers and living-off-the-land stealthy anomalies.',
                },
                {
                  id: 'DBSCAN Density Clustering' as const,
                  title: 'DBSCAN Density Clustering',
                  desc: 'Groups dense clusters of legitimate network sessions; flags low-density outliers as potential intrusions.',
                },
              ].map((algo) => (
                <div
                  key={algo.id}
                  onClick={() => setSelectedAlgo(algo.id)}
                  className={`p-3 rounded-lg border cursor-pointer transition-all ${
                    selectedAlgo === algo.id
                      ? 'bg-slate-850 border-cyan-500/80 ring-1 ring-cyan-500/30'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="text-xs font-bold text-slate-100">{algo.title}</div>
                  <div className="text-[11px] text-slate-400 mt-1 leading-relaxed">{algo.desc}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Sliders for Contamination & Sigma */}
          <div className="space-y-3 pt-2 border-t border-slate-800">
            <div>
              <div className="flex items-center justify-between text-xs mb-1">
                <span className="text-slate-300">Contamination Rate (ν):</span>
                <span className="font-mono text-cyan-400 font-bold">{(contamination * 100).toFixed(0)}%</span>
              </div>
              <input
                type="range"
                min="0.01"
                max="0.15"
                step="0.01"
                value={contamination}
                onChange={(e) => setContamination(parseFloat(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
              <span className="text-[10px] text-slate-500 block">Assumed proportion of anomalies in baseline stream</span>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs mb-1">
                <span className="text-slate-300">Decision Threshold (σ):</span>
                <span className="font-mono text-cyan-400 font-bold">+{thresholdSigma.toFixed(1)}σ</span>
              </div>
              <input
                type="range"
                min="2.0"
                max="4.5"
                step="0.1"
                value={thresholdSigma}
                onChange={(e) => setThresholdSigma(parseFloat(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
              <span className="text-[10px] text-slate-500 block">Z-score cutoff for triggering automated SOAR response</span>
            </div>
          </div>

          <div className="pt-2">
            <button
              type="button"
              onClick={handleStartTraining}
              disabled={isTrainingLocal}
              className="w-full py-2 px-3 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors disabled:opacity-50"
            >
              {isTrainingLocal ? 'Fitting Model to Continuous Stream...' : 'Fit Model to Telemetry Stream'}
            </button>
          </div>
        </div>

        {/* Right: Trained Feature Baselines Matrix */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                Learned Statistical Baselines & Anomaly Thresholds
              </h3>
              <p className="text-xs text-slate-400">Calculated over {trainingState.samplesProcessed.toLocaleString()} telemetry vectors</p>
            </div>
            <span className="text-xs font-mono text-emerald-400">
              Silhouette: {trainingState.clusteringScoreSilhouette}
            </span>
          </div>

          {/* Feature Baseline Cards */}
          <div className="space-y-3 font-mono text-xs">
            {trainingState.featureBaselines.map((feat, idx) => {
              const isExceeded = feat.currentObserved > feat.upperThreshold;
              const deviationRatio = (feat.currentObserved / feat.upperThreshold) * 100;

              return (
                <div key={idx} className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-200">{feat.featureName}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      isExceeded
                        ? 'bg-red-950 text-red-300 border border-red-800'
                        : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                    }`}>
                      {isExceeded ? 'ANOMALOUS SPIKE' : 'WITHIN BASELINE'}
                    </span>
                  </div>

                  <div className="grid grid-cols-4 gap-2 text-[11px] text-slate-400 pt-1 border-t border-slate-900">
                    <div>
                      <span className="text-slate-500 block text-[10px]">Normal Mean (μ)</span>
                      <span className="text-slate-200 tabular-nums">{feat.mean} {feat.unit}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px]">Std Dev (σ)</span>
                      <span className="text-slate-200 tabular-nums">±{feat.stdDev}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px]">Cutoff (+3σ)</span>
                      <span className="text-cyan-400 tabular-nums">{feat.upperThreshold}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px]">Observed</span>
                      <span className={`tabular-nums font-bold ${isExceeded ? 'text-red-400' : 'text-emerald-400'}`}>
                        {feat.currentObserved} {feat.unit}
                      </span>
                    </div>
                  </div>

                  {/* Visual gauge */}
                  <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden mt-1">
                    <div
                      className={`h-full ${isExceeded ? 'bg-red-500' : 'bg-cyan-500'}`}
                      style={{ width: `${Math.min(100, deviationRatio)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="pt-2 flex items-center justify-between text-xs text-slate-400 border-t border-slate-800">
            <span>Last converged: <strong className="text-slate-200 font-mono">{trainingState.lastTrainedTimestamp}</strong></span>
            <button
              type="button"
              onClick={() => onTriggerSoarPlaybook('scenario-c2-lateral')}
              className="text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1"
            >
              Dispatch SOAR Inoculation for Outliers <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
