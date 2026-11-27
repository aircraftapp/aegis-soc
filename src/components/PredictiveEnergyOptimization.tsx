import React, { useMemo, useState } from 'react';
import {
  Sparkles,
  Zap,
  Thermometer,
  ArrowRightLeft,
  CheckCircle2,
  Cloud,
  RotateCcw,
  Wind,
} from 'lucide-react';
import { GreenDataCenterAsset } from '../data/knowledgeAndEnterpriseData';
import { useFirebase } from '../context/FirebaseContext';
import { useI18n } from '../i18n/translations';

interface PredictiveEnergyOptimizationProps {
  assets: GreenDataCenterAsset[];
  carbonAwareEnabled: boolean;
  onToggleCarbonAware: (next: boolean) => void;
}

interface GridForecastSlot {
  window: string;
  frankfurtG: number;
  parisG: number;
  stockholmG: number;
  regime: 'Low-Carbon Window' | 'Moderate Mix' | 'Fossil Peak';
}

interface OptimizationAction {
  id: string;
  category: 'Workload Shifting' | 'Liquid Cooling Tuning' | 'Kernel Offload';
  title: string;
  targetAsset: string;
  forecastTrigger: string;
  actionDetail: string;
  estimatedCarbonSavedKgDay: number;
  estimatedKwhSavedDay: number;
  pueDelta: number;
  riskImpact: string;
}

const GRID_FORECAST_24H: GridForecastSlot[] = [
  { window: '00–04 UTC', frankfurtG: 88, parisG: 42, stockholmG: 28, regime: 'Low-Carbon Window' },
  { window: '04–08 UTC', frankfurtG: 118, parisG: 49, stockholmG: 31, regime: 'Moderate Mix' },
  { window: '08–12 UTC', frankfurtG: 146, parisG: 54, stockholmG: 35, regime: 'Moderate Mix' },
  { window: '12–16 UTC', frankfurtG: 102, parisG: 44, stockholmG: 29, regime: 'Low-Carbon Window' },
  { window: '16–20 UTC', frankfurtG: 194, parisG: 66, stockholmG: 39, regime: 'Fossil Peak' },
  { window: '20–24 UTC', frankfurtG: 132, parisG: 51, stockholmG: 32, regime: 'Moderate Mix' },
];

const OPTIMIZATION_ACTIONS: OptimizationAction[] = [
  {
    id: 'opt-shift-yara-sto',
    category: 'Workload Shifting',
    title: 'Shift Deferrable YARA & ML Retraining to Stockholm Hydro Window',
    targetAsset: 'dc-fra-spine-01 → dc-sto-k8s-03',
    forecastTrigger: 'Frankfurt 16–20 UTC grid peak forecasted at 194 gCO₂eq/kWh vs. Stockholm 39 gCO₂eq/kWh',
    actionDetail:
      'Migrate non-latency-critical Isolation Forest model epochs and fleet YARA scans across PQC-encrypted VXLAN to Stockholm Hydro Hall C during peak coal/gas dispatch.',
    estimatedCarbonSavedKgDay: 38.4,
    estimatedKwhSavedDay: 112,
    pueDelta: -0.01,
    riskImpact: 'Zero SLA impact · Real-time inline eBPF protection remains local in Frankfurt.',
  },
  {
    id: 'opt-liquid-45c',
    category: 'Liquid Cooling Tuning',
    title: 'Raise Direct-to-Chip Supply Coolant from 42°C to 45°C',
    targetAsset: 'dc-fra-spine-01 & dc-sto-k8s-03',
    forecastTrigger: 'Ambient outdoor dry-bulb temperature forecasted ≤ 11°C over next 18 hours',
    actionDetail:
      'Increase warm-water supply loop setpoint by +3°C to eliminate mechanical chiller compressor cycling and boost waste-heat export efficiency (ERF +6%).',
    estimatedCarbonSavedKgDay: 24.6,
    estimatedKwhSavedDay: 185,
    pueDelta: -0.03,
    riskImpact: 'CPU/NIC junction margins remain 18°C below ASHRAE W45 thermal ceiling.',
  },
  {
    id: 'opt-free-air-paris',
    category: 'Liquid Cooling Tuning',
    title: 'Engage Closed-Loop Dry Cooler Free-Air Economizer Bypass',
    targetAsset: 'dc-par-hsm-02 (Paris SecNumCloud Enclave)',
    forecastTrigger: 'Overnight 22–06 UTC ambient dew point permits 100% compressor-free heat rejection',
    actionDetail:
      'Route FIPS 140-3 HSM rack thermal rejection through closed-loop dry coolers, reducing evaporative water consumption (WUE) to 0.12 L/kWh.',
    estimatedCarbonSavedKgDay: 9.2,
    estimatedKwhSavedDay: 96,
    pueDelta: -0.02,
    riskImpact: 'Zero impact on HSM physical tamper envelope or PKCS#11 signing throughput.',
  },
  {
    id: 'opt-xdp-offload-peak',
    category: 'Kernel Offload',
    title: 'Enforce Aggressive NIC XDP Early-Drop Profile During Evening Peak',
    targetAsset: 'All Edge Perimeter & OT/ICS DMZ Gateways',
    forecastTrigger: 'Predicted 16–20 UTC European carbon intensity spike (>180 gCO₂eq/kWh)',
    actionDetail:
      'Push verified CISA KEV / Feodo C2 blocklists directly into NIC eBPF XDP ring buffers, dropping volumetric noise at 0.27 W/Gbps before waking host CPU cores.',
    estimatedCarbonSavedKgDay: 17.8,
    estimatedKwhSavedDay: 128,
    pueDelta: -0.01,
    riskImpact: 'Improves packet latency (-0.4ms) while lowering peak perimeter draw.',
  },
];

export const PredictiveEnergyOptimization: React.FC<PredictiveEnergyOptimizationProps> = ({
  assets,
  carbonAwareEnabled,
  onToggleCarbonAware,
}) => {
  const { user, saveSocConfig, socConfig } = useFirebase();
  const { lang } = useI18n();
  const [appliedIds, setAppliedIds] = useState<Record<string, boolean>>({
    'opt-shift-yara-sto': true,
    'opt-liquid-45c': true,
  });
  const [selectedWindow, setSelectedWindow] = useState<string>('16–20 UTC');
  const [cloudSavedNotice, setCloudSavedNotice] = useState<string | null>(null);

  const optimizationSummary = useMemo(() => {
    const active = OPTIMIZATION_ACTIONS.filter((a) => appliedIds[a.id]);
    const carbonSavedKgDay = active.reduce((sum, a) => sum + a.estimatedCarbonSavedKgDay, 0);
    const kwhSavedDay = active.reduce((sum, a) => sum + a.estimatedKwhSavedDay, 0);
    const totalPueDelta = active.reduce((sum, a) => sum + a.pueDelta, 0);
    const baselineDailyCarbon = assets.reduce((sum, a) => sum + a.dailyCarbonKg, 0) || 1;
    const reductionPct = Math.min(45, (carbonSavedKgDay / baselineDailyCarbon) * 100);
    return {
      activeCount: active.length,
      carbonSavedKgDay: Number(carbonSavedKgDay.toFixed(1)),
      kwhSavedDay,
      annualizedTonnesSaved: Number(((carbonSavedKgDay * 365) / 1000).toFixed(1)),
      totalPueDelta: Number(totalPueDelta.toFixed(2)),
      reductionPct: Number(reductionPct.toFixed(1)),
    };
  }, [appliedIds, assets]);

  const activeForecast =
    GRID_FORECAST_24H.find((s) => s.window === selectedWindow) || GRID_FORECAST_24H[4];

  const handleToggleAction = (id: string) => {
    setAppliedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleApplyAll = () => {
    const all: Record<string, boolean> = {};
    OPTIMIZATION_ACTIONS.forEach((a) => {
      all[a.id] = true;
    });
    setAppliedIds(all);
    if (!carbonAwareEnabled) onToggleCarbonAware(true);
  };

  const handleReset = () => {
    setAppliedIds({});
  };

  const handlePersistPolicy = async () => {
    if (!user) return;
    setCloudSavedNotice(null);
    await saveSocConfig({
      preferredLanguage: socConfig?.preferredLanguage || lang,
      carbonAwareEnabled: true,
      defaultCarbonTargetPct: socConfig?.defaultCarbonTargetPct || 35,
      autonomousSoarMode: socConfig?.autonomousSoarMode ?? true,
    });
    setCloudSavedNotice('Optimization policy synced to Firestore.');
    window.setTimeout(() => setCloudSavedNotice(null), 4000);
  };

  return (
    <section
      aria-label="Predictive Energy Optimization Panel"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-emerald-400 font-semibold">Predictive Grid Telemetry</span>
            <span aria-hidden="true">·</span>
            <span>24h Marginal Carbon Forecast (ENTSO-E / Regional CFE)</span>
          </div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Predictive Energy Optimization — Load Shifting &amp; Cooling Advisor</span>
          </h2>
          <p className="text-xs text-slate-400">
            Recommends concrete server-load shifting and warm-water cooling setpoint adjustments ahead of forecasted grid carbon spikes to minimize Scope 2 emissions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleApplyAll}
            className="px-3 py-1.5 text-xs font-mono font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Apply All ({OPTIMIZATION_ACTIONS.length})
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono text-slate-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
          {user && (
            <button
              type="button"
              onClick={handlePersistPolicy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono text-cyan-300 bg-cyan-950/60 hover:bg-cyan-950 border border-cyan-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Cloud className="w-3.5 h-3.5" />
              <span>Save to Firestore</span>
            </button>
          )}
        </div>
      </div>

      {cloudSavedNotice && (
        <div className="p-2.5 rounded-lg bg-emerald-950/40 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{cloudSavedNotice}</span>
        </div>
      )}

      {/* Savings Projection Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Wind className="w-3.5 h-3.5 text-emerald-400" />
            <span>Forecasted Carbon Saved</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-emerald-400">
            -{optimizationSummary.carbonSavedKgDay} <span className="text-xs font-normal text-slate-400">kg CO₂e/day</span>
          </div>
          <div className="text-[10px] text-slate-500">
            -{optimizationSummary.reductionPct}% daily Scope 2 ({optimizationSummary.annualizedTonnesSaved} tCO₂e/yr)
          </div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5 text-cyan-400" />
            <span>Daily Energy Avoided</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-slate-100">
            {optimizationSummary.kwhSavedDay.toLocaleString()} <span className="text-xs font-normal text-slate-400">kWh/day</span>
          </div>
          <div className="text-[10px] text-slate-500">
            {optimizationSummary.activeCount}/{OPTIMIZATION_ACTIONS.length} optimizations active
          </div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Thermometer className="w-3.5 h-3.5 text-sky-400" />
            <span>Projected Fleet PUE Delta</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-sky-300">
            {optimizationSummary.totalPueDelta === 0
              ? '0.00'
              : optimizationSummary.totalPueDelta.toFixed(2)}
          </div>
          <div className="text-[10px] text-slate-500">Direct-to-chip &amp; economizer gain</div>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <ArrowRightLeft className="w-3.5 h-3.5 text-amber-400" />
            <span>Peak Spread ({activeForecast.window})</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-amber-300">
            {activeForecast.frankfurtG - activeForecast.stockholmG}{' '}
            <span className="text-xs font-normal text-slate-400">g/kWh</span>
          </div>
          <div className="text-[10px] text-slate-500">
            FRA {activeForecast.frankfurtG} vs. STO {activeForecast.stockholmG} gCO₂eq/kWh
          </div>
        </div>
      </div>

      {/* 24-Hour Grid Carbon Intensity Forecast Selector */}
      <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <span className="text-slate-200 font-semibold">
            24-Hour Regional Grid Carbon Intensity Forecast (gCO₂eq/kWh)
          </span>
          <span className="text-slate-400">
            Click any 4-hour dispatch window to inspect regional arbitrage spread
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
          {GRID_FORECAST_24H.map((slot) => {
            const isSelected = slot.window === selectedWindow;
            const isPeak = slot.regime === 'Fossil Peak';
            return (
              <button
                key={slot.window}
                type="button"
                onClick={() => setSelectedWindow(slot.window)}
                className={`p-3 rounded-lg border text-left font-mono transition-colors space-y-2 ${
                  isSelected
                    ? 'bg-slate-900 border-emerald-500'
                    : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span className="font-bold text-slate-200">{slot.window}</span>
                  <span
                    className={`text-[10px] ${
                      isPeak
                        ? 'text-amber-400 font-semibold'
                        : slot.regime === 'Low-Carbon Window'
                          ? 'text-emerald-400'
                          : 'text-slate-400'
                    }`}
                  >
                    {isPeak ? 'PEAK' : slot.regime === 'Low-Carbon Window' ? 'LOW' : 'MID'}
                  </span>
                </div>
                <div className="space-y-1 text-[10px] tabular-nums">
                  <div className="flex justify-between">
                    <span className="text-slate-500">FRA</span>
                    <span className={slot.frankfurtG >= 160 ? 'text-amber-400 font-bold' : 'text-slate-300'}>
                      {slot.frankfurtG} g
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">PAR</span>
                    <span className="text-cyan-300">{slot.parisG} g</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">STO</span>
                    <span className="text-emerald-400">{slot.stockholmG} g</span>
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Actionable Optimization Recommendations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
        {OPTIMIZATION_ACTIONS.map((opt) => {
          const isApplied = Boolean(appliedIds[opt.id]);
          return (
            <div
              key={opt.id}
              className={`p-4 rounded-lg border flex flex-col justify-between space-y-3 transition-colors ${
                isApplied
                  ? 'bg-emerald-950/15 border-emerald-800/70'
                  : 'bg-slate-950/80 border-slate-800'
              }`}
            >
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-cyan-400 font-semibold">
                    {opt.category} · {opt.targetAsset}
                  </span>
                  <span className="text-emerald-400 font-bold tabular-nums">
                    -{opt.estimatedCarbonSavedKgDay} kg CO₂e/d · {opt.estimatedKwhSavedDay} kWh/d
                  </span>
                </div>
                <h3 className="text-sm font-bold text-slate-100">{opt.title}</h3>
                <p className="text-xs text-slate-300 leading-relaxed">{opt.actionDetail}</p>
                <div className="text-[11px] font-mono text-amber-300/90">
                  Forecast Trigger: {opt.forecastTrigger}
                </div>
              </div>

              <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400">{opt.riskImpact}</span>
                <button
                  type="button"
                  onClick={() => handleToggleAction(opt.id)}
                  className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                    isApplied
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-700 hover:bg-emerald-900/60'
                      : 'bg-slate-800 text-slate-100 hover:bg-slate-700 border border-slate-700'
                  }`}
                >
                  {isApplied ? 'Active (Click to Revert)' : 'Apply Optimization'}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};
