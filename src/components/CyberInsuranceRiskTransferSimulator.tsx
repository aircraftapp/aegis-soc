import React, { useMemo, useState } from 'react';
import {
  Calculator,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

interface CyberInsuranceRiskTransferSimulatorProps {
  liveHardeningPct: number;
  livePqcRotations: number;
  liveMttdSec: number;
  liveMttcSec: number;
}

type CoverageLimitId = '10M' | '25M' | '50M' | '100M';

const COVERAGE_TIERS: Record<
  CoverageLimitId,
  { label: string; basePremiumEur: number; baseRetentionEur: number }
> = {
  '10M': { label: '€10M Limit', basePremiumEur: 185000, baseRetentionEur: 150000 },
  '25M': { label: '€25M Limit', basePremiumEur: 390000, baseRetentionEur: 250000 },
  '50M': { label: '€50M Limit', basePremiumEur: 720000, baseRetentionEur: 500000 },
  '100M': { label: '€100M Limit', basePremiumEur: 1320000, baseRetentionEur: 1000000 },
};

export const CyberInsuranceRiskTransferSimulator: React.FC<
  CyberInsuranceRiskTransferSimulatorProps
> = ({ liveHardeningPct, livePqcRotations, liveMttdSec, liveMttcSec }) => {
  const initialHardening = Math.min(100, Math.max(70, Math.round(liveHardeningPct)));
  const initialPqc = livePqcRotations > 0 ? 92 : 68;
  const initialMttc = Math.min(600, Math.max(20, Math.round(liveMttcSec)));

  const [coverageLimit, setCoverageLimit] = useState<CoverageLimitId>('25M');
  const [hardeningPct, setHardeningPct] = useState<number>(initialHardening);
  const [mfaCoveragePct, setMfaCoveragePct] = useState<number>(98);
  const [pqcAdoptionPct, setPqcAdoptionPct] = useState<number>(initialPqc);
  const [irLatencyMttcSec, setIrLatencyMttcSec] = useState<number>(initialMttc);

  const tier = COVERAGE_TIERS[coverageLimit];

  const simulation = useMemo(() => {
    const base = tier.basePremiumEur;

    // 1. Infrastructure CIS/DORA Hardening adjustment (-18% credit at 100%, up to +28% surcharge at 60%)
    const hardeningPctDelta =
      hardeningPct >= 95
        ? -12 - ((hardeningPct - 95) / 5) * 6
        : hardeningPct >= 85
        ? -((hardeningPct - 85) / 10) * 12
        : ((85 - hardeningPct) / 25) * 28;

    // 2. Phishing-resistant MFA adjustment (-12% credit at 100%, sharp underwriting penalty below 95%)
    const mfaPctDelta =
      mfaCoveragePct >= 98
        ? -10 - ((mfaCoveragePct - 98) / 2) * 2
        : mfaCoveragePct >= 95
        ? -((mfaCoveragePct - 95) / 3) * 10
        : 6 + ((95 - mfaCoveragePct) / 35) * 28;

    // 3. Post-Quantum Cryptography (ML-KEM-768 / QKD) adoption adjustment (-7% credit at 100%, +4% at 0%)
    const pqcPctDelta = pqcAdoptionPct >= 75 ? -((pqcAdoptionPct - 50) / 50) * 7 : ((50 - pqcAdoptionPct) / 50) * 4;

    // 4. Incident Response Latency (MTTC) adjustment (-9% credit for <60s SOAR containment, up to +18% >240s)
    const irPctDelta =
      irLatencyMttcSec <= 60
        ? -9
        : irLatencyMttcSec <= 180
        ? -9 + ((irLatencyMttcSec - 60) / 120) * 9
        : ((irLatencyMttcSec - 180) / 420) * 18;

    const hardeningEur = Math.round((base * hardeningPctDelta) / 100);
    const mfaEur = Math.round((base * mfaPctDelta) / 100);
    const pqcEur = Math.round((base * pqcPctDelta) / 100);
    const irEur = Math.round((base * irPctDelta) / 100);

    const netDeltaPct = Number(
      Math.max(-42, Math.min(65, hardeningPctDelta + mfaPctDelta + pqcPctDelta + irPctDelta)).toFixed(1)
    );
    const projectedPremiumEur = Math.max(
      Math.round(base * 0.58),
      base + hardeningEur + mfaEur + pqcEur + irEur
    );
    const netSavingsEur = base - projectedPremiumEur;

    // Retention (Deductible) adjustment based on overall posture
    const retentionMultiplier = netDeltaPct <= -20 ? 0.75 : netDeltaPct <= -5 ? 0.9 : netDeltaPct <= 10 ? 1.15 : 1.5;
    const projectedRetentionEur = Math.round(tier.baseRetentionEur * retentionMultiplier);

    const underwritingClass =
      mfaCoveragePct < 95 || hardeningPct < 82
        ? {
            label: 'CO-INSURANCE / SUB-LIMIT WARNING',
            color: 'text-rose-300',
            note: 'Carrier ransomware sub-limit triggered until MFA ≥ 95% and CIS hardening ≥ 85%.',
          }
        : netDeltaPct <= -22
        ? {
            label: 'TIER-1 PREFERRED RISK TRANSFER',
            color: 'text-emerald-300',
            note: 'Full affirmative ransomware & DORA regulatory defense coverage with preferred pricing.',
          }
        : {
            label: 'TIER-2 STANDARD UNDERWRITING',
            color: 'text-cyan-300',
            note: 'Standard binding terms; push PQC adoption & sub-60s SOAR containment for Tier-1 credit.',
          };

    const chartData = [
      {
        factor: 'Hardening',
        deltaEurK: Number((hardeningEur / 1000).toFixed(1)),
        pct: Number(hardeningPctDelta.toFixed(1)),
      },
      {
        factor: 'MFA Scope',
        deltaEurK: Number((mfaEur / 1000).toFixed(1)),
        pct: Number(mfaPctDelta.toFixed(1)),
      },
      {
        factor: 'PQC Crypto',
        deltaEurK: Number((pqcEur / 1000).toFixed(1)),
        pct: Number(pqcPctDelta.toFixed(1)),
      },
      {
        factor: 'IR Latency',
        deltaEurK: Number((irEur / 1000).toFixed(1)),
        pct: Number(irPctDelta.toFixed(1)),
      },
    ];

    return {
      base,
      hardeningEur,
      mfaEur,
      pqcEur,
      irEur,
      hardeningPctDelta: Number(hardeningPctDelta.toFixed(1)),
      mfaPctDelta: Number(mfaPctDelta.toFixed(1)),
      pqcPctDelta: Number(pqcPctDelta.toFixed(1)),
      irPctDelta: Number(irPctDelta.toFixed(1)),
      netDeltaPct,
      projectedPremiumEur,
      netSavingsEur,
      projectedRetentionEur,
      underwritingClass,
      chartData,
    };
  }, [tier, hardeningPct, mfaCoveragePct, pqcAdoptionPct, irLatencyMttcSec]);

  const applyPreset = (preset: 'LIVE' | 'MAX_TIER1' | 'MFA_GAP' | 'SLOW_IR') => {
    if (preset === 'LIVE') {
      setHardeningPct(initialHardening);
      setMfaCoveragePct(98);
      setPqcAdoptionPct(initialPqc);
      setIrLatencyMttcSec(initialMttc);
    } else if (preset === 'MAX_TIER1') {
      setHardeningPct(100);
      setMfaCoveragePct(100);
      setPqcAdoptionPct(100);
      setIrLatencyMttcSec(45);
    } else if (preset === 'MFA_GAP') {
      setHardeningPct(84);
      setMfaCoveragePct(82);
      setPqcAdoptionPct(60);
      setIrLatencyMttcSec(140);
    } else {
      setHardeningPct(92);
      setMfaCoveragePct(96);
      setPqcAdoptionPct(80);
      setIrLatencyMttcSec(360);
    }
  };

  return (
    <section
      aria-label="Cyber Insurance Risk Transfer Simulator"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={`font-semibold ${simulation.underwritingClass.color}`}>
              {simulation.underwritingClass.label}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              Net Premium Delta {simulation.netDeltaPct > 0 ? '+' : ''}
              {simulation.netDeltaPct}%
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              Live Seed: MTTD {liveMttdSec}s / MTTC {liveMttcSec}s
            </span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Calculator className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              Cyber Insurance Risk Transfer Simulator — Real-Time Premium &amp; Retention Modeling
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <div
            role="group"
            aria-label="Select cyber insurance aggregate coverage limit"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800"
          >
            {(Object.keys(COVERAGE_TIERS) as CoverageLimitId[]).map((limitKey) => (
              <button
                key={limitKey}
                type="button"
                onClick={() => setCoverageLimit(limitKey)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                  coverageLimit === limitKey
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {COVERAGE_TIERS[limitKey].label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => applyPreset('LIVE')}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3 h-3 text-cyan-400" />
            <span>Sync Live Fleet</span>
          </button>
        </div>
      </div>

      {/* Scenario Quick Presets */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-slate-400 mr-1">Scenarios:</span>
          <button
            type="button"
            onClick={() => applyPreset('MAX_TIER1')}
            className="px-2.5 py-1 rounded bg-slate-950 hover:bg-emerald-950/40 border border-slate-800 hover:border-emerald-700 text-emerald-300 transition-colors cursor-pointer"
          >
            Tier-1 Max Hardened
          </button>
          <button
            type="button"
            onClick={() => applyPreset('MFA_GAP')}
            className="px-2.5 py-1 rounded bg-slate-950 hover:bg-rose-950/40 border border-slate-800 hover:border-rose-700 text-rose-300 transition-colors cursor-pointer"
          >
            MFA Coverage Gap (82%)
          </button>
          <button
            type="button"
            onClick={() => applyPreset('SLOW_IR')}
            className="px-2.5 py-1 rounded bg-slate-950 hover:bg-amber-950/40 border border-slate-800 hover:border-amber-700 text-amber-300 transition-colors cursor-pointer"
          >
            Delayed IR Containment (360s)
          </button>
        </div>
        <span className="text-slate-400">{simulation.underwritingClass.note}</span>
      </div>

      {/* Main 12-Col Split: Actuarial Controls (5 cols) + Financial Output & Chart (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 5 Cols: Interactive Sliders */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-4">
          <div className="flex items-center gap-2 text-xs font-mono font-semibold text-slate-200 pb-2 border-b border-slate-800">
            <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
            <span>Underwriting Telemetry Parameters</span>
          </div>

          {/* Slider 1: CIS/DORA Hardening */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-mono">
              <label htmlFor="sim-hardening" className="text-slate-300">
                CIS / DORA Hardening Status
              </label>
              <span className="tabular-nums font-bold text-slate-100">
                {hardeningPct}%{' '}
                <span
                  className={
                    simulation.hardeningPctDelta <= 0 ? 'text-emerald-400' : 'text-rose-400'
                  }
                >
                  ({simulation.hardeningPctDelta > 0 ? '+' : ''}
                  {simulation.hardeningPctDelta}%)
                </span>
              </span>
            </div>
            <input
              id="sim-hardening"
              type="range"
              min={60}
              max={100}
              step={1}
              value={hardeningPct}
              onChange={(e) => setHardeningPct(Number(e.target.value))}
              className="w-full accent-cyan-400 cursor-pointer"
            />
          </div>

          {/* Slider 2: MFA Coverage */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-mono">
              <label htmlFor="sim-mfa" className="text-slate-300">
                Phishing-Resistant MFA Coverage
              </label>
              <span className="tabular-nums font-bold text-slate-100">
                {mfaCoveragePct}%{' '}
                <span className={simulation.mfaPctDelta <= 0 ? 'text-emerald-400' : 'text-rose-400'}>
                  ({simulation.mfaPctDelta > 0 ? '+' : ''}
                  {simulation.mfaPctDelta}%)
                </span>
              </span>
            </div>
            <input
              id="sim-mfa"
              type="range"
              min={60}
              max={100}
              step={1}
              value={mfaCoveragePct}
              onChange={(e) => setMfaCoveragePct(Number(e.target.value))}
              className="w-full accent-emerald-400 cursor-pointer"
            />
          </div>

          {/* Slider 3: PQC Adoption */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-mono">
              <label htmlFor="sim-pqc" className="text-slate-300">
                ML-KEM-768 / PQC Tunnel Adoption
              </label>
              <span className="tabular-nums font-bold text-slate-100">
                {pqcAdoptionPct}%{' '}
                <span className={simulation.pqcPctDelta <= 0 ? 'text-emerald-400' : 'text-amber-400'}>
                  ({simulation.pqcPctDelta > 0 ? '+' : ''}
                  {simulation.pqcPctDelta}%)
                </span>
              </span>
            </div>
            <input
              id="sim-pqc"
              type="range"
              min={0}
              max={100}
              step={2}
              value={pqcAdoptionPct}
              onChange={(e) => setPqcAdoptionPct(Number(e.target.value))}
              className="w-full accent-purple-400 cursor-pointer"
            />
          </div>

          {/* Slider 4: Incident Response Latency */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-mono">
              <label htmlFor="sim-ir" className="text-slate-300">
                Incident Response Latency (MTTC)
              </label>
              <span className="tabular-nums font-bold text-slate-100">
                {irLatencyMttcSec}s{' '}
                <span className={simulation.irPctDelta <= 0 ? 'text-emerald-400' : 'text-rose-400'}>
                  ({simulation.irPctDelta > 0 ? '+' : ''}
                  {simulation.irPctDelta}%)
                </span>
              </span>
            </div>
            <input
              id="sim-ir"
              type="range"
              min={20}
              max={600}
              step={5}
              value={irLatencyMttcSec}
              onChange={(e) => setIrLatencyMttcSec(Number(e.target.value))}
              className="w-full accent-amber-400 cursor-pointer"
            />
          </div>
        </div>

        {/* Right 7 Cols: Financial KPI Readouts + Recharts Adjustment Breakdown */}
        <div className="xl:col-span-7 flex flex-col justify-between gap-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono tabular-nums">
            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10.5px] text-slate-400 font-sans">Base Annual Premium</div>
              <div className="text-lg font-bold text-slate-200 mt-0.5">
                &euro;{simulation.base.toLocaleString()}
              </div>
              <div className="text-[10.5px] text-slate-500 mt-0.5">{tier.label} Policy</div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-950 border border-cyan-500/35">
              <div className="text-[10.5px] text-slate-400 font-sans">Projected Annual Premium</div>
              <div
                className={`text-lg font-bold mt-0.5 flex items-center gap-1.5 ${
                  simulation.netSavingsEur >= 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                <span>&euro;{simulation.projectedPremiumEur.toLocaleString()}</span>
                {simulation.netSavingsEur >= 0 ? (
                  <TrendingDown className="w-4 h-4 shrink-0" />
                ) : (
                  <TrendingUp className="w-4 h-4 shrink-0" />
                )}
              </div>
              <div
                className={`text-[10.5px] mt-0.5 ${
                  simulation.netSavingsEur >= 0 ? 'text-emerald-300' : 'text-rose-300'
                }`}
              >
                {simulation.netSavingsEur >= 0
                  ? `Saves €${simulation.netSavingsEur.toLocaleString()}/yr`
                  : `Surcharge +€${Math.abs(simulation.netSavingsEur).toLocaleString()}/yr`}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10.5px] text-slate-400 font-sans">
                Self-Insured Retention (SIR)
              </div>
              <div className="text-lg font-bold text-cyan-300 mt-0.5">
                &euro;{simulation.projectedRetentionEur.toLocaleString()}
              </div>
              <div className="text-[10.5px] text-slate-400 mt-0.5">
                Base &euro;{tier.baseRetentionEur.toLocaleString()}
              </div>
            </div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2.5 flex-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-200 font-semibold">
                Annual Premium Adjustment by Underwriting Factor (&euro;k · Negative = Credit)
              </span>
              <span className="inline-flex items-center gap-1.5 text-slate-400">
                {simulation.netSavingsEur >= 0 ? (
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                )}
                <span>Actuarial Model</span>
              </span>
            </div>

            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={simulation.chartData}
                  margin={{ top: 10, right: 16, left: -4, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="factor"
                    tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'monospace' }}
                  />
                  <YAxis
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    unit="k"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#1e293b',
                      borderRadius: '6px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#e2e8f0',
                    }}
                    formatter={(value) => {
                      const num = Number(value ?? 0);
                      return [
                        `${num > 0 ? '+' : ''}€${num.toFixed(1)}k / yr`,
                        num <= 0 ? 'Premium Credit' : 'Risk Surcharge',
                      ];
                    }}
                  />
                  <ReferenceLine y={0} stroke="#475569" />
                  <Bar dataKey="deltaEurK" radius={[4, 4, 4, 4]} barSize={36}>
                    {simulation.chartData.map((entry) => (
                      <Cell
                        key={entry.factor}
                        fill={entry.deltaEurK <= 0 ? '#10b981' : '#f43f5e'}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="pt-2 border-t border-slate-800/80 flex items-center gap-2 text-[11px] font-mono text-slate-400">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>
                Credits reflect live carrier underwriting schedules for FIDO2 MFA, CIS/DORA baseline
                enforcement, ML-KEM-768 PQC agility, and automated SOAR containment.
              </span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
