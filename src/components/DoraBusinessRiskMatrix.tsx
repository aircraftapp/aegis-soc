import React, { useMemo, useState } from 'react';
import {
  ShieldAlert,
  Clock,
  Euro,
  Download,
  Plus,
  CheckCircle2,
  AlertTriangle,
  TrendingUp,
  RotateCcw,
  SlidersHorizontal,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { FirewallNode, EdrSensor } from '../types/security';

export type RtoBucketId = 'gt_24h' | '4h_24h' | '1h_4h' | '15m_1h' | 'lt_15m';

export interface DoraBusinessFunction {
  id: string;
  name: string;
  shortLabel: string;
  domain: 'Financial & Clearing' | 'Critical Infrastructure & OT' | 'Core Security & Governance';
  doraClassification: 'Critical or Important Function (CIF)' | 'Core Supporting ICT' | 'Standard Operational';
  outageImpactLevel: 1 | 2 | 3 | 4 | 5;
  rtoBucket: RtoBucketId;
  targetRtoMinutes: number;
  currentTestedRtoMinutes: number;
  rpoMinutes: number;
  hourlyOutageCostEur: number;
  annualOutageProbabilityPct: number;
  currentBudgetEur: number;
  recommendedBudgetEur: number;
  infrastructureControl: string;
  budgetJustification: string;
}

interface DoraBusinessRiskMatrixProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onSummaryChange?: (summary: {
    totalFunctions: number;
    rtoGapCount: number;
    totalCurrentBudgetEur: number;
    totalProposedBudgetEur: number;
    totalAvoidedExposureEur: number;
  }) => void;
}

const IMPACT_ROWS: {
  level: 5 | 4 | 3 | 2 | 1;
  label: string;
  costRange: string;
}[] = [
  { level: 5, label: 'Systemic', costRange: '> €2M / hr' },
  { level: 4, label: 'Severe', costRange: '€500k–€2M / hr' },
  { level: 3, label: 'Significant', costRange: '€100k–€500k / hr' },
  { level: 2, label: 'Moderate', costRange: '€25k–€100k / hr' },
  { level: 1, label: 'Minor', costRange: '< €25k / hr' },
];

// Ordered left-to-right from longest RTO to tightest (<15m) so top-right = maximum CISO priority
const RTO_COLUMNS: {
  id: RtoBucketId;
  label: string;
  tier: string;
  urgencyWeight: number;
}[] = [
  { id: 'gt_24h', label: '> 24h', tier: 'Tier 4 · Batch', urgencyWeight: 1 },
  { id: '4h_24h', label: '4h – 24h', tier: 'Tier 3 · Priority', urgencyWeight: 2 },
  { id: '1h_4h', label: '1h – 4h', tier: 'Tier 2 · Rapid', urgencyWeight: 3 },
  { id: '15m_1h', label: '15m – 1h', tier: 'Tier 1 · Hot Standby', urgencyWeight: 4 },
  { id: 'lt_15m', label: '< 15m', tier: 'Tier 0 · Active-Active', urgencyWeight: 5 },
];

const INITIAL_BUSINESS_FUNCTIONS: DoraBusinessFunction[] = [
  {
    id: 'bf-sepa-clearing',
    name: 'Real-Time SEPA Instant & SWIFT Payment Clearing',
    shortLabel: 'SEPA / SWIFT Clearing',
    domain: 'Financial & Clearing',
    doraClassification: 'Critical or Important Function (CIF)',
    outageImpactLevel: 5,
    rtoBucket: 'lt_15m',
    targetRtoMinutes: 10,
    currentTestedRtoMinutes: 22,
    rpoMinutes: 0,
    hourlyOutageCostEur: 2_450_000,
    annualOutageProbabilityPct: 18,
    currentBudgetEur: 260_000,
    recommendedBudgetEur: 490_000,
    infrastructureControl: 'Dual OpenBSD CARP + Palo Alto HA perimeter & active-active HSM cluster',
    budgetJustification:
      'Closes a 12-minute RTO breach on ECB TARGET/SEPA clearing rails; avoids DORA Art. 18 systemic outage penalties and SLA clawbacks.',
  },
  {
    id: 'bf-aero-maritime',
    name: 'Aero-Maritime SATCOM & AIS/ADS-B Navigation Guard',
    shortLabel: 'Aero-Maritime SATCOM',
    domain: 'Critical Infrastructure & OT',
    doraClassification: 'Critical or Important Function (CIF)',
    outageImpactLevel: 5,
    rtoBucket: 'lt_15m',
    targetRtoMinutes: 5,
    currentTestedRtoMinutes: 14,
    rpoMinutes: 1,
    hourlyOutageCostEur: 2_100_000,
    annualOutageProbabilityPct: 15,
    currentBudgetEur: 220_000,
    recommendedBudgetEur: 430_000,
    infrastructureControl: 'Hardened signed flight/maritime firmware verifier + GNSS anti-spoofing diode',
    budgetJustification:
      'Eliminates 9-minute failover gap on safety-critical flight & vessel telemetry links under EU NIS2 / Product Liability exposure.',
  },
  {
    id: 'bf-ot-scada',
    name: 'OT/ICS SCADA Substation & Reactor Interlock Control',
    shortLabel: 'OT/ICS SCADA Cells',
    domain: 'Critical Infrastructure & OT',
    doraClassification: 'Critical or Important Function (CIF)',
    outageImpactLevel: 5,
    rtoBucket: '15m_1h',
    targetRtoMinutes: 30,
    currentTestedRtoMinutes: 48,
    rpoMinutes: 5,
    hourlyOutageCostEur: 1_850_000,
    annualOutageProbabilityPct: 14,
    currentBudgetEur: 195_000,
    recommendedBudgetEur: 365_000,
    infrastructureControl: 'Hirschmann Tofino Modbus/TCP DPI + Purdue L2 optical air-gap diode',
    budgetJustification:
      'Funds redundant optical isolation & pre-staged PLC golden images to bring SCADA restoration from 48m inside the 30m DORA RTO.',
  },
  {
    id: 'bf-pqc-backbone',
    name: 'Transatlantic GCF/SCF ML-KEM-768 Sovereign Backbone',
    shortLabel: 'PQC Subsea Backbone',
    domain: 'Critical Infrastructure & OT',
    doraClassification: 'Critical or Important Function (CIF)',
    outageImpactLevel: 4,
    rtoBucket: 'lt_15m',
    targetRtoMinutes: 15,
    currentTestedRtoMinutes: 11,
    rpoMinutes: 1,
    hourlyOutageCostEur: 820_000,
    annualOutageProbabilityPct: 12,
    currentBudgetEur: 310_000,
    recommendedBudgetEur: 340_000,
    infrastructureControl: 'FIPS 203 ML-KEM-768 automated 15m key rotation + Miami/EU multi-path BGP',
    budgetJustification:
      'Currently inside target RTO (11m vs 15m); incremental allocation funds automated HSM dual-region failover testing.',
  },
  {
    id: 'bf-iam-pam',
    name: 'Core IAM Directory & Four-Eyes Break-Glass PAM Vault',
    shortLabel: 'IAM & PAM Vault',
    domain: 'Core Security & Governance',
    doraClassification: 'Critical or Important Function (CIF)',
    outageImpactLevel: 4,
    rtoBucket: '15m_1h',
    targetRtoMinutes: 25,
    currentTestedRtoMinutes: 38,
    rpoMinutes: 2,
    hourlyOutageCostEur: 640_000,
    annualOutageProbabilityPct: 20,
    currentBudgetEur: 150_000,
    recommendedBudgetEur: 280_000,
    infrastructureControl: 'Zero-standing-privilege JIT bastion + FIDO2 hardware key attestation',
    budgetJustification:
      'Eliminates single-region PAM bottleneck that stalls incident containment during enterprise-wide credential spray events.',
  },
  {
    id: 'bf-ztna-api',
    name: 'Customer Banking API Gateway & ZTNA Microsegmentation',
    shortLabel: 'API Gateway & ZTNA',
    domain: 'Financial & Clearing',
    doraClassification: 'Critical or Important Function (CIF)',
    outageImpactLevel: 3,
    rtoBucket: '15m_1h',
    targetRtoMinutes: 40,
    currentTestedRtoMinutes: 54,
    rpoMinutes: 5,
    hourlyOutageCostEur: 340_000,
    annualOutageProbabilityPct: 22,
    currentBudgetEur: 135_000,
    recommendedBudgetEur: 225_000,
    infrastructureControl: 'Linux eBPF/XDP line-rate DDoS scrubbing + mTLS zero-trust broker',
    budgetJustification:
      'Adds dedicated eBPF scrubbing nodes to cut DDoS/API degradation recovery from 54m to under 30m.',
  },
  {
    id: 'bf-dora-reporting',
    name: 'DORA Art. 19 Regulatory Reporting & Forensic Evidence Vault',
    shortLabel: 'DORA Art. 19 Vault',
    domain: 'Core Security & Governance',
    doraClassification: 'Core Supporting ICT',
    outageImpactLevel: 3,
    rtoBucket: '1h_4h',
    targetRtoMinutes: 120,
    currentTestedRtoMinutes: 75,
    rpoMinutes: 15,
    hourlyOutageCostEur: 180_000,
    annualOutageProbabilityPct: 10,
    currentBudgetEur: 95_000,
    recommendedBudgetEur: 115_000,
    infrastructureControl: 'Ed25519 + RFC 3161 WORM evidence archive & automated ACPR/BaFin templates',
    budgetJustification:
      'Meets 2h RTO target; modest increase funds qualified eIDAS QTSP timestamping and quarterly DR rehearsals.',
  },
  {
    id: 'bf-erp-fec',
    name: 'Open-Source ERP, FEC Accounting & Multi-Currency Billing',
    shortLabel: 'ERP & FEC Billing',
    domain: 'Financial & Clearing',
    doraClassification: 'Standard Operational',
    outageImpactLevel: 2,
    rtoBucket: '4h_24h',
    targetRtoMinutes: 360,
    currentTestedRtoMinutes: 310,
    rpoMinutes: 60,
    hourlyOutageCostEur: 58_000,
    annualOutageProbabilityPct: 12,
    currentBudgetEur: 65_000,
    recommendedBudgetEur: 75_000,
    infrastructureControl: 'Encrypted immutable PostgreSQL WAL backups + Chorus Pro B2G connector',
    budgetJustification:
      'Within 6h RTO budget; maintain baseline allocation for automated FEC backup verification.',
  },
];

function formatEurCompact(val: number): string {
  if (val >= 1_000_000) return `€${(val / 1_000_000).toFixed(2)}M`;
  if (val >= 1_000) return `€${Math.round(val / 1_000).toLocaleString()}k`;
  return `€${Math.round(val).toLocaleString()}`;
}

function formatDuration(minutes: number): string {
  if (minutes < 60) return `${Math.round(minutes)}m`;
  const hrs = Math.floor(minutes / 60);
  const rem = Math.round(minutes % 60);
  return rem > 0 ? `${hrs}h ${rem}m` : `${hrs}h`;
}

function getMatrixCellClasses(impactLevel: number, urgencyWeight: number): string {
  const score = impactLevel * urgencyWeight;
  if (score >= 20 || (impactLevel === 5 && urgencyWeight >= 4)) {
    return 'bg-red-950/45 border-red-900/70 hover:border-red-500/70';
  }
  if (score >= 12) {
    return 'bg-amber-950/35 border-amber-900/60 hover:border-amber-500/70';
  }
  if (score >= 6) {
    return 'bg-slate-950/90 border-slate-800 hover:border-cyan-600/60';
  }
  return 'bg-emerald-950/20 border-slate-800/80 hover:border-emerald-600/60';
}

export const DoraBusinessRiskMatrix: React.FC<DoraBusinessRiskMatrixProps> = ({
  firewalls,
  edrSensors,
  onSummaryChange,
}) => {
  const [functionsList, setFunctionsList] = useState<DoraBusinessFunction[]>(INITIAL_BUSINESS_FUNCTIONS);
  const [domainFilter, setDomainFilter] = useState<
    'ALL' | 'RTO_GAP' | 'Financial & Clearing' | 'Critical Infrastructure & OT' | 'Core Security & Governance'
  >('ALL');
  const [selectedId, setSelectedId] = useState<string>(INITIAL_BUSINESS_FUNCTIONS[0].id);
  const [budgetOverrides, setBudgetOverrides] = useState<Record<string, number>>({});
  const [showAddForm, setShowAddForm] = useState(false);

  // Add custom business function form state
  const [newName, setNewName] = useState('');
  const [newDomain, setNewDomain] =
    useState<DoraBusinessFunction['domain']>('Critical Infrastructure & OT');
  const [newImpact, setNewImpact] = useState<1 | 2 | 3 | 4 | 5>(4);
  const [newRtoBucket, setNewRtoBucket] = useState<RtoBucketId>('15m_1h');
  const [newTargetRto, setNewTargetRto] = useState(30);
  const [newCurrentRto, setNewCurrentRto] = useState(55);
  const [newHourlyCost, setNewHourlyCost] = useState(520_000);
  const [newCurrentBudget, setNewCurrentBudget] = useState(140_000);
  const [newRecommendedBudget, setNewRecommendedBudget] = useState(260_000);

  // Reflect live degraded firewall or quarantined EDR stress in current RTO readiness
  const fleetDegradationMultiplier = useMemo(() => {
    const degradedFw = firewalls.filter((f) => f.status === 'degraded').length;
    const quarantinedEdr = edrSensors.filter((s) => s.status === 'quarantined').length;
    return 1 + degradedFw * 0.08 + quarantinedEdr * 0.04;
  }, [firewalls, edrSensors]);

  const enrichedFunctions = useMemo(() => {
    return functionsList.map((fn) => {
      const proposedBudgetEur =
        typeof budgetOverrides[fn.id] === 'number'
          ? budgetOverrides[fn.id]
          : fn.recommendedBudgetEur;
      const effectiveCurrentRto = Math.round(fn.currentTestedRtoMinutes * fleetDegradationMultiplier);
      const additionalBudget = Math.max(0, proposedBudgetEur - fn.currentBudgetEur);
      const recommendedDelta = Math.max(1, fn.recommendedBudgetEur - fn.currentBudgetEur);
      const fundingRatio = Math.min(1.35, additionalBudget / recommendedDelta);

      // Projected RTO improves proportionally as incremental budget closes engineering gaps
      const maxReducibleMinutes = Math.max(0, effectiveCurrentRto - fn.targetRtoMinutes * 0.72);
      const projectedRtoMinutes = Math.max(
        Math.round(fn.targetRtoMinutes * 0.65),
        Math.round(effectiveCurrentRto - maxReducibleMinutes * Math.min(1, fundingRatio))
      );

      const hasCurrentRtoGap = effectiveCurrentRto > fn.targetRtoMinutes;
      const hasProjectedRtoGap = projectedRtoMinutes > fn.targetRtoMinutes;

      // Single-outage & annualized exposure math (DORA Art. 11 BIA)
      const baselineOutageHours = Math.max(0.25, effectiveCurrentRto / 60);
      const projectedOutageHours = Math.max(0.15, projectedRtoMinutes / 60);
      const regulatoryPenaltyFactor = fn.outageImpactLevel >= 4 ? 1.35 : fn.outageImpactLevel === 3 ? 1.15 : 1.0;

      const singleOutageExposureEur = Math.round(
        fn.hourlyOutageCostEur * baselineOutageHours * regulatoryPenaltyFactor
      );
      const annualizedBaselineLossEur = Math.round(
        singleOutageExposureEur * (fn.annualOutageProbabilityPct / 100) * 2.2
      );
      const projectedAnnualLossEur = Math.round(
        fn.hourlyOutageCostEur *
          projectedOutageHours *
          regulatoryPenaltyFactor *
          (fn.annualOutageProbabilityPct / 100) *
          2.2 *
          Math.max(0.45, 1 - fundingRatio * 0.35)
      );
      const avoidedAnnualLossEur = Math.max(0, annualizedBaselineLossEur - projectedAnnualLossEur);
      const rosiMultiplier =
        additionalBudget > 0
          ? Number((avoidedAnnualLossEur / additionalBudget).toFixed(1))
          : 0;
      const paybackMonths =
        avoidedAnnualLossEur > 0 && additionalBudget > 0
          ? Number(((additionalBudget / avoidedAnnualLossEur) * 12).toFixed(1))
          : 0;

      return {
        ...fn,
        proposedBudgetEur,
        additionalBudget,
        effectiveCurrentRto,
        projectedRtoMinutes,
        rtoGapMinutes: Math.max(0, effectiveCurrentRto - fn.targetRtoMinutes),
        projectedGapMinutes: Math.max(0, projectedRtoMinutes - fn.targetRtoMinutes),
        hasCurrentRtoGap,
        hasProjectedRtoGap,
        singleOutageExposureEur,
        annualizedBaselineLossEur,
        avoidedAnnualLossEur,
        rosiMultiplier,
        paybackMonths,
      };
    });
  }, [functionsList, budgetOverrides, fleetDegradationMultiplier]);

  const filteredFunctions = useMemo(() => {
    if (domainFilter === 'ALL') return enrichedFunctions;
    if (domainFilter === 'RTO_GAP') return enrichedFunctions.filter((f) => f.hasCurrentRtoGap);
    return enrichedFunctions.filter((f) => f.domain === domainFilter);
  }, [enrichedFunctions, domainFilter]);

  const selectedFn = useMemo(() => {
    return (
      filteredFunctions.find((f) => f.id === selectedId) ||
      enrichedFunctions.find((f) => f.id === selectedId) ||
      filteredFunctions[0] ||
      enrichedFunctions[0]
    );
  }, [filteredFunctions, enrichedFunctions, selectedId]);

  const portfolioMetrics = useMemo(() => {
    const totalCurrentBudgetEur = enrichedFunctions.reduce((s, f) => s + f.currentBudgetEur, 0);
    const totalProposedBudgetEur = enrichedFunctions.reduce((s, f) => s + f.proposedBudgetEur, 0);
    const totalIncrementalBudgetEur = Math.max(0, totalProposedBudgetEur - totalCurrentBudgetEur);
    const totalAvoidedExposureEur = enrichedFunctions.reduce((s, f) => s + f.avoidedAnnualLossEur, 0);
    const rtoGapCount = enrichedFunctions.filter((f) => f.hasCurrentRtoGap).length;
    const remediatedGapCount = enrichedFunctions.filter(
      (f) => f.hasCurrentRtoGap && !f.hasProjectedRtoGap
    ).length;
    const portfolioRosi =
      totalIncrementalBudgetEur > 0
        ? Number((totalAvoidedExposureEur / totalIncrementalBudgetEur).toFixed(1))
        : 0;

    return {
      totalCurrentBudgetEur,
      totalProposedBudgetEur,
      totalIncrementalBudgetEur,
      totalAvoidedExposureEur,
      rtoGapCount,
      remediatedGapCount,
      portfolioRosi,
    };
  }, [enrichedFunctions]);

  React.useEffect(() => {
    onSummaryChange?.({
      totalFunctions: enrichedFunctions.length,
      rtoGapCount: portfolioMetrics.rtoGapCount,
      totalCurrentBudgetEur: portfolioMetrics.totalCurrentBudgetEur,
      totalProposedBudgetEur: portfolioMetrics.totalProposedBudgetEur,
      totalAvoidedExposureEur: portfolioMetrics.totalAvoidedExposureEur,
    });
  }, [enrichedFunctions.length, portfolioMetrics, onSummaryChange]);

  const budgetChartData = useMemo(
    () =>
      filteredFunctions.map((f) => ({
        name: f.shortLabel,
        CurrentBudgetK: Math.round(f.currentBudgetEur / 1000),
        ProposedBudgetK: Math.round(f.proposedBudgetEur / 1000),
        AvoidedLossK: Math.round(f.avoidedAnnualLossEur / 1000),
      })),
    [filteredFunctions]
  );

  const handleResetBudgets = () => {
    setBudgetOverrides({});
  };

  const handleAddFunction = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newName.trim();
    if (trimmed.length < 3) return;
    const id = `bf-custom-${Date.now()}`;
    const created: DoraBusinessFunction = {
      id,
      name: trimmed,
      shortLabel: trimmed.length > 22 ? `${trimmed.slice(0, 21)}…` : trimmed,
      domain: newDomain,
      doraClassification:
        newImpact >= 4 ? 'Critical or Important Function (CIF)' : 'Core Supporting ICT',
      outageImpactLevel: newImpact,
      rtoBucket: newRtoBucket,
      targetRtoMinutes: Math.max(1, Number(newTargetRto) || 30),
      currentTestedRtoMinutes: Math.max(1, Number(newCurrentRto) || 45),
      rpoMinutes: newImpact >= 4 ? 5 : 15,
      hourlyOutageCostEur: Math.max(10_000, Number(newHourlyCost) || 250_000),
      annualOutageProbabilityPct: 15,
      currentBudgetEur: Math.max(10_000, Number(newCurrentBudget) || 100_000),
      recommendedBudgetEur: Math.max(20_000, Number(newRecommendedBudget) || 200_000),
      infrastructureControl: 'Custom CISO resilience architecture control',
      budgetJustification:
        'Board-submitted critical infrastructure business function mapped for DORA Art. 11 RTO compliance.',
    };
    setFunctionsList((prev) => [created, ...prev]);
    setSelectedId(id);
    setNewName('');
    setShowAddForm(false);
  };

  const handleExportBudgetCsv = () => {
    const headers = [
      'Business Function',
      'Domain',
      'DORA Classification',
      'Outage Impact (1-5)',
      'RTO Bucket',
      'Target RTO (min)',
      'Current Tested RTO (min)',
      'Projected Post-Budget RTO (min)',
      'Hourly Outage Cost (EUR)',
      'Current Security Budget (EUR)',
      'Proposed CISO Budget (EUR)',
      'Annualized Avoided Loss (EUR)',
      'ROSI Multiple',
    ];
    const rows = enrichedFunctions.map((f) => [
      `"${f.name.replace(/"/g, '""')}"`,
      `"${f.domain}"`,
      `"${f.doraClassification}"`,
      f.outageImpactLevel,
      f.rtoBucket,
      f.targetRtoMinutes,
      f.effectiveCurrentRto,
      f.projectedRtoMinutes,
      f.hourlyOutageCostEur,
      f.currentBudgetEur,
      f.proposedBudgetEur,
      f.avoidedAnnualLossEur,
      `${f.rosiMultiplier}x`,
    ]);
    const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `AegisCore-DORA-Risk-Matrix-Budget-Justification-${new Date()
      .toISOString()
      .slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="DORA Risk Matrix — Business Functions vs Outage Impact and RTO"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-emerald-400 font-semibold">DORA Art. 8 &amp; Art. 11</span>
            <span aria-hidden="true">·</span>
            <span>Business Impact Analysis (BIA)</span>
            <span aria-hidden="true">·</span>
            <span>CISO Critical Infrastructure Budget Justification</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            DORA Risk Matrix — Business Functions vs. Outage Impact &amp; Recovery Time Objectives (RTO)
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Maps critical business functions by hourly outage impact against target RTO urgency. Select any plotted function to model incremental security budget allocations, RTO gap closure, and Return on Security Investment (ROSI) for Board approval.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setShowAddForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Add Function</span>
          </button>

          {Object.keys(budgetOverrides).length > 0 && (
            <button
              type="button"
              onClick={handleResetBudgets}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-amber-300 bg-amber-950/40 hover:bg-amber-950/70 border border-amber-800/70 rounded-lg transition-colors whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Budget Model</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportBudgetCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Budget CSV</span>
          </button>
        </div>
      </div>

      {/* Optional Add Custom Business Function Form */}
      {showAddForm && (
        <form
          onSubmit={handleAddFunction}
          className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3 text-xs"
        >
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-100">
              Add Critical Business Function to DORA Risk Matrix
            </span>
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="text-slate-400 hover:text-slate-200"
            >
              Cancel
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <label className="space-y-1 sm:col-span-2">
              <span className="text-slate-400 block">Business Function Name</span>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Sovereign Cloud HSM Key Custody"
                className="w-full px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </label>

            <label className="space-y-1">
              <span className="text-slate-400 block">Business Domain</span>
              <select
                value={newDomain}
                onChange={(e) => setNewDomain(e.target.value as DoraBusinessFunction['domain'])}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
              >
                <option value="Financial & Clearing">Financial &amp; Clearing</option>
                <option value="Critical Infrastructure & OT">Critical Infrastructure &amp; OT</option>
                <option value="Core Security & Governance">Core Security &amp; Governance</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400 block">Outage Impact Tier (1–5)</span>
              <select
                value={newImpact}
                onChange={(e) => setNewImpact(Number(e.target.value) as 1 | 2 | 3 | 4 | 5)}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
              >
                <option value={5}>5 · Systemic (&gt; €2M/hr)</option>
                <option value={4}>4 · Severe (€500k–€2M/hr)</option>
                <option value={3}>3 · Significant (€100k–€500k/hr)</option>
                <option value={2}>2 · Moderate (€25k–€100k/hr)</option>
                <option value={1}>1 · Minor (&lt; €25k/hr)</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400 block">RTO Urgency Column</span>
              <select
                value={newRtoBucket}
                onChange={(e) => setNewRtoBucket(e.target.value as RtoBucketId)}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
              >
                {RTO_COLUMNS.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.label} ({c.tier})
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400 block">Target / Current RTO (min)</span>
              <div className="grid grid-cols-2 gap-1.5">
                <input
                  type="number"
                  min={1}
                  value={newTargetRto}
                  onChange={(e) => setNewTargetRto(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                  title="Target RTO (min)"
                />
                <input
                  type="number"
                  min={1}
                  value={newCurrentRto}
                  onChange={(e) => setNewCurrentRto(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                  title="Tested RTO (min)"
                />
              </div>
            </label>

            <label className="space-y-1">
              <span className="text-slate-400 block">Hourly Outage Cost (€)</span>
              <input
                type="number"
                min={10000}
                step={10000}
                value={newHourlyCost}
                onChange={(e) => setNewHourlyCost(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
              />
            </label>

            <label className="space-y-1">
              <span className="text-slate-400 block">Current / Proposed Budget (€)</span>
              <div className="grid grid-cols-2 gap-1.5">
                <input
                  type="number"
                  min={10000}
                  step={10000}
                  value={newCurrentBudget}
                  onChange={(e) => setNewCurrentBudget(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
                <input
                  type="number"
                  min={10000}
                  step={10000}
                  value={newRecommendedBudget}
                  onChange={(e) => setNewRecommendedBudget(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
            </label>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              className="px-4 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold transition-colors"
            >
              Plot Function on Matrix
            </button>
          </div>
        </form>
      )}

      {/* CISO Executive Budget KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-amber-400" />
            <span>RTO Breaches Closed</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-slate-100">
            {portfolioMetrics.remediatedGapCount} / {portfolioMetrics.rtoGapCount}
          </div>
          <div className="text-[10px] text-slate-500">
            Critical functions brought inside DORA RTO
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Euro className="w-3.5 h-3.5 text-cyan-400" />
            <span>Incremental CISO Request</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-cyan-300">
            +{formatEurCompact(portfolioMetrics.totalIncrementalBudgetEur)}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {formatEurCompact(portfolioMetrics.totalCurrentBudgetEur)} →{' '}
            {formatEurCompact(portfolioMetrics.totalProposedBudgetEur)} / yr
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-emerald-400" />
            <span>Annualized Loss Avoided</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-emerald-400">
            {formatEurCompact(portfolioMetrics.totalAvoidedExposureEur)}
          </div>
          <div className="text-[10px] text-slate-500">
            Downtime &amp; DORA penalty reduction
          </div>
        </div>

        <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <TrendingUp className="w-3.5 h-3.5 text-emerald-400" />
            <span>Board Portfolio ROSI</span>
          </div>
          <div className="text-xl font-bold tabular-nums text-emerald-300">
            {portfolioMetrics.portfolioRosi}x
          </div>
          <div className="text-[10px] text-slate-500">
            Return on incremental resilience spend
          </div>
        </div>
      </div>

      {/* Domain Filter Segmented Control */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
          {(
            [
              { id: 'ALL', label: `All Functions (${enrichedFunctions.length})` },
              { id: 'RTO_GAP', label: `RTO Gap Only (${portfolioMetrics.rtoGapCount})` },
              { id: 'Financial & Clearing', label: 'Financial & Clearing' },
              { id: 'Critical Infrastructure & OT', label: 'Critical Infra & OT' },
              { id: 'Core Security & Governance', label: 'Security & Governance' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setDomainFilter(tab.id)}
              className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap shrink-0 ${
                domainFilter === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="text-[11px] font-mono text-slate-400">
          Top-right quadrant = Systemic impact + &lt;15m RTO (Highest budget priority)
        </div>
      </div>

      {/* Main Split: 5x5 Business Function Matrix (Left) + CISO Budget Justification Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: 5x5 Visual Matrix */}
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3 overflow-x-auto">
          <div className="min-w-[640px]">
            {/* X-Axis Header (RTO Urgency Columns) */}
            <div className="grid grid-cols-[126px_repeat(5,minmax(0,1fr))] gap-1.5 mb-1.5">
              <div className="text-[10px] font-mono text-slate-500 flex items-end pb-1">
                Impact \ Target RTO
              </div>
              {RTO_COLUMNS.map((col) => (
                <div
                  key={col.id}
                  className={`px-2 py-1.5 rounded-md border text-center font-mono ${
                    col.urgencyWeight >= 4
                      ? 'bg-amber-950/20 border-amber-900/50 text-amber-300'
                      : 'bg-slate-900 border-slate-800 text-slate-300'
                  }`}
                >
                  <div className="text-xs font-bold tabular-nums">{col.label}</div>
                  <div className="text-[9px] text-slate-400">{col.tier}</div>
                </div>
              ))}
            </div>

            {/* Y-Axis Rows (Outage Impact Tiers 5 -> 1) */}
            <div className="space-y-1.5">
              {IMPACT_ROWS.map((row) => (
                <div
                  key={row.level}
                  className="grid grid-cols-[126px_repeat(5,minmax(0,1fr))] gap-1.5 items-stretch"
                >
                  <div className="px-2.5 py-2 rounded-md bg-slate-900 border border-slate-800 flex flex-col justify-center font-mono">
                    <span
                      className={`text-xs font-bold ${
                        row.level === 5
                          ? 'text-red-400'
                          : row.level === 4
                            ? 'text-amber-400'
                            : row.level === 3
                              ? 'text-cyan-300'
                              : 'text-slate-300'
                      }`}
                    >
                      {row.level} · {row.label}
                    </span>
                    <span className="text-[10px] text-slate-500 tabular-nums">{row.costRange}</span>
                  </div>

                  {RTO_COLUMNS.map((col) => {
                    const cellFns = filteredFunctions.filter(
                      (f) => f.outageImpactLevel === row.level && f.rtoBucket === col.id
                    );
                    return (
                      <div
                        key={`${row.level}-${col.id}`}
                        className={`min-h-[76px] p-1.5 rounded-md border transition-colors flex flex-col justify-center gap-1.5 ${getMatrixCellClasses(
                          row.level,
                          col.urgencyWeight
                        )}`}
                      >
                        {cellFns.length === 0 ? (
                          <div className="text-center text-[10px] font-mono text-slate-700 select-none">
                            —
                          </div>
                        ) : (
                          cellFns.map((fn) => {
                            const isSelected = selectedFn?.id === fn.id;
                            const gapClosed = fn.hasCurrentRtoGap && !fn.hasProjectedRtoGap;
                            return (
                              <button
                                key={fn.id}
                                type="button"
                                onClick={() => setSelectedId(fn.id)}
                                className={`w-full text-left px-2 py-1.5 rounded border text-[10px] font-mono transition-colors space-y-0.5 ${
                                  isSelected
                                    ? 'bg-cyan-400 text-slate-950 border-cyan-300 font-bold'
                                    : gapClosed
                                      ? 'bg-slate-900 text-slate-100 border-emerald-700/80 hover:border-emerald-400'
                                      : fn.hasProjectedRtoGap
                                        ? 'bg-slate-900 text-slate-100 border-red-700/80 hover:border-red-400'
                                        : 'bg-slate-900 text-slate-200 border-slate-700 hover:border-cyan-400'
                                }`}
                              >
                                <div className="truncate font-semibold">{fn.shortLabel}</div>
                                <div
                                  className={`flex items-center justify-between text-[9px] tabular-nums ${
                                    isSelected ? 'text-slate-900' : 'text-slate-400'
                                  }`}
                                >
                                  <span>
                                    RTO {formatDuration(fn.effectiveCurrentRto)}→
                                    {formatDuration(fn.projectedRtoMinutes)}
                                  </span>
                                  <span>{formatEurCompact(fn.proposedBudgetEur)}</span>
                                </div>
                              </button>
                            );
                          })
                        )}
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
            <span>
              Click any business function cell to model CISO budget allocation &amp; RTO convergence
            </span>
            <span className="tabular-nums">
              {filteredFunctions.length} plotted functions
            </span>
          </div>
        </div>

        {/* Right: Selected Business Function CISO Budget Inspector */}
        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
          {selectedFn ? (
            <>
              <div className="space-y-4">
                <div className="pb-3 border-b border-slate-800 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-cyan-400">{selectedFn.domain}</span>
                    <span
                      className={`inline-flex items-center gap-1 font-semibold ${
                        selectedFn.hasProjectedRtoGap ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      {selectedFn.hasProjectedRtoGap ? (
                        <AlertTriangle className="w-3 h-3" />
                      ) : (
                        <CheckCircle2 className="w-3 h-3" />
                      )}
                      <span>
                        {selectedFn.hasProjectedRtoGap ? 'RTO AT RISK' : 'RTO TARGET MET'}
                      </span>
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 leading-snug">
                    {selectedFn.name}
                  </h3>
                  <div className="text-[11px] text-slate-400">
                    {selectedFn.doraClassification}
                  </div>
                </div>

                {/* RTO & Outage Impact Comparison */}
                <div className="grid grid-cols-3 gap-2 font-mono">
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <div className="text-[10px] text-slate-400">Target RTO</div>
                    <div className="text-sm font-bold text-cyan-300 tabular-nums mt-0.5">
                      {formatDuration(selectedFn.targetRtoMinutes)}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <div className="text-[10px] text-slate-400">Tested RTO</div>
                    <div
                      className={`text-sm font-bold tabular-nums mt-0.5 ${
                        selectedFn.hasCurrentRtoGap ? 'text-amber-400' : 'text-emerald-400'
                      }`}
                    >
                      {formatDuration(selectedFn.effectiveCurrentRto)}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <div className="text-[10px] text-slate-400">Funded RTO</div>
                    <div
                      className={`text-sm font-bold tabular-nums mt-0.5 ${
                        selectedFn.hasProjectedRtoGap ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      {formatDuration(selectedFn.projectedRtoMinutes)}
                    </div>
                  </div>
                </div>

                {/* Interactive CISO Security Budget Allocation Slider */}
                <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-2.5">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-slate-300 flex items-center gap-1.5 font-semibold">
                      <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Proposed Security Budget</span>
                    </span>
                    <span className="text-cyan-300 font-bold tabular-nums">
                      {formatEurCompact(selectedFn.proposedBudgetEur)} / yr
                    </span>
                  </div>

                  <input
                    type="range"
                    min={selectedFn.currentBudgetEur}
                    max={Math.round(selectedFn.recommendedBudgetEur * 1.4)}
                    step={10_000}
                    value={selectedFn.proposedBudgetEur}
                    onChange={(e) =>
                      setBudgetOverrides((prev) => ({
                        ...prev,
                        [selectedFn.id]: Number(e.target.value),
                      }))
                    }
                    className="w-full accent-cyan-400 cursor-pointer"
                    aria-label={`Adjust proposed security budget for ${selectedFn.name}`}
                  />

                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 tabular-nums">
                    <span>Current: {formatEurCompact(selectedFn.currentBudgetEur)}</span>
                    <span>CISO Rec: {formatEurCompact(selectedFn.recommendedBudgetEur)}</span>
                  </div>
                </div>

                {/* Financial Justification Breakdown */}
                <div className="divide-y divide-slate-800/80 font-mono text-[11px]">
                  <div className="py-1.5 flex items-center justify-between">
                    <span className="text-slate-400">Hourly Outage Cost</span>
                    <span className="text-slate-100 tabular-nums font-semibold">
                      {formatEurCompact(selectedFn.hourlyOutageCostEur)} / hr
                    </span>
                  </div>
                  <div className="py-1.5 flex items-center justify-between">
                    <span className="text-slate-400">Single Outage Exposure</span>
                    <span className="text-amber-300 tabular-nums">
                      {formatEurCompact(selectedFn.singleOutageExposureEur)}
                    </span>
                  </div>
                  <div className="py-1.5 flex items-center justify-between">
                    <span className="text-slate-400">Incremental Ask</span>
                    <span className="text-cyan-300 tabular-nums">
                      +{formatEurCompact(selectedFn.additionalBudget)}
                    </span>
                  </div>
                  <div className="py-1.5 flex items-center justify-between">
                    <span className="text-slate-400">Annual Loss Avoided</span>
                    <span className="text-emerald-400 tabular-nums font-semibold">
                      {formatEurCompact(selectedFn.avoidedAnnualLossEur)}
                    </span>
                  </div>
                  <div className="py-1.5 flex items-center justify-between">
                    <span className="text-slate-400">ROSI / Payback</span>
                    <span className="text-emerald-300 tabular-nums font-bold">
                      {selectedFn.rosiMultiplier}x{' '}
                      {selectedFn.paybackMonths > 0 ? `(${selectedFn.paybackMonths} mo)` : ''}
                    </span>
                  </div>
                </div>

                {/* Engineering Control & Board Rationale */}
                <div className="space-y-1.5 text-xs">
                  <div className="text-[11px] font-mono text-slate-400">
                    Funded Infrastructure Control
                  </div>
                  <div className="text-slate-200 font-medium leading-relaxed">
                    {selectedFn.infrastructureControl}
                  </div>
                  <p className="text-slate-400 text-[11px] leading-relaxed">
                    {selectedFn.budgetJustification}
                  </p>
                </div>
              </div>
            </>
          ) : null}
        </div>
      </div>

      {/* Bottom Chart: CISO Budget Allocation vs. Avoided Annual Outage Loss */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/80 text-xs font-mono">
          <span className="font-bold text-slate-100">
            CISO Budget Justification — Current vs. Proposed Security Allocation &amp; Avoided Outage Loss (€k / yr)
          </span>
          <span className="text-emerald-400 tabular-nums">
            Portfolio ROSI: {portfolioMetrics.portfolioRosi}x
          </span>
        </div>

        <div className="h-60 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={budgetChartData} margin={{ top: 10, right: 16, left: -4, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 10 }} />
              <YAxis stroke="#64748b" tick={{ fontSize: 10.5 }} unit="k" />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#020617',
                  borderColor: '#1e293b',
                  fontSize: '11px',
                  fontFamily: 'monospace',
                }}
              />
              <Legend wrapperStyle={{ fontSize: '11px', fontFamily: 'monospace' }} />
              <Bar dataKey="CurrentBudgetK" name="Current Spend (€k)" fill="#475569" radius={[3, 3, 0, 0]} />
              <Bar dataKey="ProposedBudgetK" name="Proposed CISO Budget (€k)" fill="#22d3ee" radius={[3, 3, 0, 0]} />
              <Bar dataKey="AvoidedLossK" name="Avoided Annual Loss (€k)" fill="#10b981" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
};
