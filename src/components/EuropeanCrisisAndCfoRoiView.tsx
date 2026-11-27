import React, { useMemo, useState } from 'react';
import {
  ShieldAlert,
  TrendingUp,
  Download,
  Cloud,
  CheckCircle2,
  Flame,
  Building2,
  Cpu,
  Lock,
  Landmark,
  Plane,
  Anchor,
  ShieldCheck,
  AlertTriangle,
  Globe,
  ArrowUpRight,
  Layers,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Cell,
} from 'recharts';
import { useFirebase, ExecutiveSectorType } from '../context/FirebaseContext';

interface EuropeanCrisisAndCfoRoiViewProps {
  onSimulateEuropeSurge?: () => void;
  onNavigateToHeatmap?: () => void;
}

type CommandTierId = 'engineers' | 'soc' | 'ciso' | 'csuite_cfo';
type SubViewTab = 'cfo_roi' | 'eu_crisis_chain' | 'aero_maritime_mil';

interface SectorBenchmark {
  id: ExecutiveSectorType;
  label: string;
  mandate: string;
  maxFinePctRevenue: number;
  maxFineFloorEurM: number;
  avgBreachDowntimePctRev: number;
  annualIncidentProbability: number;
  riskReductionWithAegis: number;
  consolidationPct: number;
  ebpfPowerSavingsPerNodeEur: number;
}

const SECTOR_BENCHMARKS: SectorBenchmark[] = [
  {
    id: 'FINANCIAL_DORA',
    label: 'Financial Services & Clearing (DORA)',
    mandate: 'EU DORA (2022/2554) · Art. 19 4h Reporting · Art. 26 TLPT',
    maxFinePctRevenue: 0.02,
    maxFineFloorEurM: 10,
    avgBreachDowntimePctRev: 0.011,
    annualIncidentProbability: 0.28,
    riskReductionWithAegis: 0.74,
    consolidationPct: 0.34,
    ebpfPowerSavingsPerNodeEur: 68,
  },
  {
    id: 'ENERGY_NIS2',
    label: 'Energy Grid & Critical Utilities (NIS2)',
    mandate: 'EU NIS2 Art. 21/23 · Essential Entity · OT/SCADA Separation',
    maxFinePctRevenue: 0.02,
    maxFineFloorEurM: 10,
    avgBreachDowntimePctRev: 0.015,
    annualIncidentProbability: 0.31,
    riskReductionWithAegis: 0.76,
    consolidationPct: 0.32,
    ebpfPowerSavingsPerNodeEur: 82,
  },
  {
    id: 'TELECOM_SUBSEA',
    label: 'Telecom, IXP & Subsea Fiber Operators',
    mandate: 'NIS2 + EU Subsea Resilience · BGP/RPKI · NAP Americas / GCF / SCF',
    maxFinePctRevenue: 0.02,
    maxFineFloorEurM: 10,
    avgBreachDowntimePctRev: 0.013,
    annualIncidentProbability: 0.34,
    riskReductionWithAegis: 0.78,
    consolidationPct: 0.36,
    ebpfPowerSavingsPerNodeEur: 95,
  },
  {
    id: 'INDUSTRIAL_OT',
    label: 'Industrial Manufacturing & Sovereign OT',
    mandate: 'IEC 62443 · NIS2 Important/Essential · Hardware Optical Diode',
    maxFinePctRevenue: 0.014,
    maxFineFloorEurM: 7,
    avgBreachDowntimePctRev: 0.012,
    annualIncidentProbability: 0.25,
    riskReductionWithAegis: 0.72,
    consolidationPct: 0.3,
    ebpfPowerSavingsPerNodeEur: 64,
  },
  {
    id: 'AEROSPACE_MARITIME_MILITARY',
    label: 'Aeronautical, Maritime & Defense Systems',
    mandate: 'DO-326A/ED-202A · IMO/IACS UR E26-27 · NATO STANAG · CNSA 2.0',
    maxFinePctRevenue: 0.02,
    maxFineFloorEurM: 15,
    avgBreachDowntimePctRev: 0.019,
    annualIncidentProbability: 0.36,
    riskReductionWithAegis: 0.75,
    consolidationPct: 0.28,
    ebpfPowerSavingsPerNodeEur: 88,
  },
];

const COMMAND_CHAIN_TIERS: {
  id: CommandTierId;
  roleTitle: string;
  stakeholder: string;
  timeframe: string;
  systemsProtected: string[];
  immediateActions: string[];
  measurableOutcome: string;
}[] = [
  {
    id: 'engineers',
    roleTitle: 'Layer 1 — Network, Kernel & Subsea Engineers',
    stakeholder: 'NetOps · Kernel SRE · OT/SCADA & Subsea Architects',
    timeframe: 'T+0s to T+60s (Line-Rate Autonomous Containment)',
    systemsProtected: [
      'OpenBSD PF, FreeBSD IPFW & Linux eBPF/XDP border clusters (DE-CIX Frankfurt, AMS-IX, LINX London, Paris Sovereign DC)',
      'Transatlantic & Caribbean failover corridors: MAREA, Grace Hopper, EllaLink, NAP of the Americas (Miami MI1), Global Caribbean Fiber (GCF), Southern Caribbean Fiber (SCF), ARCOS-1, AMX-1, SAm-1, Monet, PCCS, MAYA-1, BRUSA',
      'Purdue L0–L3 OT/ICS power/industrial cells via unidirectional hardware optical diodes & ML-KEM-768 PQC tunnels',
    ],
    immediateActions: [
      'Engage XDP kernel-bypass drops at NIC driver level (<1.2µs) to absorb multi-Tbps volumetric DDoS & SYN floods without exhausting CPU or spiking PUE.',
      'Enforce strict BGP RPKI Origin Validation & automatic traffic steering across diverse subsea paths — routing EU Outermost Region sovereign continuity (Guadeloupe/Martinique via GCF & SCF) through NAP of the Americas and EllaLink if North Atlantic or Red Sea routes degrade.',
      'Lock L3.5 Industrial DMZ optical diodes and pin FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65 tunnels to defeat harvest-now-decrypt-later interception.',
    ],
    measurableOutcome: 'Zero packet-drop collateral on critical clearing/grid flows; sub-5s containment before lateral pivot.',
  },
  {
    id: 'soc',
    roleTitle: 'Layer 2 — SOC Analysts, Threat Hunters & Incident Response',
    stakeholder: 'Tier-1/2/3 SOC · DFIR · Purple Team',
    timeframe: 'T+60s to T+15m (Cross-Domain Correlation & Handover)',
    systemsProtected: [
      'Linux eBPF LSM, FreeBSD Capsicum, and Windows ETW/Kernel EDR host fleets',
      'Kubernetes Cilium clusters, Active Directory / IAM identity planes, and API gateways',
      'Global Threat Density Heatmap & SOAR Multi-OS Playbook Orchestrator',
    ],
    immediateActions: [
      'Correlate pan-European hotspots (Frankfurt, Paris, London, Amsterdam, Zurich) on the Global Threat Density Heatmap and verify zero cross-domain bleed to Caribbean/Americas POPs.',
      'Execute verified Zero-Touch SOAR playbooks simultaneously across OpenBSD PF tables, Linux nftables sets, Palo Alto DAGs, and EDR host quarantine VLANs.',
      'Generate Gemini-powered Shift-Handover Incident Briefings and persist them to Firebase Firestore so incoming shifts inherit verified IoCs, containment status, and next priorities.',
    ],
    measurableOutcome: '90% reduction in manual alert triage; MTTD < 4s and MTTC < 15s across heterogeneous OS stacks.',
  },
  {
    id: 'ciso',
    roleTitle: 'Layer 3 — CISO, Risk & Regulatory Compliance',
    stakeholder: 'CISO · DPO · ANSSI / BaFin / ENISA Liaison',
    timeframe: 'T+15m to T+4h (Statutory Reporting & Evidence Sealing)',
    systemsProtected: [
      'DORA (EU 2022/2554) ICT Incident Reporting & Evidence Locker',
      'NIS2 Art. 21/23 CSIRT notification pipeline & ANSSI SecNumCloud sovereign posture',
      'Cryptographic chain-of-custody logs (ML-DSA-65 signed, append-only Firestore audit trail)',
    ],
    immediateActions: [
      'Seal cryptographic DORA Evidence Locker packages with automated uptime, MTTD/MTTC, and remediated CVE attestation ready for the mandatory 4-hour initial notice and 24-hour NIS2 early warning.',
      'Demonstrate continuous TLPT readiness and third-party ICT concentration-risk mitigation across EU + sovereign overseas territories (Guadeloupe/Martinique RUP).',
      'Maintain immutable, role-isolated audit logs in Firestore verifying every containment action for external auditors and regulators.',
    ],
    measurableOutcome: 'Audit-ready statutory filings within minutes instead of weeks; eliminates up to 2% global turnover penalty exposure.',
  },
  {
    id: 'csuite_cfo',
    roleTitle: 'Layer 4 — CEO, Board of Directors & CFO',
    stakeholder: 'CEO · CFO · Audit & Risk Committee',
    timeframe: 'Continuous Financial & Continuity Governance',
    systemsProtected: [
      'Enterprise revenue continuity, sovereign credit/market trust, and cyber-insurance insurability',
      'Capital efficiency across consolidated security tooling and liquid-cooled datacenter OPEX',
      'Board-level legal liability protection under NIS2 Art. 20 management accountability',
    ],
    immediateActions: [
      'Replace 4–6 fragmented single-vendor security point tools (legacy SIEM, separate firewall managers, manual compliance trackers, uncoordinated EDR) with one unified control plane.',
      'Quantify cyber investment in board-native financial terms: Annualized Loss Expectancy (ALE) avoided, avoided downtime hours, avoided DORA/NIS2 statutory fines, and measured eBPF power-efficiency OPEX savings.',
      'Save and compare Board budget scenarios directly in Firestore and export signed executive justification briefs for Audit Committee approval.',
    ],
    measurableOutcome: 'Defensible multi-year ROI (>250% typical modeled return), sub-6 month payback, and quantifiable risk transfer.',
  },
];

const AERO_MARITIME_MIL_GAPS: {
  domain: 'Aeronautical' | 'Maritime' | 'Military-Grade';
  standards: string;
  coveredToday: string;
  whatIsLacking: string[];
  requiredRoadmap: string;
}[] = [
  {
    domain: 'Aeronautical',
    standards: 'DO-326A / ED-202A · DO-356A / ED-203A · EASA Part-IS · ARINC 429 / 664 (AFDX) · ICAO',
    coveredToday:
      'Ground-segment SOC telemetry, airport IT/OT DMZ isolation, satellite RF jamming correlation, and PQC tunnels for airline/ATC terrestrial links.',
    whatIsLacking: [
      'Avionics Bus Protocol Parsers: No native deep inspection for ARINC 429, ARINC 664 Part 7 (AFDX deterministic Ethernet), MIL-STD-1553, or CAN Aerospace frames.',
      'Air-to-Ground Datalink Security: Lacks ACARS, CPDLC, AeroMACS, and ADS-B spoofing/ghost-aircraft kinematic validation (multilateration cross-check).',
      'Certifiable Airborne Partitioning: AegisCore agents run on enterprise Linux/BSD/Windows — not ARINC 653 RTOS (VxWorks 653 / Integrity-178) required for airborne Design Assurance Levels (DAL-A/B).',
      'EFB & Maintenance Loader Attestation: Missing cryptographic signing verification for Electronic Flight Bags (EFBs) and ARINC 615A portable maintenance data loaders.',
    ],
    requiredRoadmap:
      'Deploy AegisCore strictly in Ground/ATC/Maintenance/SATCOM segments first, then integrate passive ARINC 664/ADS-B taps and EASA Part-IS ISMS compliance packs.',
  },
  {
    domain: 'Maritime',
    standards: 'IMO MSC-FAL.1/Circ.3 · IACS UR E26 & UR E27 · IEC 61162 (NMEA 0183/2000) · SOLAS',
    coveredToday:
      'Subsea cable & maritime jamming-zone correlation (Red Sea, Baltic, Hormuz, Caribbean/GCF/SCF), port IT/OT optical diode patterns, and VSAT/Starlink threat cataloging.',
    whatIsLacking: [
      'Bridge & Vessel Bus Decoders: No native NMEA 0183 / NMEA 2000 (CAN), IEC 61162-450 (LightWeight Ethernet), or Modbus/Profibus propulsion & ballast-water controller anomaly engines.',
      'GNSS/AIS Multi-Sensor Fusion: Needs real-time Inertial Navigation System (INS) + Radar + Galileo PRS + atomic holdover cross-checks to detect AIS spoofing and ECDIS chart manipulation.',
      'Intermittent Vessel-to-Shore Sync (VSAT/LEO): Requires store-and-forward autonomous shipboard SOC nodes that enforce zero-trust locally during multi-day SATCOM blackouts.',
      'IACS UR E26/E27 Shipboard Certification: Requires hardware-tested marine type approval (vibration, salt-fog, EMC) for onboard firewall/diode appliances.',
    ],
    requiredRoadmap:
      'Ship ruggedized passive bridge-network TAP + autonomous OpenBSD/eBPF vessel gateway with store-and-forward telemetry and IACS UR E26 compliance mapping.',
  },
  {
    domain: 'Military-Grade',
    standards: 'NATO STANAG 4774/4778 · NSA CNSA 2.0 · FIPS 140-3 L3/L4 · Common Criteria EAL5+ · TEMPEST (SDIP-27)',
    coveredToday:
      'FIPS 203–205 PQC architecture design, hardware optical diode workflow modeling, Zero-Trust microsegmentation, kernel-level eBPF/OpenBSD enforcement, and air-gap deployment posture.',
    whatIsLacking: [
      'Formally Verified Cross-Domain Solutions (CDS): Military multi-level security (Secret <-> Unclassified) requires hardware-enforced, Raise-the-Bar (RTB) evaluated guards — not software-only VLANs.',
      'DDIL Tactical Comms & Tactical Data Links: Needs autonomous operation over Denied, Degraded, Intermittent, and Limited (DDIL) HF/UHF/SATCOM links and Link-16 / VMF / JREAP isolation.',
      'TEMPEST / EMSEC & Hardware Root of Trust: Software alone cannot stop electromagnetic emanation side-channels, supply-chain silicon implants, or physical tamper — requires shielded enclosures, TPM 2.0 / HSM L3+ measured boot, and reproducible air-gapped builds.',
      'Zero-Cloud Sovereign Operation & Accreditation: Production defense enclaves cannot rely on external cloud APIs or external SaaS databases; requires fully local sovereign LLM inference, local immutable ledger, and national accreditation (ANSSI CSPN/SecNumCloud, BSI, NIAP/CSfC).',
    ],
    requiredRoadmap:
      'Package AegisCore as a deterministic, air-gapped sovereign appliance (on-prem HSM + local model + certified hardware optical diode) targeting NATO/EU defense pilots.',
  },
];

function formatEur(val: number): string {
  if (val >= 1_000_000) return `€${(val / 1_000_000).toFixed(2)}M`;
  if (val >= 1_000) return `€${Math.round(val / 1_000).toLocaleString()}k`;
  return `€${Math.round(val).toLocaleString()}`;
}

export const EuropeanCrisisAndCfoRoiView: React.FC<EuropeanCrisisAndCfoRoiViewProps> = ({
  onSimulateEuropeSurge,
  onNavigateToHeatmap,
}) => {
  const { user, signInWithGoogle, savedScenarios, saveExecutiveScenario } = useFirebase();

  const [subTab, setSubTab] = useState<SubViewTab>('cfo_roi');
  const [activeTier, setActiveTier] = useState<CommandTierId>('engineers');

  // CFO Interactive ROI Model State
  const [sector, setSector] = useState<ExecutiveSectorType>('FINANCIAL_DORA');
  const [annualRevenueEurM, setAnnualRevenueEurM] = useState<number>(650);
  const [managedNodes, setManagedNodes] = useState<number>(1200);
  const [legacyToolSpendEurK, setLegacyToolSpendEurK] = useState<number>(520);
  const [scenarioName, setScenarioName] = useState<string>('Pan-EU DORA & Sovereign Resilience Case');

  const [isSavingScenario, setIsSavingScenario] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  const selectedBenchmark = useMemo(
    () => SECTOR_BENCHMARKS.find((b) => b.id === sector) || SECTOR_BENCHMARKS[0],
    [sector]
  );

  // Transparent, auditable CFO Financial Effectiveness Model (Pre-seed analytical estimator)
  const roiMetrics = useMemo(() => {
    const revEur = annualRevenueEurM * 1_000_000;

    // 1. AegisCore Annual Investment (Enterprise Critical Infra tier pricing model)
    const baseMonthly = managedNodes >= 500 ? 11500 : 4800;
    const perNodeMonthly = managedNodes >= 500 ? 11 : 14;
    const aegisAnnualCostEur = Math.round((baseMonthly + managedNodes * perNodeMonthly) * 12 * 0.85);

    // 2. Avoided Breach & Pan-European Downtime Annualized Loss Expectancy (ALE)
    const singleMajorIncidentCost = revEur * selectedBenchmark.avgBreachDowntimePctRev;
    const baselineAle = singleMajorIncidentCost * selectedBenchmark.annualIncidentProbability;
    const avoidedAleEur = Math.round(baselineAle * selectedBenchmark.riskReductionWithAegis);

    // 3. Regulatory Fine Exposure Mitigated (Weighted annual statutory risk under DORA/NIS2)
    const maxStatutoryFine = Math.max(
      revEur * selectedBenchmark.maxFinePctRevenue,
      selectedBenchmark.maxFineFloorEurM * 1_000_000
    );
    // Conservative 3.5% annual enforcement probability during a pan-EU outage, reduced by 75%
    const regulatoryRiskMitigatedEur = Math.round(maxStatutoryFine * 0.035 * 0.75);

    // 4. Legacy Tool Consolidation Savings (SIEM + separate firewall/EDR/compliance tooling)
    const consolidationSavingsEur = Math.round(
      legacyToolSpendEurK * 1_000 * selectedBenchmark.consolidationPct
    );

    // 5. Green Data Center eBPF/XDP CPU & Cooling Energy Savings
    const greenEnergySavingsEur = Math.round(
      managedNodes * selectedBenchmark.ebpfPowerSavingsPerNodeEur
    );

    const totalAnnualBenefitEur =
      avoidedAleEur +
      regulatoryRiskMitigatedEur +
      consolidationSavingsEur +
      greenEnergySavingsEur;

    const netAnnualValueEur = totalAnnualBenefitEur - aegisAnnualCostEur;
    const netRoiPct =
      aegisAnnualCostEur > 0 ? (netAnnualValueEur / aegisAnnualCostEur) * 100 : 0;
    const paybackMonths =
      totalAnnualBenefitEur > 0 ? (aegisAnnualCostEur / totalAnnualBenefitEur) * 12 : 0;
    const threeYearNetValueEur = netAnnualValueEur * 3;

    const chartData = [
      { name: 'AegisCore Cost', amount: Math.round(aegisAnnualCostEur / 1000), color: '#64748b' },
      { name: 'Downtime ALE Saved', amount: Math.round(avoidedAleEur / 1000), color: '#22d3ee' },
      { name: 'DORA/NIS2 Fine Mit.', amount: Math.round(regulatoryRiskMitigatedEur / 1000), color: '#f59e0b' },
      { name: 'Tool Consolidation', amount: Math.round(consolidationSavingsEur / 1000), color: '#34d399' },
      { name: 'eBPF Energy OPEX', amount: Math.round(greenEnergySavingsEur / 1000), color: '#a78bfa' },
    ];

    return {
      aegisAnnualCostEur,
      avoidedAleEur,
      regulatoryRiskMitigatedEur,
      consolidationSavingsEur,
      greenEnergySavingsEur,
      totalAnnualBenefitEur,
      netAnnualValueEur,
      netRoiPct,
      paybackMonths,
      threeYearNetValueEur,
      maxStatutoryFine,
      chartData,
    };
  }, [annualRevenueEurM, managedNodes, legacyToolSpendEurK, selectedBenchmark]);

  const handleSaveScenarioToFirestore = async () => {
    setSaveError(null);
    setSavedNotice(null);
    setIsSavingScenario(true);
    try {
      const id = await saveExecutiveScenario({
        scenarioName: scenarioName.trim() || `${selectedBenchmark.label} ROI Case`,
        sector,
        annualRevenueEurM,
        managedNodes,
        legacyToolSpendEurK,
        aegisAnnualCostEur: roiMetrics.aegisAnnualCostEur,
        totalAnnualBenefitEur: roiMetrics.totalAnnualBenefitEur,
        netRoiPct: roiMetrics.netRoiPct,
        paybackMonths: roiMetrics.paybackMonths,
      });
      setSavedNotice(`Saved to Firebase Firestore (${id})`);
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Unable to save scenario.');
    } finally {
      setIsSavingScenario(false);
    }
  };

  const handleExportCfoBoardCase = () => {
    const md = [
      `# CFO & Board Cybersecurity Investment Justification — ${scenarioName}`,
      `Generated: ${new Date().toISOString()}`,
      `Model Basis: Transparent Analytical TCO / Annualized Loss Expectancy (ALE) Estimator (Pre-Seed MVP)`,
      '',
      `## 1. Organization Profile & Regulatory Mandate`,
      `- **Sector**: ${selectedBenchmark.label}`,
      `- **Regulatory Framework**: ${selectedBenchmark.mandate}`,
      `- **Annual Revenue**: €${annualRevenueEurM.toLocaleString()}M`,
      `- **Protected Infrastructure**: ${managedNodes.toLocaleString()} nodes (Firewalls, Kernel EDR, OT/ICS Gateways)`,
      `- **Current Fragmented Cyber Tooling Spend**: €${legacyToolSpendEurK.toLocaleString()}k / year`,
      '',
      `## 2. Quantified Financial Effectiveness (Annualized)`,
      `- **AegisCore XDR Annual Investment**: ${formatEur(roiMetrics.aegisAnnualCostEur)}`,
      `- **Avoided Breach & Downtime ALE**: ${formatEur(roiMetrics.avoidedAleEur)}`,
      `- **DORA / NIS2 Statutory Penalty Risk Mitigated** (max statutory exposure ${formatEur(roiMetrics.maxStatutoryFine)}): ${formatEur(roiMetrics.regulatoryRiskMitigatedEur)}`,
      `- **Legacy Tool Consolidation Savings**: ${formatEur(roiMetrics.consolidationSavingsEur)}`,
      `- **Green DC eBPF/XDP Energy & Cooling OPEX Reduction**: ${formatEur(roiMetrics.greenEnergySavingsEur)}`,
      `- **Total Annualized Economic Benefit**: ${formatEur(roiMetrics.totalAnnualBenefitEur)}`,
      `- **Modeled 1-Year Net ROI**: ${roiMetrics.netRoiPct.toFixed(0)}%`,
      `- **Estimated Payback Period**: ${roiMetrics.paybackMonths.toFixed(1)} months`,
      `- **3-Year Cumulative Net Value**: ${formatEur(roiMetrics.threeYearNetValueEur)}`,
      '',
      `## 3. Pan-European & Transatlantic Continuity Coverage`,
      `- Line-rate eBPF/XDP + OpenBSD PF/FreeBSD IPFW containment across Frankfurt, Paris, London, Amsterdam, Zurich.`,
      `- Sovereign subsea failover covering MAREA, Grace Hopper, EllaLink, NAP of the Americas (Miami MI1), Global Caribbean Fiber (GCF), Southern Caribbean Fiber (SCF), ARCOS-1, AMX-1, SAm-1, Monet, PCCS, MAYA-1, and BRUSA.`,
      `- Automated DORA 4h Evidence Locker sealing & Gemini SOC shift-handover briefings persisted in Firestore.`,
    ].join('\n');

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-CFO-Board-Case-${sector}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const currentTier =
    COMMAND_CHAIN_TIERS.find((t) => t.id === activeTier) || COMMAND_CHAIN_TIERS[0];

  return (
    <div className="space-y-6">
      {/* Header & Sub-Navigation */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Landmark className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Pan-European Threat Command, CFO Budget Justification &amp; Defense Readiness</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            End-to-end operational defense from kernel engineers to CISO, CEO &amp; CFO — including Caribbean/NAP of the Americas failover, auditable financial ROI justification, and honest Aeronautical/Maritime/Military-Grade gap analysis.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            {(
              [
                { id: 'cfo_roi', label: 'CFO ROI & Budget Case' },
                { id: 'eu_crisis_chain', label: 'Pan-EU Command Chain' },
                { id: 'aero_maritime_mil', label: 'Aero / Maritime / Military' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSubTab(tab.id)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                  subTab === tab.id
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {onSimulateEuropeSurge && (
            <button
              type="button"
              onClick={() => {
                onSimulateEuropeSurge();
                if (onNavigateToHeatmap) onNavigateToHeatmap();
              }}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/45 text-rose-200 text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <Flame className="w-3.5 h-3.5 text-rose-400" />
              <span>Run Pan-EU Threat Drill</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* SUB-TAB 1: CFO BUDGET JUSTIFICATION & FINANCIAL EFFECTIVENESS MODEL */}
      {subTab === 'cfo_roi' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Left 5 Columns: Interactive CFO Assumptions */}
          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
            <div className="border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-emerald-400" />
                <span>CFO Financial Parameters (Analytical Model)</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-1">
                Adjust enterprise scale and sector to generate an auditable Board &amp; CFO budget justification. All figures are transparent analytical projections based on DORA/NIS2 ceilings and operational TCO.
              </p>
            </div>

            <div className="space-y-4 text-xs">
              <div className="space-y-1.5">
                <label className="block text-[11px] font-mono text-slate-400">
                  Board Case Title
                </label>
                <input
                  type="text"
                  value={scenarioName}
                  onChange={(e) => setScenarioName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500/60"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-[11px] font-mono text-slate-400">
                  Regulated Sector &amp; Exposure Profile
                </label>
                <select
                  value={sector}
                  onChange={(e) => setSector(e.target.value as ExecutiveSectorType)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500/60"
                >
                  {SECTOR_BENCHMARKS.map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.label}
                    </option>
                  ))}
                </select>
                <p className="text-[11px] font-mono text-cyan-400">{selectedBenchmark.mandate}</p>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-slate-400">Annual Revenue</span>
                  <span className="text-slate-100 font-bold tabular-nums">
                    €{annualRevenueEurM.toLocaleString()}M
                  </span>
                </div>
                <input
                  type="range"
                  min={50}
                  max={5000}
                  step={50}
                  value={annualRevenueEurM}
                  onChange={(e) => setAnnualRevenueEurM(Number(e.target.value))}
                  className="w-full accent-cyan-400"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-slate-400">Protected Nodes (FW / EDR / OT)</span>
                  <span className="text-slate-100 font-bold tabular-nums">
                    {managedNodes.toLocaleString()} nodes
                  </span>
                </div>
                <input
                  type="range"
                  min={100}
                  max={10000}
                  step={100}
                  value={managedNodes}
                  onChange={(e) => setManagedNodes(Number(e.target.value))}
                  className="w-full accent-cyan-400"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-slate-400">Current Legacy Tool Spend (SIEM/FW/EDR)</span>
                  <span className="text-slate-100 font-bold tabular-nums">
                    €{legacyToolSpendEurK.toLocaleString()}k / yr
                  </span>
                </div>
                <input
                  type="range"
                  min={100}
                  max={3000}
                  step={20}
                  value={legacyToolSpendEurK}
                  onChange={(e) => setLegacyToolSpendEurK(Number(e.target.value))}
                  className="w-full accent-cyan-400"
                />
              </div>
            </div>

            {/* Action Buttons: Export + Save to Firebase */}
            <div className="pt-4 border-t border-slate-800 space-y-2.5">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleExportCfoBoardCase}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Board Case (.md)</span>
                </button>

                {user ? (
                  <button
                    type="button"
                    disabled={isSavingScenario}
                    onClick={() => void handleSaveScenarioToFirestore()}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-emerald-700/70 text-emerald-300 font-semibold text-xs transition-colors disabled:opacity-50"
                  >
                    <Cloud className="w-3.5 h-3.5" />
                    <span>{isSavingScenario ? 'Saving...' : 'Save to Firestore'}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => void signInWithGoogle()}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 font-medium text-xs transition-colors"
                  >
                    <Cloud className="w-3.5 h-3.5" />
                    <span>Sign in to Save</span>
                  </button>
                )}
              </div>

              {savedNotice && (
                <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  <span>{savedNotice}</span>
                </div>
              )}
              {saveError && (
                <div className="text-[11px] font-mono text-rose-400">{saveError}</div>
              )}

              {user && savedScenarios.length > 0 && (
                <div className="pt-2 space-y-1.5">
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Saved CFO Scenarios in Firestore ({savedScenarios.length})
                  </div>
                  <div className="space-y-1.5 max-h-32 overflow-y-auto pr-1">
                    {savedScenarios.slice(0, 4).map((sc) => (
                      <div
                        key={sc.id}
                        className="p-2 rounded bg-slate-950 border border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono"
                      >
                        <span className="text-slate-200 truncate">{sc.scenarioName}</span>
                        <span className="text-emerald-400 shrink-0 tabular-nums">
                          {sc.netRoiPct.toFixed(0)}% ROI · {sc.paybackMonths.toFixed(1)}m
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Right 7 Columns: CFO KPI Strip + Economic Comparison Chart */}
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-5">
            <div className="space-y-5">
              {/* Executive KPIs */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="block text-[10px] uppercase text-slate-500">Annual Investment</span>
                  <span className="block text-lg font-bold text-slate-100 tabular-nums mt-1">
                    {formatEur(roiMetrics.aegisAnnualCostEur)}
                  </span>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="block text-[10px] uppercase text-slate-500">Annual Benefit</span>
                  <span className="block text-lg font-bold text-cyan-300 tabular-nums mt-1">
                    {formatEur(roiMetrics.totalAnnualBenefitEur)}
                  </span>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="block text-[10px] uppercase text-slate-500">Modeled Net ROI</span>
                  <span className="block text-lg font-bold text-emerald-400 tabular-nums mt-1">
                    {roiMetrics.netRoiPct.toFixed(0)}%
                  </span>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="block text-[10px] uppercase text-slate-500">Payback Period</span>
                  <span className="block text-lg font-bold text-amber-300 tabular-nums mt-1">
                    {roiMetrics.paybackMonths.toFixed(1)} mo
                  </span>
                </div>
              </div>

              {/* Cost vs. Quantified Value Bar Chart */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-200">
                    Annualized Cost vs. Quantified Economic Impact (€k / year)
                  </span>
                  <span className="font-mono text-[11px] text-emerald-400 tabular-nums">
                    3-Yr Net Value: {formatEur(roiMetrics.threeYearNetValueEur)}
                  </span>
                </div>
                <div className="h-60 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={roiMetrics.chartData}
                      margin={{ top: 8, right: 12, left: 0, bottom: 8 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                      <XAxis
                        dataKey="name"
                        tick={{ fill: '#94a3b8', fontSize: 10 }}
                        axisLine={{ stroke: '#334155' }}
                        tickLine={false}
                      />
                      <YAxis
                        tick={{ fill: '#94a3b8', fontSize: 10 }}
                        axisLine={false}
                        tickLine={false}
                        tickFormatter={(v) => `€${v}k`}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#020617',
                          borderColor: '#334155',
                          borderRadius: '8px',
                          fontSize: '12px',
                        }}
                        formatter={(value) => [`€${Number(value ?? 0).toLocaleString()}k / yr`, 'Modeled Value']}
                      />
                      <Bar dataKey="amount" radius={[6, 6, 0, 0]} maxBarSize={52}>
                        {roiMetrics.chartData.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* CFO Audit Line-Item Breakdown */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-slate-400">Avoided Downtime ALE</span>
                    <span className="text-cyan-300 font-bold tabular-nums">
                      {formatEur(roiMetrics.avoidedAleEur)}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Sub-5s XDP/SOAR containment prevents multi-day cascading outages across European &amp; transatlantic operations.
                  </p>
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-slate-400">Statutory Fine Shield</span>
                    <span className="text-amber-300 font-bold tabular-nums">
                      {formatEur(roiMetrics.regulatoryRiskMitigatedEur)}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Automated DORA Art. 19 4h evidence sealing against max exposure of {formatEur(roiMetrics.maxStatutoryFine)}.
                  </p>
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-slate-400">Tool Consolidation</span>
                    <span className="text-emerald-300 font-bold tabular-nums">
                      {formatEur(roiMetrics.consolidationSavingsEur)}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Replaces overlapping firewall orchestrators, compliance trackers, and fragmented SIEM connectors.
                  </p>
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-slate-400">Green DC eBPF OPEX</span>
                    <span className="text-purple-300 font-bold tabular-nums">
                      {formatEur(roiMetrics.greenEnergySavingsEur)}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Hardware/XDP packet offload lowers datacenter CPU thermal draw and cooling PUE across all managed nodes.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 2: PAN-EUROPEAN CRISIS COMMAND CHAIN (ENGINEERS -> SOC -> CISO -> C-SUITE) */}
      {subTab === 'eu_crisis_chain' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
            {COMMAND_CHAIN_TIERS.map((tier, idx) => {
              const active = tier.id === activeTier;
              return (
                <button
                  key={tier.id}
                  type="button"
                  onClick={() => setActiveTier(tier.id)}
                  className={`p-3.5 rounded-xl border text-left transition-colors space-y-1 ${
                    active
                      ? 'bg-cyan-500/12 border-cyan-500/50 text-slate-100'
                      : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="text-[10px] font-mono uppercase text-cyan-400">
                    Tier 0{idx + 1} · {tier.timeframe.split(' ')[0]}
                  </div>
                  <div className="text-xs font-bold leading-snug">{tier.roleTitle}</div>
                  <div className="text-[11px] text-slate-400 truncate">{tier.stakeholder}</div>
                </button>
              );
            })}
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-4 border-b border-slate-800">
              <div>
                <h3 className="text-base font-bold text-slate-100">{currentTier.roleTitle}</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  {currentTier.stakeholder} · Response Window: <span className="text-cyan-300 font-mono">{currentTier.timeframe}</span>
                </p>
              </div>
              <div className="text-xs font-mono text-emerald-400 max-w-sm md:text-right">
                {currentTier.measurableOutcome}
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
                <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-2">
                  <Layers className="w-3.5 h-3.5" />
                  <span>Protected Systems &amp; Subsea Corridors</span>
                </h4>
                <ul className="space-y-2 text-xs text-slate-200 leading-relaxed list-disc pl-4 marker:text-cyan-400">
                  {currentTier.systemsProtected.map((sys, i) => (
                    <li key={i}>{sys}</li>
                  ))}
                </ul>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
                <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-rose-300 flex items-center gap-2">
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                  <span>Coordinated Pan-European Response Playbook</span>
                </h4>
                <ol className="space-y-2 text-xs text-slate-200 leading-relaxed list-decimal pl-4 marker:text-rose-400 marker:font-mono">
                  {currentTier.immediateActions.map((act, i) => (
                    <li key={i}>{act}</li>
                  ))}
                </ol>
              </div>
            </div>

            {/* Transatlantic & EU Outermost Region Caribbean Fiber Continuity Banner */}
            <div className="p-4 rounded-lg bg-slate-950 border border-cyan-900/60 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
              <div className="flex items-start gap-2.5">
                <Globe className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold text-slate-100">
                    Transatlantic &amp; EU Outermost Region Failover (Guadeloupe / Martinique ↔ NAP of the Americas)
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Under a coordinated European backbone or subsea disruption, AegisCore enforces RPKI-verified failover through <strong className="text-slate-200">Global Caribbean Fiber (GCF)</strong>, <strong className="text-slate-200">Southern Caribbean Fiber (SCF)</strong>, and <strong className="text-slate-200">NAP of the Americas (Equinix MI1)</strong> cables (ARCOS-1, AMX-1, SAm-1, Monet, PCCS, MAYA-1, BRUSA) paired with EllaLink &amp; MAREA.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: AERONAUTICAL, MARITIME & MILITARY-GRADE GAP ANALYSIS */}
      {subTab === 'aero_maritime_mil' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            {AERO_MARITIME_MIL_GAPS.map((item) => {
              const Icon =
                item.domain === 'Aeronautical'
                  ? Plane
                  : item.domain === 'Maritime'
                  ? Anchor
                  : ShieldCheck;
              const accentText =
                item.domain === 'Aeronautical'
                  ? 'text-sky-400'
                  : item.domain === 'Maritime'
                  ? 'text-cyan-400'
                  : 'text-amber-400';

              return (
                <div
                  key={item.domain}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-4">
                    <div className="pb-3 border-b border-slate-800 space-y-1">
                      <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                        <Icon className={`w-4 h-4 ${accentText} shrink-0`} />
                        <span>{item.domain} Cyber Readiness</span>
                      </h3>
                      <p className="text-[11px] font-mono text-slate-400">{item.standards}</p>
                    </div>

                    <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-900/50 space-y-1 text-xs">
                      <div className="text-[10px] font-mono uppercase text-emerald-400 font-semibold">
                        Covered in Current Architecture
                      </div>
                      <p className="text-slate-300 leading-relaxed">{item.coveredToday}</p>
                    </div>

                    <div className="space-y-2">
                      <div className="text-[10px] font-mono uppercase text-amber-400 font-semibold flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>What Is Lacking (Engineering Gaps)</span>
                      </div>
                      <ul className="space-y-2 text-xs text-slate-300 leading-relaxed list-disc pl-4 marker:text-amber-400">
                        {item.whatIsLacking.map((gap, i) => (
                          <li key={i}>{gap}</li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  <div className="pt-3 border-t border-slate-800 text-xs">
                    <span className="block text-[10px] font-mono uppercase text-cyan-400 mb-1">
                      Hardening Path
                    </span>
                    <p className="text-slate-300 leading-relaxed">{item.requiredRoadmap}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
