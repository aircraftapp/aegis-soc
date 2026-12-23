import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Building2,
  Calculator,
  Check,
  CheckCircle2,
  Cloud,
  Download,
  FileText,
  Landmark,
  Lock,
  Scale,
  ShieldCheck,
} from 'lucide-react';
import { useFirebase } from '../context/FirebaseContext';

export type ExecutivePlanId =
  | 'soc_starter'
  | 'sovereign_enterprise'
  | 'critical_infra_mssp';

export type ExecutiveBillingCycle = 'annual' | 'pilot_90d' | 'monthly';

interface CisoExecutiveConversionSectionProps {
  onProceedToCheckout: (config: {
    planId: ExecutivePlanId;
    nodeCount: number;
    billingCycle: ExecutiveBillingCycle;
  }) => void;
  onOpenSecurityConsole: () => void;
}

type StakeholderRoleId = 'ciso' | 'cfo' | 'ceo' | 'procurement';

interface ReplacedToolOption {
  id: string;
  label: string;
  annualSpendEur: number;
}

const REPLACED_TOOLS: ReplacedToolOption[] = [
  { id: 'siem', label: 'Legacy SIEM & Log Ingestion', annualSpendEur: 68000 },
  { id: 'fw_mgr', label: 'Multi-Vendor Firewall Manager', annualSpendEur: 42000 },
  { id: 'pam', label: 'Privileged Access Bastion', annualSpendEur: 36000 },
  { id: 'ot_ndr', label: 'OT / NDR Sensor Licensing', annualSpendEur: 54000 },
  { id: 'audit', label: 'External NIS2 / DORA Audit Prep', annualSpendEur: 45000 },
];

const STAKEHOLDER_BRIEFS: Record<
  StakeholderRoleId,
  {
    tabLabel: string;
    roleTitle: string;
    decisionQuestion: string;
    executiveAnswer: string;
    proofMetrics: Array<{ label: string; value: string; context: string }>;
    deliverables: string[];
    recommendedCycle: ExecutiveBillingCycle;
    ctaLabel: string;
  }
> = {
  ciso: {
    tabLabel: 'CISO / RSSI',
    roleTitle: 'Chief Information Security Officer & RSSI',
    decisionQuestion: 'How fast do we close NIS2, DORA, and multi-OS firewall gaps without adding headcount?',
    executiveAnswer:
      'Replace fragmented SIEM connectors, firewall policy consoles, and manual audit spreadsheets with one sovereign command plane. Deploy in under 14 days via read-only telemetry first, then enable sub-second SOAR containment and ANSSI-aligned evidence exports.',
    proofMetrics: [
      { label: 'Multi-Tenant Fleet Scale', value: '15,000+ Nodes', context: 'VRF / 24-bit VNI isolation with 3-wave canary rollout' },
      { label: 'Containment Convergence', value: '< 1.2 sec', context: 'Automated nftables / PF / NSX-T / VXLAN / GENEVE push' },
      { label: 'Sovereign Stack Coverage', value: '14 ANSSI / LPM', context: 'Stormshield, HarfangLab, WALLIX, Gatewatcher, SecNumCloud' },
    ],
    deliverables: [
      'Hyperscale +15,000 multi-tenant firewall control plane with interactive D3 Geo-IP threat origin maps, VXLAN (UDP/4789) & GENEVE (UDP/6081) TLV decapsulation diagrams, and IT/DMZ/OT zone filtering',
      'Zero Trust SPIFFE workload agents, automated multi-OS ransomware SOAR playbooks, plus live CyberArk, ANSSI/BSI WALLIX Bastion v3, Illumio Core PCE v2 & VMware NSX-T 4.2 / Avi WAF sync',
      'One-click Open Group ArchiMate 3.1 Open Exchange XML (.archimate.xml) & standalone vector SVG exports across all firewall, VXLAN/GENEVE, Purdue OT, and SOAR diagrams alongside SHA-256 audit packs',
    ],
    recommendedCycle: 'pilot_90d',
    ctaLabel: 'Start 90-Day CISO Pilot (100% Credited)',
  },
  cfo: {
    tabLabel: 'CFO / Finance',
    roleTitle: 'Chief Financial Officer & Treasury',
    decisionQuestion: 'What is the hard payback period, license predictability, and regulatory balance-sheet impact?',
    executiveAnswer:
      'AegisCore consolidates 3 to 5 overlapping security subscriptions into one transparent per-node license with server-verified pricing, a 15% annual discount, and a 90-day pilot fee credited 100% toward your annual agreement—eliminating surprise overage bills.',
    proofMetrics: [
      { label: 'Typical License Consolidation', value: '35% – 52%', context: 'Versus separate SIEM + PAM + NDR + audit suites' },
      { label: 'NIS2 / DORA Penalty Ceiling', value: '€10M / 2% Rev', context: 'Continuous audit trail reduces enforcement exposure' },
      { label: 'Annual Commitment Discount', value: '15% Fixed', context: 'Plus 100% pilot fee credit on annual conversion' },
    ],
    deliverables: [
      'Server-authoritative pricing in EUR, USD, CHF, or GBP with signed JSON/PDF receipts',
      'Direct SEPA Instant, SEPA B2B Direct Debit, Chorus Pro B2G, SWIFT Net-30, or Stripe SAQ-A',
      'Downloadable Board & Investment Committee business case saved to your cloud account',
    ],
    recommendedCycle: 'annual',
    ctaLabel: 'Lock 15% Annual Savings at Checkout',
  },
  ceo: {
    tabLabel: 'CEO & Board',
    roleTitle: 'Chief Executive Officer & Audit Committee',
    decisionQuestion: 'Are our directors personally protected under NIS2 management liability and DORA oversight?',
    executiveAnswer:
      'EU NIS2 Article 20 and DORA hold management bodies directly accountable for cyber risk oversight. AegisCore generates cryptographic proof of continuous control testing, incident response lead times, and cyber-insurance underwriting readiness for every board pack.',
    proofMetrics: [
      { label: 'Board Liability Evidence', value: 'SHA-256 Sealed', context: 'Immutable timestamps for NIS2 Art. 20 & DORA Art. 5' },
      { label: 'Cyber Insurance Readiness', value: '5 / 5 Controls', context: 'MFA, EDR, WORM backups, PAM, and ZTNA documented' },
      { label: 'Sovereign Jurisdiction', value: 'EU / SecNumCloud', context: 'Zero non-EU extraterritorial data custody exposure' },
    ],
    deliverables: [
      'Monthly executive posture summaries and board-ready DORA resilience dossiers',
      'Judicially admissible forensic chain-of-custody vault (eIDAS / ISO 27037)',
      'Zero vendor lock-in with transparent open-source SBOM and EU hosting options',
    ],
    recommendedCycle: 'annual',
    ctaLabel: 'Authorize Enterprise Subscription',
  },
  procurement: {
    tabLabel: 'Procurement & Legal',
    roleTitle: 'General Counsel, DPO & Enterprise Procurement',
    decisionQuestion: 'Can AegisCore pass vendor security review, GDPR DPA, and public-sector billing quickly?',
    executiveAnswer:
      'Every contract ships with a pre-aligned GDPR Article 28 Data Processing Agreement, PCI-DSS v4.0.1 SAQ-A payment boundary attestation (zero raw card data stored), ISO 27001 / HDS / LPM control matrices, and native Chorus Pro Factur-X invoicing.',
    proofMetrics: [
      { label: 'Payment Security Scope', value: 'PCI-DSS SAQ-A', context: 'Zero PAN/CVV ever touches AegisCore servers' },
      { label: 'Public-Sector Invoicing', value: 'Chorus Pro B2G', context: 'DGFiP / AIFE Factur-X & Mandat Administratif' },
      { label: 'Standard Legal Turnaround', value: '< 5 Bus. Days', context: 'Pre-packaged Mutual NDA, DPA & SLA Annex' },
    ],
    deliverables: [
      'Pre-populated Security & Compliance Diligence Packet (JSON/TXT download below)',
      'Purchase Order (PO), VAT / SIRET, and Chorus Pro Service Code capture at checkout',
      'Signed cryptographic settlement order issued immediately for ERP ingestion',
    ],
    recommendedCycle: 'pilot_90d',
    ctaLabel: 'Generate PO / Settlement Order Now',
  },
};

export const CisoExecutiveConversionSection: React.FC<
  CisoExecutiveConversionSectionProps
> = ({ onProceedToCheckout, onOpenSecurityConsole }) => {
  const { user, signInWithGoogle, saveExecutiveScenario } = useFirebase();
  const [activeRole, setActiveRole] = useState<StakeholderRoleId>('ciso');
  const [annualRevenueEurM, setAnnualRevenueEurM] = useState<number>(450);
  const [managedNodes, setManagedNodes] = useState<number>(350);
  const [selectedTools, setSelectedTools] = useState<string[]>([
    'siem',
    'fw_mgr',
    'audit',
  ]);
  const [selectedCycle, setSelectedCycle] = useState<ExecutiveBillingCycle>('annual');
  const [isSavingScenario, setIsSavingScenario] = useState<boolean>(false);
  const [savedScenarioId, setSavedScenarioId] = useState<string | null>(null);
  const [diligenceDownloaded, setDiligenceDownloaded] = useState<string | null>(null);

  const activeBrief = STAKEHOLDER_BRIEFS[activeRole];

  const toggleTool = (id: string) => {
    setSelectedTools((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  // Server-aligned pricing & ROI calculation
  const economics = useMemo(() => {
    const recommendedPlanId: ExecutivePlanId =
      managedNodes >= 750
        ? 'critical_infra_mssp'
        : managedNodes >= 100
          ? 'sovereign_enterprise'
          : 'soc_starter';

    const planSpec =
      recommendedPlanId === 'critical_infra_mssp'
        ? { name: 'Critical Infrastructure & OT MSSP', base: 11500, perNode: 11 }
        : recommendedPlanId === 'sovereign_enterprise'
          ? { name: 'Sovereign Enterprise SOC & PQC', base: 4800, perNode: 14 }
          : { name: 'SOC Essentials & NIS2 / RéCyF', base: 1490, perNode: 9 };

    const monthlySubtotalEur = planSpec.base + managedNodes * planSpec.perNode;
    const annualLicenseEur = Math.round(monthlySubtotalEur * 12 * 0.85);
    const pilot90dEur = Math.round(monthlySubtotalEur * 3 * 0.9);

    const scaleFactor = Math.max(0.75, Math.min(3.5, managedNodes / 300));
    const toolConsolidationSavingsEur = Math.round(
      REPLACED_TOOLS.filter((t) => selectedTools.includes(t.id)).reduce(
        (acc, t) => acc + t.annualSpendEur,
        0
      ) * scaleFactor
    );

    // Conservative modeled downtime & audit labor avoidance proportional to estate size
    const operationalEfficiencySavingsEur = Math.round(
      38000 + managedNodes * 85 + annualRevenueEurM * 110
    );
    const totalAnnualBenefitEur =
      toolConsolidationSavingsEur + operationalEfficiencySavingsEur;
    const netAnnualValueEur = totalAnnualBenefitEur - annualLicenseEur;
    const netRoiPct =
      annualLicenseEur > 0
        ? Math.round((netAnnualValueEur / annualLicenseEur) * 100)
        : 0;
    const paybackMonths =
      totalAnnualBenefitEur > 0
        ? Number(((annualLicenseEur / totalAnnualBenefitEur) * 12).toFixed(1))
        : 12;

    // Statutory NIS2 ceiling: max(€10M, 2% global turnover)
    const nis2MaxFineEurM = Math.max(10, Number((annualRevenueEurM * 0.02).toFixed(1)));

    return {
      recommendedPlanId,
      planName: planSpec.name,
      monthlySubtotalEur,
      annualLicenseEur,
      pilot90dEur,
      toolConsolidationSavingsEur,
      operationalEfficiencySavingsEur,
      totalAnnualBenefitEur,
      netAnnualValueEur,
      netRoiPct,
      paybackMonths,
      nis2MaxFineEurM,
    };
  }, [annualRevenueEurM, managedNodes, selectedTools]);

  const handleDownloadBoardMemo = () => {
    const today = new Date().toISOString().slice(0, 10);
    const replacedNames = REPLACED_TOOLS.filter((t) =>
      selectedTools.includes(t.id)
    ).map((t) => `  - ${t.label}`);

    const memo = [
      'AEGISCORE EXECUTIVE INVESTMENT & PROCUREMENT BRIEF',
      `Date: ${today} | Audience: CISO, CFO, CEO & Audit Committee`,
      '====================================================================',
      '',
      '1. RECOMMENDED COMMERCIAL TIER & FAST-TRACK TERMS',
      `   Recommended Plan: ${economics.planName}`,
      `   Protected Estate: ${managedNodes.toLocaleString()} nodes / firewalls / endpoints`,
      `   Annual Subscription (15% discount applied): EUR ${economics.annualLicenseEur.toLocaleString()} / year`,
      `   90-Day Paid Executive Pilot (100% credited to annual): EUR ${economics.pilot90dEur.toLocaleString()}`,
      `   Payment Rails: Stripe PCI-DSS SAQ-A, SEPA Instant, SEPA B2B, Chorus Pro B2G, SWIFT Net-30 PO`,
      '',
      '2. QUANTIFIED FINANCIAL & RISK RETURN',
      `   Enterprise Annual Revenue Input: EUR ${annualRevenueEurM.toLocaleString()}M`,
      `   Legacy Tool Consolidation Savings: EUR ${economics.toolConsolidationSavingsEur.toLocaleString()} / year`,
      `   Audit & Downtime Compression Value: EUR ${economics.operationalEfficiencySavingsEur.toLocaleString()} / year`,
      `   Total Modeled Annual Benefit: EUR ${economics.totalAnnualBenefitEur.toLocaleString()} / year`,
      `   Projected Net ROI: ${economics.netRoiPct}% | Estimated Payback: ${economics.paybackMonths} months`,
      `   NIS2 Statutory Fine Ceiling Addressed: EUR ${economics.nis2MaxFineEurM}M (Art. 34)`,
      '',
      '3. CONSOLIDATED SECURITY STACK SCOPE',
      ...(replacedNames.length > 0 ? replacedNames : ['  - Unified Sovereign SOC & Compliance Augmentation']),
      '',
      '4. REGULATORY & PROCUREMENT ASSURANCE',
      '   - Aligned with EU NIS2 (2022/2555), DORA (2022/2554), ISO 27001/27005, ISA 62443 OT/ICS, EBIOS-RM, HDS, HIPAA, France LPM',
      '   - Scales to +15,000 multi-tenant firewalls across isolated VRFs/VNIs with 3-wave canary rollout, D3 Geo-IP threat origin maps & VXLAN (UDP/4789) / GENEVE (UDP/6081) TLV decapsulation',
      '   - Includes Zero Trust SPIFFE workload agents, Purdue L0-L5 IT/DMZ/OT microsegmentation, 1-Click RFC 7999 BGP RTBH (65535:666 -> Null0) & multi-OS ransomware containment SOAR',
      '   - Live CyberArk, WALLIX Bastion (ANSSI CSPN / BSI BSZ), Illumio Core PCE v2 PAM/microsegmentation connectors & VMware NSX-T 4.2 / Avi 30.2 fleet policy sync',
      '   - Native Open Group ArchiMate 3.1 Open Exchange XML (.archimate.xml) & standalone Vector SVG exports for all architecture, VXLAN/GENEVE, Purdue OT, PAM, TOGAF & threat diagrams',
      '   - 14 pre-built ANSSI Visa / CSPN / SecNumCloud 3.2 approved software connectors + Post-Quantum HSM-as-a-Service (FIPS 203-206)',
      '   - Zero raw card data stored (PCI-DSS v4.0.1 SAQ-A); GDPR Art. 28 DPA & Mutual NDA ready',
      '   - Deployment to first live telemetry in < 14 days with zero firewall rip-and-replace',
      '',
      'Next Step: Authorize 90-Day Pilot or Annual License directly at #investors-billing.',
    ].join('\n');

    const blob = new Blob([memo], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_c_suite_board_approval_memo_${today}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleSaveBusinessCaseToCloud = async () => {
    setIsSavingScenario(true);
    try {
      let activeUser = user;
      if (!activeUser) {
        activeUser = await signInWithGoogle();
      }
      if (!activeUser || !activeUser.emailVerified) return;

      const scenarioId = await saveExecutiveScenario({
        scenarioName: `${activeBrief.tabLabel} Case · ${managedNodes} nodes (${economics.planName})`,
        sector: 'FINANCIAL_DORA',
        annualRevenueEurM,
        managedNodes,
        legacyToolSpendEurK: Math.round(economics.toolConsolidationSavingsEur / 1000),
        aegisAnnualCostEur: economics.annualLicenseEur,
        totalAnnualBenefitEur: economics.totalAnnualBenefitEur,
        netRoiPct: economics.netRoiPct,
        paybackMonths: economics.paybackMonths,
      });
      setSavedScenarioId(scenarioId);
    } catch {
      // Handled by FirebaseContext error boundary / state
    } finally {
      setIsSavingScenario(false);
    }
  };

  const handleDownloadDiligencePack = (packKey: string, title: string) => {
    const payload = {
      document: title,
      pack_id: packKey,
      issued_at_utc: new Date().toISOString(),
      vendor: 'AegisCore Systems (Sovereign EU Cybersecurity)',
      compliance_alignment: [
        'EU NIS2 Directive (2022/2555) Art. 20, 21, 23',
        'EU DORA Regulation (2022/2554)',
        'ISO/IEC 27001:2022 · ISO/IEC 27005 · EBIOS-RM',
        'ANSSI Visa de Sécurité (CSPN / Qualification) & SecNumCloud 3.2 Architecture',
        'France LPM (OIV / SIIV / PDIS) · HDS · HIPAA',
      ],
      commercial_terms: {
        pilot_program: '90-Day Paid Executive Pilot — 100% credited toward annual agreement',
        annual_discount: '15% annual commitment reduction',
        payment_rails: [
          'Stripe Hosted Checkout (PCI-DSS v4.0.1 SAQ-A)',
          'SEPA Instant (ISO 20022 SCT Inst)',
          'SEPA B2B Direct Debit (RUM Mandate)',
          'Chorus Pro B2G (DGFiP / AIFE Factur-X)',
          'SWIFT Corporate Wire (Net-30 Purchase Order)',
        ],
        data_protection: 'GDPR Art. 28 DPA, EU Data Residency, Zero Extraterritorial Custody',
      },
      sla_guarantees: {
        onboarding_to_telemetry: '< 14 calendar days',
        enterprise_uptime: '99.95% – 99.99% SLA',
        critical_incident_response: '24/7 Sovereign CSIRT',
      },
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_${packKey}_diligence_packet.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDiligenceDownloaded(packKey);
    setTimeout(() => setDiligenceDownloaded(null), 2500);
  };

  return (
    <section
      id="executive-roi"
      className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10"
    >
      {/* Section Header + Role Switcher */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="max-w-2xl space-y-2.5">
          <p className="text-xs font-mono text-emerald-400 font-semibold">
            Executive Decision &amp; Fast-Track Procurement Suite · CISO · CFO · CEO · Legal
          </p>
          <h2
            className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
            style={{ textWrap: 'balance' }}
          >
            Built to Pass Board Approval, CFO Payback Review, and Security Diligence in Days
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Model your tool-consolidation savings, inspect role-specific regulatory proof, and move
            straight to a server-verified 90-day paid pilot (100% credited to annual) or annual PO.
          </p>
        </div>

        {/* Stakeholder Role Segmented Control */}
        <div
          role="tablist"
          aria-label="Executive stakeholder perspectives"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg shrink-0"
        >
          {(Object.keys(STAKEHOLDER_BRIEFS) as StakeholderRoleId[]).map((roleKey) => {
            const active = activeRole === roleKey;
            return (
              <button
                key={roleKey}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveRole(roleKey)}
                className={`px-3 py-1.5 rounded-md text-xs font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-cyan-400 text-slate-950 font-bold'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {STAKEHOLDER_BRIEFS[roleKey].tabLabel}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Executive Split: Role Business Case (Left 5 cols) + Interactive ROI & Fast-Track Calculator (Right 7 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Role-Specific C-Suite Decision Card */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/60 p-6 flex flex-col justify-between space-y-6">
          <div className="space-y-4">
            <div className="space-y-1">
              <div className="text-xs font-mono text-cyan-400 font-semibold">
                {activeBrief.roleTitle}
              </div>
              <h3 className="text-lg font-bold text-slate-100 leading-snug">
                {activeBrief.decisionQuestion}
              </h3>
            </div>

            <p className="text-sm text-slate-300 leading-relaxed">
              {activeBrief.executiveAnswer}
            </p>

            {/* Quantified Proof Adjacent to Claim */}
            <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-1 gap-3 pt-2 border-t border-slate-800">
              {activeBrief.proofMetrics.map((metric) => (
                <div
                  key={metric.label}
                  className="flex items-baseline justify-between gap-3 py-2 border-b border-slate-800/60 last:border-b-0"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-200">{metric.label}</div>
                    <div className="text-[11px] text-slate-400">{metric.context}</div>
                  </div>
                  <div className="text-sm font-bold font-mono tabular-nums text-emerald-400 whitespace-nowrap shrink-0">
                    {metric.value}
                  </div>
                </div>
              ))}
            </div>

            <ul className="space-y-2 pt-2 text-xs text-slate-300 leading-relaxed">
              {activeBrief.deliverables.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <Check className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() =>
                onProceedToCheckout({
                  planId: economics.recommendedPlanId,
                  nodeCount: managedNodes,
                  billingCycle: activeBrief.recommendedCycle,
                })
              }
              className="px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
            >
              <span>{activeBrief.ctaLabel}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              onClick={onOpenSecurityConsole}
              className="text-xs font-medium text-slate-300 hover:text-cyan-300 underline underline-offset-4 cursor-pointer whitespace-nowrap"
            >
              Inspect Live Console
            </button>
          </div>
        </div>

        {/* Right: Interactive CFO / CISO ROI & Payback Calculator */}
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/60 p-6 flex flex-col justify-between space-y-6">
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-sm font-bold text-slate-100">
                <Calculator className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>C-Suite Budget Consolidation &amp; Payback Calculator</span>
              </div>
              <span className="text-xs font-mono text-slate-400">
                Recommended: <strong className="text-cyan-300">{economics.planName}</strong>
              </span>
            </div>

            {/* Sliders */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-5 text-xs font-mono">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label htmlFor="ciso-roi-revenue" className="text-slate-300">
                    Annual Revenue (€M)
                  </label>
                  <span className="text-cyan-300 font-bold tabular-nums">
                    €{annualRevenueEurM.toLocaleString()}M
                  </span>
                </div>
                <input
                  id="ciso-roi-revenue"
                  type="range"
                  min={25}
                  max={5000}
                  step={25}
                  value={annualRevenueEurM}
                  onChange={(e) => setAnnualRevenueEurM(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
                <div className="flex justify-between text-[11px] text-slate-500 tabular-nums">
                  <span>€25M</span>
                  <span>NIS2 Fine Cap: €{economics.nis2MaxFineEurM}M</span>
                  <span>€5,000M</span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label htmlFor="ciso-roi-nodes" className="text-slate-300">
                    Protected Nodes &amp; Firewalls
                  </label>
                  <span className="text-cyan-300 font-bold tabular-nums">
                    {managedNodes.toLocaleString()} nodes
                  </span>
                </div>
                <input
                  id="ciso-roi-nodes"
                  type="range"
                  min={50}
                  max={15000}
                  step={50}
                  value={managedNodes}
                  onChange={(e) => setManagedNodes(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
                <div className="flex justify-between text-[11px] text-slate-500 tabular-nums">
                  <span>50 nodes</span>
                  <span>Auto-scales to Hyperscale MSSP</span>
                  <span>15,000 nodes</span>
                </div>
              </div>
            </div>

            {/* Legacy Point-Tools Replaced */}
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">
                Legacy Point-Tools &amp; Audit Spend Replaced by AegisCore
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {REPLACED_TOOLS.map((tool) => {
                  const checked = selectedTools.includes(tool.id);
                  return (
                    <button
                      key={tool.id}
                      type="button"
                      onClick={() => toggleTool(tool.id)}
                      className={`px-3 py-2 rounded-lg border text-left text-xs transition-colors flex items-center justify-between gap-2 cursor-pointer ${
                        checked
                          ? 'bg-cyan-950/35 border-cyan-600/80 text-slate-100'
                          : 'bg-slate-950/70 border-slate-800 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <span className="truncate">{tool.label}</span>
                      <span
                        className={`w-4 h-4 rounded border flex items-center justify-center shrink-0 ${
                          checked
                            ? 'bg-cyan-400 border-cyan-400 text-slate-950'
                            : 'border-slate-700'
                        }`}
                      >
                        {checked && <Check className="w-3 h-3" />}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* 4-Metric Financial Output Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-slate-800 font-mono tabular-nums">
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1">
                <div className="text-[11px] text-slate-400">Annual License</div>
                <div className="text-base font-bold text-slate-100">
                  €{economics.annualLicenseEur.toLocaleString()}
                </div>
                <div className="text-[10.5px] text-cyan-400">
                  90-day pilot: €{economics.pilot90dEur.toLocaleString()}
                </div>
              </div>

              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1">
                <div className="text-[11px] text-slate-400">Annual Value</div>
                <div className="text-base font-bold text-emerald-400">
                  €{economics.totalAnnualBenefitEur.toLocaleString()}
                </div>
                <div className="text-[10.5px] text-slate-400">
                  Tools + downtime avoided
                </div>
              </div>

              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1">
                <div className="text-[11px] text-slate-400">Projected ROI</div>
                <div className="text-base font-bold text-cyan-300">
                  {economics.netRoiPct > 0 ? `+${economics.netRoiPct}%` : `${economics.netRoiPct}%`}
                </div>
                <div className="text-[10.5px] text-slate-400">
                  Payback in {economics.paybackMonths} mo
                </div>
              </div>

              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1">
                <div className="text-[11px] text-slate-400">NIS2 Exposure</div>
                <div className="text-base font-bold text-amber-400">
                  €{economics.nis2MaxFineEurM}M
                </div>
                <div className="text-[10.5px] text-slate-400">
                  Statutory ceiling covered
                </div>
              </div>
            </div>
          </div>

          {/* Action Bar: Choose Term & Pre-Fill Checkout / Export Memo / Save to Firestore */}
          <div className="pt-4 border-t border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div
                role="group"
                aria-label="Preferred commitment term"
                className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
              >
                {(
                  [
                    { id: 'pilot_90d', label: '90-Day Pilot (100% Credit)' },
                    { id: 'annual', label: 'Annual (-15%)' },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setSelectedCycle(opt.id)}
                    className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      selectedCycle === opt.id
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={() =>
                  onProceedToCheckout({
                    planId: economics.recommendedPlanId,
                    nodeCount: managedNodes,
                    billingCycle: selectedCycle,
                  })
                }
                className="px-4 py-2.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <span>Pre-Fill Checkout &amp; Authorize</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
              <div className="flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={handleDownloadBoardMemo}
                  className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5 shrink-0" />
                  <span>Download Board Approval Memo (.txt)</span>
                </button>
                <button
                  type="button"
                  disabled={isSavingScenario}
                  onClick={() => void handleSaveBusinessCaseToCloud()}
                  className="text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  <Cloud className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>
                    {isSavingScenario
                      ? 'Saving to Firestore...'
                      : user
                        ? 'Save Business Case to Cloud'
                        : 'Sign in with Google to Save Quote'}
                  </span>
                </button>
              </div>
              {savedScenarioId && (
                <span className="text-emerald-400 inline-flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  <span>Saved ({savedScenarioId})</span>
                </span>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Fast-Track Procurement & Security Diligence Packet Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          {
            key: 'pilot_credit_terms',
            icon: ShieldCheck,
            accent: 'text-emerald-400',
            title: '01. 90-Day Pilot Credit',
            body: 'Fits discretionary CISO approval authority; 100% of pilot fees credit toward Year 1 annual subscription.',
          },
          {
            key: 'anssi_nis2_dora_pack',
            icon: Lock,
            accent: 'text-cyan-400',
            title: '02. ANSSI, NIS2 & DORA Pack',
            body: 'Pre-mapped ISO 27001, EBIOS-RM, HDS, HIPAA, LPM OIV, and SecNumCloud 3.2 hosting controls.',
          },
          {
            key: 'sovereign_invoicing_rails',
            icon: Landmark,
            accent: 'text-amber-400',
            title: '03. EU Treasury & Chorus Pro',
            body: 'Accepts Stripe SAQ-A cards, SEPA Instant, SEPA B2B Direct Debit, Chorus Pro B2G, and Net-30 POs.',
          },
          {
            key: 'gdpr_dpa_insurance',
            icon: Scale,
            accent: 'text-cyan-400',
            title: '04. DPA, NDA & Cyber Insurance',
            body: 'Standard GDPR Art. 28 DPA, Mutual NDA, and 5-pillar underwriting binder ready for immediate counsel review.',
          },
        ].map((item) => {
          const Icon = item.icon;
          const isDone = diligenceDownloaded === item.key;
          return (
            <div
              key={item.key}
              className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 flex flex-col justify-between space-y-3"
            >
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                  <Icon className={`w-4 h-4 shrink-0 ${item.accent}`} />
                  <span>{item.title}</span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{item.body}</p>
              </div>
              <button
                type="button"
                onClick={() => handleDownloadDiligencePack(item.key, item.title)}
                className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap pt-2 border-t border-slate-800/80"
              >
                {isDone ? (
                  <>
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span className="text-emerald-400">Diligence Packet Downloaded</span>
                  </>
                ) : (
                  <>
                    <FileText className="w-3.5 h-3.5 shrink-0" />
                    <span>Download Attestation (.json)</span>
                  </>
                )}
              </button>
            </div>
          );
        })}
      </div>
    </section>
  );
};
