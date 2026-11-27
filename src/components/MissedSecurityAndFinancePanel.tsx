import React, { useState, useMemo } from 'react';
import {
  ShieldPlus,
  Landmark,
  Briefcase,
  CheckCircle2,
  Download,
  FileText,
  Layers,
  Lock,
  Cpu,
  Globe,
  Database,
  Sparkles,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';

interface MissedSecurityModule {
  id: string;
  title: string;
  category: string;
  standards: string;
  whyOftenMissed: string;
  openSourceStack: string;
  commercialImpact: string;
  defaultEnabled: boolean;
  iconKey: 'layers' | 'lock' | 'cpu' | 'globe' | 'database' | 'sparkles';
}

const MISSED_SECURITY_MODULES: MissedSecurityModule[] = [
  {
    id: 'sbom_slsa',
    title: 'Software Supply Chain, SBOM & SLSA v1.0 Provenance',
    category: 'DevSecOps & Build Integrity',
    standards: 'EU Cyber Resilience Act (CRA) · NIST SSDF SP 800-218 · SLSA v1.0',
    whyOftenMissed:
      'Teams secure production networks but miss poisoned transitive npm/PyPI/Docker dependencies and unsigned CI/CD build artifacts before deployment.',
    openSourceStack: 'Syft + Grype (CycloneDX/SPDX) · Sigstore Cosign · Dependency-Track · OpenSSF Scorecard',
    commercialImpact: 'Mandatory for EU CRA compliance (2026–2027) and defense/aeronautical procurement gates.',
    defaultEnabled: true,
    iconKey: 'layers',
  },
  {
    id: 'dspm_dlp',
    title: 'Data Security Posture Management (DSPM) & Egress DLP',
    category: 'Data Sovereignty & Privacy',
    standards: 'GDPR Art. 32 · NIS2 · PCI-DSS v4.0.1 Req. 3 · ISO 27001 A.8.12',
    whyOftenMissed:
      'Firewalls inspect packets but do not know whether an encrypted upload contains unmasked IBANs, defense schematics, or customer PII leaving an EU zone.',
    openSourceStack: 'Microsoft Presidio (MIT) · OpenDLP / YARA-X content rules · Sovereign KMS field-level encryption',
    commercialImpact: 'Eliminates silent data exfiltration and proves GDPR/sovereign data residency to enterprise DPOs.',
    defaultEnabled: true,
    iconKey: 'database',
  },
  {
    id: 'ai_llm_firewall',
    title: 'AI / LLM Security Firewall & Shadow-AI Governance',
    category: 'AI Defense & EU AI Act',
    standards: 'EU AI Act (Reg. 2024/1689) · OWASP Top 10 for LLM · NIST AI RMF',
    whyOftenMissed:
      'Employees paste proprietary code, contracts, and credentials into unsanctioned AI tools; internal RAG agents face prompt injection and data-poisoning attacks.',
    openSourceStack: 'LLM Guard (MIT) · Garak Red-Teaming · NeMo Guardrails · OPA Policy Proxy',
    commercialImpact: 'High-demand upsell for regulated EU banks, pharma, and ministries deploying generative AI.',
    defaultEnabled: true,
    iconKey: 'sparkles',
  },
  {
    id: 'easm_brand',
    title: 'External Attack Surface Management (EASM) & Domain Defense',
    category: 'Perimeter Reconnaissance',
    standards: 'DORA Art. 25 · NIS2 Art. 21 · RFC 7489 (DMARC) · MTA-STS',
    whyOftenMissed:
      'Forgotten staging servers, shadow cloud buckets, expired TLS certificates, and lookalike phishing domains sit outside internal EDR/firewall visibility.',
    openSourceStack: 'ProjectDiscovery Nuclei + Subfinder · OpenCTI · Parsedmarc (DMARC/DKIM/SPF) · Certstream',
    commercialImpact: 'Continuously discovers exposed assets before Red Teams or ransomware initial access brokers do.',
    defaultEnabled: true,
    iconKey: 'globe',
  },
  {
    id: 'api_security',
    title: 'API Security Gateway & Shadow-API Discovery (BOLA / mTLS)',
    category: 'Application & Banking APIs',
    standards: 'OWASP API Security Top 10 (2023) · PSD2 / DSP2 RTS · FAPI 2.0',
    whyOftenMissed:
      'Traditional WAFs miss business-logic authorization flaws (BOLA/IDOR), undocumented GraphQL/REST endpoints, and stolen OAuth bearer tokens.',
    openSourceStack: 'Envoy Proxy + Coraza WAF (OWASP CRS) · Akto Open Source · SPIFFE / SPIRE Workload Identity',
    commercialImpact: 'Critical for FinTech, SEPA/SWIFT payment rails, and SaaS multi-tenant isolation.',
    defaultEnabled: false,
    iconKey: 'lock',
  },
  {
    id: 'deception_canaries',
    title: 'Active Deception, Honeytokens & Canary Credentials',
    category: 'Zero-False-Positive Intrusion Trap',
    standards: 'MITRE Engage · NIST SP 800-172 · Active Defense',
    whyOftenMissed:
      'When attackers bypass EDR using valid stolen credentials, SIEM logs are noisy. A touched decoy AD admin key, fake SCADA PLC, or canary AWS token gives a 100% signal.',
    openSourceStack: 'OpenCanary (Thinkst BSD) · Canarytokens · T-Pot Sovereign Honeypot Grid',
    commercialImpact: 'Cuts attacker dwell time from weeks to seconds with virtually zero false positives.',
    defaultEnabled: false,
    iconKey: 'lock',
  },
  {
    id: 'immutable_vault',
    title: 'Immutable WORM Ransomware Vault & Clean-Room Recovery (3-2-1-1-0)',
    category: 'Resilience & Continuity',
    standards: 'DORA Art. 11–12 · ISO 22301 · ANSSI Ransomware Resilience Guide',
    whyOftenMissed:
      'Modern ransomware encrypts online backups and deletes cloud snapshots first. Without hardware-enforced WORM Object Lock and air-gapped recovery drills, RPO fails.',
    openSourceStack: 'MinIO Object Lock (WORM) · Restic / BorgBackup PQC-encrypted · Automated Clean-Room Sandbox',
    commercialImpact: 'Required by cyber insurers to qualify for lower premiums and higher coverage limits.',
    defaultEnabled: true,
    iconKey: 'database',
  },
  {
    id: 'hardware_rot_tpm',
    title: 'Hardware Root-of-Trust, TPM 2.0 Attestation & UEFI/BMC Integrity',
    category: 'Bare-Metal & Military-Grade Boot',
    standards: 'NIST SP 800-193 (Platform Firmware Resiliency) · FIPS 140-3 L3 · Common Criteria EAL4+',
    whyOftenMissed:
      'Kernel EDR cannot detect rootkits hidden below the OS in UEFI BIOS, Intel ME/AMD PSP, Baseboard Management Controllers (iLO/iDRAC), or NIC firmware.',
    openSourceStack: 'Keylime (CNCF TPM 2.0 Remote Attestation) · fwupd / LVFS · OpenTitan / Sovereign HSM',
    commercialImpact: 'Differentiates AegisCore for defense, sovereign datacenters, maritime, and aviation.',
    defaultEnabled: false,
    iconKey: 'cpu',
  },
];

interface TradeFinanceInstrument {
  id: string;
  name: string;
  iccrules: string;
  useCase: string;
  cashSpeed: string;
  providers: string;
  riskMitigated: string;
}

const TRADE_FINANCE_INSTRUMENTS: TradeFinanceInstrument[] = [
  {
    id: 'lc_ucp600',
    name: 'Irrevocable Confirmed Letter of Credit (L/C)',
    iccrules: 'ICC UCP 600',
    useCase: 'Large cross-border hardware/appliance + sovereign SOC contracts (€250k–€10M+) outside the EU.',
    cashSpeed: 'Payment at sight (5–10 days upon shipping/SAT acceptance documents)',
    providers: 'BNP Paribas · Société Générale · Crédit Agricole CIB · HSBC',
    riskMitigated: 'Eliminates buyer default & country transfer risk via Tier-1 EU bank confirmation.',
  },
  {
    id: 'sblc_isp98',
    name: 'Standby Letter of Credit (SBLC) & Bank Guarantee',
    iccrules: 'ICC ISP98 / URDG 758',
    useCase: 'Multi-year enterprise SaaS / MSSP contracts (24–36 months) securing recurring annual payment tranches.',
    cashSpeed: 'Triggered on first written demand if client misses Net-30 payment',
    providers: 'Tier-1 EU Commercial Banks (SEPA / SWIFT MT760)',
    riskMitigated: 'Guarantees payment collection without disrupting normal SEPA invoicing flow.',
  },
  {
    id: 'cession_dailly_factoring',
    name: 'Cession Dailly & Non-Recourse B2B Factoring (Affacturage)',
    iccrules: 'Code monétaire et financier Art. L.313-23 (France)',
    useCase: 'Immediate working capital on signed Net-30/60/90 invoices issued to EU ministries (Chorus Pro) or CAC40/DAX enterprises.',
    cashSpeed: '85%–90% cash advance in 24–48 hours after invoice issuance',
    providers: 'Bpifrance Avance+ (Marchés Publics) · BNP Paribas Factor · Factofrance · Defacto',
    riskMitigated: 'Solves cash-flow gap while waiting for public treasury or large corporate payment cycles.',
  },
  {
    id: 'export_credit_ins',
    name: 'Export Credit Insurance & Pre-Financing Guarantee',
    iccrules: 'OECD Consensus · Bpifrance Assurance Export (État français)',
    useCase: 'Financing engineering & deployment costs upfront before milestone delivery to international clients.',
    cashSpeed: 'Up to 80% bank pre-financing guarantee + 85%–95% insolvency cover',
    providers: 'Bpifrance Assurance Export · Allianz Trade (Euler Hermes) · Coface',
    riskMitigated: 'Covers commercial insolvency, political risk, and contract cancellation during build phase.',
  },
  {
    id: 'supply_chain_rev_fact',
    name: 'Supply Chain Finance / Reverse Factoring',
    iccrules: 'ITFA / EBA Supply Chain Finance',
    useCase: 'Onboarding onto Tier-1 client (banking, aviation, telecom) supplier early-payment programs.',
    cashSpeed: 'Early settlement at Day 10 at the buyer’s low investment-grade spread',
    providers: 'Buyer-sponsored programs (Taulia, Kyriba, Citi, Santander, Societe Generale)',
    riskMitigated: 'Lowers financing cost for a young SAS/SASU by leveraging the large buyer’s credit rating.',
  },
];

export const MissedSecurityAndFinancePanel: React.FC = () => {
  const [activeSection, setActiveSection] = useState<'security_gaps' | 'project_trade_finance'>('project_trade_finance');
  const [enabledModules, setEnabledModules] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    MISSED_SECURITY_MODULES.forEach((m) => {
      initial[m.id] = m.defaultEnabled;
    });
    return initial;
  });

  // Project Finance & Trade Finance Modeler State
  const [projectName, setProjectName] = useState<string>('Sovereign EU/Caribbean PQC-XDR & Maritime SOC Deployment');
  const [contractValueEur, setContractValueEur] = useState<number>(2_400_000);
  const [contractTermMonths, setContractTermMonths] = useState<number>(36);
  const [depositPct, setDepositPct] = useState<number>(30);
  const [grantCoveragePct, setGrantCoveragePct] = useState<number>(20);
  const [seniorDebtRatePct, setSeniorDebtRatePct] = useState<number>(5.2);
  const [factoringAdvancePct, setFactoringAdvancePct] = useState<number>(85);
  const [selectedInstrumentId, setSelectedInstrumentId] = useState<string>('cession_dailly_factoring');

  const enabledCount = useMemo(
    () => Object.values(enabledModules).filter(Boolean).length,
    [enabledModules]
  );

  const financeModel = useMemo(() => {
    const safeContract = Math.max(50_000, contractValueEur);
    const depositAmount = Math.round(safeContract * (depositPct / 100));
    const grantAmount = Math.round(safeContract * (grantCoveragePct / 100));
    const residualReceivables = Math.max(0, safeContract - depositAmount);
    const seniorFacilityNeed = Math.max(0, Math.round(safeContract * 0.45 - grantAmount * 0.5));
    const monthlyRate = seniorDebtRatePct / 100 / 12;
    const months = Math.max(12, contractTermMonths);
    const monthlyDebtService =
      seniorFacilityNeed > 0
        ? Math.round(
            (seniorFacilityNeed * monthlyRate) / (1 - Math.pow(1 + monthlyRate, -months))
          )
        : 0;
    const monthlyContractCashIn = Math.round(residualReceivables / months);
    const ebitdaMarginPct = 0.34;
    const monthlyOperatingCashflow = Math.round((safeContract / months) * ebitdaMarginPct);
    const dscr =
      monthlyDebtService > 0
        ? Number((monthlyOperatingCashflow / monthlyDebtService).toFixed(2))
        : 3.5;

    const factoringImmediateCash = Math.round((residualReceivables * 0.4) * (factoringAdvancePct / 100));
    const dayZeroTotalLiquidity = depositAmount + grantAmount + factoringImmediateCash;

    const tranches = [
      {
        milestone: 'T0 — Contract Signature & Written RoE Mobilization',
        pct: depositPct,
        amountEur: depositAmount,
        instrument: 'SEPA Instant / Advance Payment Bank Guarantee',
      },
      {
        milestone: 'T1 — Factory Acceptance Test (FAT) & Sovereign Enclave Delivery',
        pct: Math.round((100 - depositPct) * 0.5),
        amountEur: Math.round(residualReceivables * 0.5),
        instrument: 'Cession Dailly / Confirmed L/C (UCP 600) or Chorus Pro Milestone',
      },
      {
        milestone: 'T2 — Site Acceptance Test (SAT), Go-Live & Recurring SLA Tranches',
        pct: 100 - depositPct - Math.round((100 - depositPct) * 0.5),
        amountEur: residualReceivables - Math.round(residualReceivables * 0.5),
        instrument: 'SEPA B2B Direct Debit + SBLC (ISP98) / Export Credit Insurance',
      },
    ];

    return {
      depositAmount,
      grantAmount,
      residualReceivables,
      seniorFacilityNeed,
      monthlyDebtService,
      monthlyContractCashIn,
      dscr,
      factoringImmediateCash,
      dayZeroTotalLiquidity,
      tranches,
    };
  }, [contractValueEur, contractTermMonths, depositPct, grantCoveragePct, seniorDebtRatePct, factoringAdvancePct]);

  const toggleModule = (id: string) => {
    setEnabledModules((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleExportFinanceProposalPdf = () => {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const margin = 44;
    let y = 48;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.setTextColor(15, 23, 42);
    doc.text('PROJECT FINANCE & TRADE FINANCE PROPOSAL', margin, y);
    y += 18;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text(
      `Project: ${projectName} | Date: ${new Date().toISOString().slice(0, 10)} | Currency: EUR`,
      margin,
      y
    );
    y += 20;

    autoTable(doc, {
      startY: y,
      head: [['Financial Parameter', 'Modeled Value', 'Structuring Notes']],
      body: [
        ['Total Contract Value (TCV)', `${contractValueEur.toLocaleString()} EUR`, `${contractTermMonths}-month sovereign deployment & managed SOC`],
        ['T0 Mobilization Deposit', `${financeModel.depositAmount.toLocaleString()} EUR (${depositPct}%)`, 'Due upon contract execution via SEPA Instant / Advance Guarantee'],
        ['Non-Dilutive EU / Bpifrance Grants', `${financeModel.grantAmount.toLocaleString()} EUR (${grantCoveragePct}%)`, 'EU Digital Europe / EDF / Bpifrance Innovation & Export'],
        ['Senior Project Facility Need', `${financeModel.seniorFacilityNeed.toLocaleString()} EUR`, `${seniorDebtRatePct}% p.a. (${financeModel.monthlyDebtService.toLocaleString()} EUR/mo service)`],
        ['Projected DSCR', `${financeModel.dscr}x`, financeModel.dscr >= 1.3 ? 'Bankable threshold (>= 1.30x met)' : 'Increase deposit or grant share to reach >= 1.30x'],
        ['Trade Finance Early Liquidity', `${financeModel.factoringImmediateCash.toLocaleString()} EUR`, `${factoringAdvancePct}% advance via Cession Dailly / Bpifrance Avance+`],
      ],
      styles: { fontSize: 8.5, cellPadding: 5 },
      headStyles: { fillColor: [15, 23, 42], textColor: [241, 245, 249] },
      margin: { left: margin, right: margin },
    });

    y = ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 150) + 18;

    autoTable(doc, {
      startY: y,
      head: [['Payment Milestone', 'Share', 'Amount (EUR)', 'Payment & Trade Security Instrument']],
      body: financeModel.tranches.map((t) => [
        t.milestone,
        `${t.pct}%`,
        `${t.amountEur.toLocaleString()} EUR`,
        t.instrument,
      ]),
      styles: { fontSize: 8.2, cellPadding: 5 },
      headStyles: { fillColor: [30, 41, 59], textColor: [241, 245, 249] },
      margin: { left: margin, right: margin },
    });

    y = ((doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 120) + 18;

    const activeSecurityList = MISSED_SECURITY_MODULES.filter((m) => enabledModules[m.id]);
    autoTable(doc, {
      startY: y,
      head: [['Included Advanced Security Module', 'Standards & Compliance']],
      body: activeSecurityList.map((m) => [m.title, m.standards]),
      styles: { fontSize: 8, cellPadding: 5 },
      headStyles: { fillColor: [15, 23, 42], textColor: [241, 245, 249] },
      margin: { left: margin, right: margin },
    });

    doc.save(`Project-Trade-Finance-Proposal-${new Date().toISOString().slice(0, 10)}.pdf`);
  };

  const handleExportJsonBundle = () => {
    const payload = {
      generatedAtUtc: new Date().toISOString(),
      projectName,
      contractValueEur,
      contractTermMonths,
      financeModel,
      selectedTradeInstrument:
        TRADE_FINANCE_INSTRUMENTS.find((i) => i.id === selectedInstrumentId) || TRADE_FINANCE_INSTRUMENTS[0],
      enabledExtendedSecurityModules: MISSED_SECURITY_MODULES.filter((m) => enabledModules[m.id]),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Project-Trade-Finance-and-Security-Spec-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderIcon = (key: MissedSecurityModule['iconKey']) => {
    switch (key) {
      case 'layers':
        return <Layers className="w-4 h-4 text-cyan-400 shrink-0" />;
      case 'database':
        return <Database className="w-4 h-4 text-emerald-400 shrink-0" />;
      case 'sparkles':
        return <Sparkles className="w-4 h-4 text-amber-400 shrink-0" />;
      case 'globe':
        return <Globe className="w-4 h-4 text-sky-400 shrink-0" />;
      case 'cpu':
        return <Cpu className="w-4 h-4 text-purple-400 shrink-0" />;
      default:
        return <Lock className="w-4 h-4 text-rose-400 shrink-0" />;
    }
  };

  return (
    <div className="space-y-6">
      {/* Header + Sub-Switch */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="text-xs font-mono text-cyan-400">
            Extended Defense Coverage · Project Finance (SPV / Bpifrance / EIB) · Trade Finance (L/C · SBLC · Dailly)
          </div>
          <h3 className="text-base font-bold text-slate-100">
            Missed High-Value Security Solutions &amp; Project / Trade Finance Structuring
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
            <button
              type="button"
              onClick={() => setActiveSection('project_trade_finance')}
              className={`px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors inline-flex items-center gap-1.5 ${
                activeSection === 'project_trade_finance'
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Landmark className="w-3.5 h-3.5" />
              <span>Project &amp; Trade Finance</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveSection('security_gaps')}
              className={`px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors inline-flex items-center gap-1.5 ${
                activeSection === 'security_gaps'
                  ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <ShieldPlus className="w-3.5 h-3.5" />
              <span>8 Missed Security Modules ({enabledCount}/8)</span>
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportJsonBundle}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <FileText className="w-3.5 h-3.5 text-cyan-400" />
            <span>JSON</span>
          </button>
          <button
            type="button"
            onClick={handleExportFinanceProposalPdf}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Proposal PDF</span>
          </button>
        </div>
      </div>

      {/* SECTION A: PROJECT FINANCE & TRADE FINANCE PROPOSAL */}
      {activeSection === 'project_trade_finance' && (
        <div className="space-y-6">
          {/* KPI Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-800 border border-slate-800 rounded-lg bg-slate-950/60">
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Contract Value (TCV)</div>
              <div className="text-xl font-bold font-mono tabular-nums text-slate-100">
                €{contractValueEur.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-400 font-mono">{contractTermMonths} months · EU / Global</div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Day-0 Mobilization + Grants + Factoring</div>
              <div className="text-xl font-bold font-mono tabular-nums text-emerald-400">
                €{financeModel.dayZeroTotalLiquidity.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-400">Immediate cash liquidity to fund delivery</div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Senior Project Facility</div>
              <div className="text-xl font-bold font-mono tabular-nums text-cyan-300">
                €{financeModel.seniorFacilityNeed.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-400 font-mono">
                €{financeModel.monthlyDebtService.toLocaleString()}/mo @ {seniorDebtRatePct}%
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Projected Bankability (DSCR)</div>
              <div
                className={`text-xl font-bold font-mono tabular-nums ${
                  financeModel.dscr >= 1.3 ? 'text-emerald-400' : 'text-amber-300'
                }`}
              >
                {financeModel.dscr}x
              </div>
              <div className="text-[11px] text-slate-400">
                {financeModel.dscr >= 1.3 ? 'Meets >= 1.30x institutional covenant' : 'Target >= 1.30x (adjust deposit/grants)'}
              </div>
            </div>
          </div>

          {/* Interactive Modeler + Payment Milestones */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            <div className="xl:col-span-5 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50 text-xs">
              <div className="border-b border-slate-800 pb-3 space-y-0.5">
                <div className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Briefcase className="w-4 h-4 text-cyan-400" />
                  <span>Project Finance Capital Stack Structurer</span>
                </div>
                <div className="text-[11px] text-slate-400">
                  Model non-dilutive EU grants, Bpifrance/EIB debt, and client deposits so deployment is cash-positive from Day 1.
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-slate-300 font-medium block">Engagement / SPV Project Title</label>
                <input
                  type="text"
                  value={projectName}
                  onChange={(e) => setProjectName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Contract Value (€)</label>
                  <input
                    type="number"
                    min={50000}
                    step={50000}
                    value={contractValueEur}
                    onChange={(e) => setContractValueEur(Number(e.target.value))}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Contract Term (Months)</label>
                  <input
                    type="number"
                    min={12}
                    max={84}
                    step={6}
                    value={contractTermMonths}
                    onChange={(e) => setContractTermMonths(Number(e.target.value))}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                  />
                </div>
              </div>

              <div className="space-y-3 pt-1">
                <div className="space-y-1">
                  <div className="flex justify-between font-mono text-[11px]">
                    <span className="text-slate-300">T0 Client Mobilization Deposit</span>
                    <span className="text-cyan-300 tabular-nums">{depositPct}% (€{financeModel.depositAmount.toLocaleString()})</span>
                  </div>
                  <input
                    type="range"
                    min={10}
                    max={50}
                    step={5}
                    value={depositPct}
                    onChange={(e) => setDepositPct(Number(e.target.value))}
                    className="w-full accent-cyan-400"
                  />
                </div>

                <div className="space-y-1">
                  <div className="flex justify-between font-mono text-[11px]">
                    <span className="text-slate-300">EU Digital Europe / Bpifrance Grant Share</span>
                    <span className="text-emerald-400 tabular-nums">{grantCoveragePct}% (€{financeModel.grantAmount.toLocaleString()})</span>
                  </div>
                  <input
                    type="range"
                    min={0}
                    max={45}
                    step={5}
                    value={grantCoveragePct}
                    onChange={(e) => setGrantCoveragePct(Number(e.target.value))}
                    className="w-full accent-emerald-400"
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="text-slate-300 font-medium block">Senior Debt Rate (%)</label>
                    <input
                      type="number"
                      min={1}
                      max={12}
                      step={0.1}
                      value={seniorDebtRatePct}
                      onChange={(e) => setSeniorDebtRatePct(Number(e.target.value))}
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-slate-300 font-medium block">Dailly / Factoring Advance (%)</label>
                    <input
                      type="number"
                      min={70}
                      max={95}
                      step={5}
                      value={factoringAdvancePct}
                      onChange={(e) => setFactoringAdvancePct(Number(e.target.value))}
                      className="w-full px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 font-mono tabular-nums text-slate-100"
                    />
                  </div>
                </div>
              </div>
            </div>

            {/* Right: Milestone Disbursement Schedule & Institutional Co-Financiers */}
            <div className="xl:col-span-7 space-y-4 border border-slate-800 rounded-lg p-5 bg-slate-950/50">
              <div className="border-b border-slate-800 pb-3">
                <h4 className="text-sm font-bold text-slate-100">
                  Milestone Payment Schedule &amp; Trade Security Mechanism
                </h4>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Structured so the SAS/SASU receives cash at every engineering gate (T0 / FAT / SAT) backed by bankable guarantees.
                </p>
              </div>

              <div className="overflow-x-auto border border-slate-800 rounded-lg">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-900 border-b border-slate-800 text-slate-400 font-mono">
                      <th className="py-2 px-3">Tranche / Gate</th>
                      <th className="py-2 px-3 text-right">Share</th>
                      <th className="py-2 px-3 text-right">Amount</th>
                      <th className="py-2 px-3">Settlement &amp; Guarantee Instrument</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {financeModel.tranches.map((tr) => (
                      <tr key={tr.milestone}>
                        <td className="py-2.5 px-3 text-slate-100 font-medium">{tr.milestone}</td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-300">{tr.pct}%</td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-emerald-400 font-semibold">
                          €{tr.amountEur.toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">{tr.instrument}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* EU Public & Institutional Project Finance Sources */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1 text-xs">
                <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div className="font-semibold text-cyan-300">Bpifrance (France)</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    Bourse French Tech Emergence, Aide au Développement DeepTech (PQC), Avance+ Marchés Publics (Chorus Pro) &amp; Assurance Prospection Export.
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div className="font-semibold text-emerald-400">EIB / EIF &amp; EU Grants</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    Digital Europe Programme (Cybersecurity SOCs &amp; PQC), European Defence Fund (EDF) for aero-maritime dual-use, and EIF InvestEU debt guarantees.
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div className="font-semibold text-amber-300">SPV &amp; Vendor Financing</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    Ring-fenced Special Purpose Vehicle (SPV) for sovereign datacenter/diode CapEx leased to banks/ports as a 3–5 year OpEx subscription.
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Trade Finance Instruments Matrix */}
          <div className="space-y-2.5">
            <h4 className="text-xs font-bold text-slate-200">
              Trade Finance Instruments to Guarantee Payment Across EU &amp; International Borders
            </h4>
            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 font-mono">
                    <th className="py-2.5 px-3">Instrument</th>
                    <th className="py-2.5 px-3">Governing Rules</th>
                    <th className="py-2.5 px-3">Cash Conversion Speed</th>
                    <th className="py-2.5 px-3">Tier-1 Providers</th>
                    <th className="py-2.5 px-3">Risk Eliminated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {TRADE_FINANCE_INSTRUMENTS.map((inst) => {
                    const active = selectedInstrumentId === inst.id;
                    return (
                      <tr
                        key={inst.id}
                        onClick={() => setSelectedInstrumentId(inst.id)}
                        className={`cursor-pointer transition-colors align-top ${
                          active ? 'bg-cyan-950/25' : 'hover:bg-slate-950/60'
                        }`}
                      >
                        <td className="py-3 px-3">
                          <div className="font-semibold text-slate-100">{inst.name}</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">{inst.useCase}</div>
                        </td>
                        <td className="py-3 px-3 font-mono text-cyan-300 whitespace-nowrap">{inst.iccrules}</td>
                        <td className="py-3 px-3 text-emerald-400">{inst.cashSpeed}</td>
                        <td className="py-3 px-3 text-slate-300">{inst.providers}</td>
                        <td className="py-3 px-3 text-slate-300">{inst.riskMitigated}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* SECTION B: 8 CRITICAL SECURITY SOLUTIONS OFTEN MISSED */}
      {activeSection === 'security_gaps' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span>
              Toggle modules below to include them in your sovereign architecture blueprint and exported proposal PDF.
            </span>
            <span className="font-mono text-emerald-400 tabular-nums">
              {enabledCount} / {MISSED_SECURITY_MODULES.length} extended capabilities activated
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {MISSED_SECURITY_MODULES.map((mod) => {
              const isOn = Boolean(enabledModules[mod.id]);
              return (
                <div
                  key={mod.id}
                  className={`p-4 rounded-xl border transition-colors flex flex-col justify-between space-y-3 ${
                    isOn
                      ? 'bg-slate-950/80 border-cyan-500/40'
                      : 'bg-slate-950/40 border-slate-800'
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-2.5 min-w-0">
                        {renderIcon(mod.iconKey)}
                        <div className="min-w-0">
                          <div className="text-xs font-bold text-slate-100">{mod.title}</div>
                          <div className="text-[11px] font-mono text-slate-400">
                            {mod.category} · {mod.standards}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => toggleModule(mod.id)}
                        className={`px-2.5 py-1 rounded-md text-[11px] font-mono whitespace-nowrap shrink-0 transition-colors ${
                          isOn
                            ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                            : 'bg-slate-900 text-slate-400 border border-slate-700 hover:text-slate-200'
                        }`}
                      >
                        {isOn ? 'Active' : 'Enable'}
                      </button>
                    </div>

                    <p className="text-xs text-slate-300 leading-relaxed">
                      <strong className="text-slate-200">Why it is missed:</strong> {mod.whyOftenMissed}
                    </p>
                    <div className="text-[11px] text-slate-400 leading-relaxed">
                      <span className="font-mono text-cyan-300">Open-Source Stack:</span> {mod.openSourceStack}
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800/80 flex items-center gap-1.5 text-[11px] text-emerald-400">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>{mod.commercialImpact}</span>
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
