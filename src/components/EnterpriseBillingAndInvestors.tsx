import React, { useState, useEffect, useMemo } from 'react';
import {
  CreditCard,
  Building2,
  ShieldCheck,
  CheckCircle2,
  Download,
  Landmark,
  FileCheck,
  Briefcase,
  Cloud,
  FileDown,
  Archive,
} from 'lucide-react';
import { CAPITALIZATION_STATUS, TARGET_MVP_BLUEPRINTS } from '../data/knowledgeAndEnterpriseData';
import {
  INVESTOR_FINANCIAL_SCENARIOS,
  InvestorScenarioId,
} from '../data/investorFinancialTrajectory';
import { generateInvestorPitchDeckPdf } from '../utils/investorPitchDeckPdf';
import { useI18n } from '../i18n/translations';
import { useFirebase } from '../context/FirebaseContext';
import { InvestorRelationsDeck } from './InvestorRelationsDeck';
import { InvestorAlertBanner } from './InvestorAlertBanner';
import { RevenueForecastD3Tab } from './RevenueForecastD3Tab';
import { TamPenetrationD3Widget } from './TamPenetrationD3Widget';
import { InfrastructureInvestmentSecurityView } from './InfrastructureInvestmentSecurityView';
import { InvestmentSecurityRoiCalculator } from './InvestmentSecurityRoiCalculator';
import { StakeholderEsgImpactExport } from './StakeholderEsgImpactExport';
import { ArrVsMitigationCostChart } from './ArrVsMitigationCostChart';
import { EuropeanCrisisAndCfoRoiView } from './EuropeanCrisisAndCfoRoiView';
import { PurchaseTermsPanel } from './PurchaseTermsPanel';
import { ErpGovernanceThesisPanel } from './ErpGovernanceThesisPanel';
import { FounderCvQaPanel } from './FounderCvQaPanel';
import {
  EdrSensor,
  FirewallAssetLifecycle,
  FirewallNode,
} from '../types/security';

interface EnterpriseBillingAndInvestorsProps {
  onSimulateEuropeSurge?: () => void;
  onNavigateToHeatmap?: () => void;
  onOpenComplianceArtifacts?: () => void;
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  lifecycleAssets?: FirewallAssetLifecycle[];
}

interface ServerInvoice {
  invoiceId: string;
  createdAt: string;
  organization: string;
  billingEmail: string;
  planId: string;
  planName: string;
  nodeCount: number;
  billingCycle: 'annual' | 'monthly';
  paymentMethod: 'SEPA_INSTANT' | 'SWIFT_WIRE' | 'CARD_TOKENIZED' | 'CHORUS_PRO_MANDAT' | 'SEPA_B2B_DD';
  currency: string;
  totalAmount: number;
  status: string;
  pciMode: string;
  receiptSignature: string;
}

const PLAN_DESCRIPTIONS = [
  {
    id: 'sovereign_enterprise',
    name: 'Sovereign Enterprise SOC, PQC & PSSI MCO',
    audience: 'For regulated mid-to-large enterprises',
    baseMonthlyEur: 4800,
    perNodeMonthlyEur: 14,
    minNodes: 50,
    maxNodes: 25000,
    highlights: 'Kernel EDR · FIPS 203–206 + HQC-192 PQC · Security Policy (PSSI) & MCO Hub · Zero-WUE Green DC Telemetry',
  },
  {
    id: 'critical_infra_mssp',
    name: 'Critical Infrastructure & Multi-Cloud MSSP',
    audience: 'For Tier-1 operators, gigawatt AI campuses & banks',
    baseMonthlyEur: 11500,
    perNodeMonthlyEur: 11,
    minNodes: 250,
    maxNodes: 100000,
    highlights: 'Oracle OCI EU / Microsoft Bleu / Google S3NS + EU Sovereign · 1 GW Waterless EPC · DORA Art. 26 TLPT · Subsea/LEO CTI',
  },
  {
    id: 'airgap_defense_enclave',
    name: 'Dedicated Air-Gap, QKD & Sovereign HSM Enclave',
    audience: 'For ANSSI SecNumCloud & national grid enclaves',
    baseMonthlyEur: 18900,
    perNodeMonthlyEur: 19,
    minNodes: 100,
    maxNodes: 50000,
    highlights: '6-Tier Optical/EuroQCI QKD (ETSI 014/015) · BSI CatKDF · FIPS 140-3 L3 HSM Custody · Sovereign On-Prem Deployment',
  },
];

const CURRENCY_MULT: Record<string, { symbol: string; mult: number }> = {
  EUR: { symbol: '€', mult: 1.0 },
  USD: { symbol: '$', mult: 1.08 },
  CHF: { symbol: 'CHF ', mult: 0.96 },
  GBP: { symbol: '£', mult: 0.85 },
};

export const EnterpriseBillingAndInvestors: React.FC<EnterpriseBillingAndInvestorsProps> = ({
  onSimulateEuropeSurge,
  onNavigateToHeatmap,
  onOpenComplianceArtifacts,
  firewalls = [],
  edrSensors = [],
  lifecycleAssets = [],
}) => {
  const { t } = useI18n();
  const { user, signInWithGoogle, submitPartnerInquiry, partnerInquiries } = useFirebase();
  const [viewSection, setViewSection] = useState<'all' | 'infra_investment_security' | 'esg_impact' | 'roi_calculator' | 'revenue_forecast' | 'cfo_roi' | 'investor_relations' | 'licensing' | 'erp_governance' | 'terms'>('all');
  const [termsAccepted, setTermsAccepted] = useState<boolean>(false);
  const [planId, setPlanId] = useState<string>('sovereign_enterprise');
  const [nodeCount, setNodeCount] = useState<number>(500);
  const [billingCycle, setBillingCycle] = useState<'annual' | 'monthly'>('annual');
  const [currency, setCurrency] = useState<'EUR' | 'USD' | 'CHF' | 'GBP'>('EUR');
  const [paymentMethod, setPaymentMethod] = useState<
    'SEPA_INSTANT' | 'SWIFT_WIRE' | 'CARD_TOKENIZED' | 'CHORUS_PRO_MANDAT' | 'SEPA_B2B_DD'
  >('SEPA_INSTANT');
  const [organization, setOrganization] = useState<string>('');
  const [billingEmail, setBillingEmail] = useState<string>('');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [latestReceipt, setLatestReceipt] = useState<ServerInvoice | null>(null);
  const [invoices, setInvoices] = useState<ServerInvoice[]>([]);
  const [pciBoundary, setPciBoundary] = useState<string>('PCI-DSS v4.0.1 SAQ-A (Zero Raw PAN Storage)');
  const [investorFirm, setInvestorFirm] = useState<string>('');
  const [investorEmail, setInvestorEmail] = useState<string>('');
  const [investorError, setInvestorError] = useState<string | null>(null);
  const [investorSubmitted, setInvestorSubmitted] = useState<boolean>(false);
  const [investorRecordId, setInvestorRecordId] = useState<string | null>(null);
  const [isSavingInvestor, setIsSavingInvestor] = useState<boolean>(false);
  const [selectedInvestorScenario, setSelectedInvestorScenario] =
    useState<InvestorScenarioId>('b2g_secnumcloud');
  const [isExportingPitchDeck, setIsExportingPitchDeck] = useState<boolean>(false);
  const [lastPitchDeckFile, setLastPitchDeckFile] = useState<string | null>(null);

  const handleDownloadPitchDeck = () => {
    setIsExportingPitchDeck(true);
    try {
      const activeScenario = INVESTOR_FINANCIAL_SCENARIOS[selectedInvestorScenario];
      const liveInvoiceVolumeEur = invoices.reduce((sum, inv) => sum + (inv.totalAmount || 0), 0);
      const fileName = generateInvestorPitchDeckPdf({
        scenario: activeScenario,
        pciBoundary,
        liveInvoiceCount: invoices.length,
        liveInvoiceVolumeEur,
        partnerInquiryCount: partnerInquiries.length,
        plans: PLAN_DESCRIPTIONS.map((p) => ({
          name: p.name,
          audience: p.audience,
          baseMonthlyEur: p.baseMonthlyEur,
          perNodeMonthlyEur: p.perNodeMonthlyEur,
          highlights: p.highlights,
        })),
      });
      setLastPitchDeckFile(fileName);
    } finally {
      setIsExportingPitchDeck(false);
    }
  };

  const handleInvestorInquiry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!investorFirm.trim() || !investorEmail.includes('@')) {
      setInvestorError('Enter your institution or family office name and a valid work email.');
      return;
    }
    setInvestorError(null);
    setInvestorRecordId(null);
    setIsSavingInvestor(true);
    try {
      if (user && user.emailVerified) {
        const docId = await submitPartnerInquiry({
          organization: investorFirm.trim(),
          contactEmail: investorEmail.trim(),
          inquiryType: 'INVESTOR_DATA_ROOM',
          fleetScale: 'Pre-Seed Diligence & Data Room',
          primaryStack: 'QuantumGate PQC-ZTNA · Sovereign XDR',
        });
        setInvestorRecordId(docId);
      }
      setInvestorSubmitted(true);
    } catch (err) {
      setInvestorError(
        err instanceof Error ? err.message : 'Unable to save inquiry to Firestore.'
      );
    } finally {
      setIsSavingInvestor(false);
    }
  };

  useEffect(() => {
    fetch('/api/payments/ledger')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.invoices) setInvoices(data.invoices);
        if (data?.pciComplianceBoundary) setPciBoundary(data.pciComplianceBoundary);
      })
      .catch(() => {
        // Non-blocking
      });
  }, []);

  const selectedPlan = PLAN_DESCRIPTIONS.find((p) => p.id === planId) || PLAN_DESCRIPTIONS[0];

  const estimatedTotal = useMemo(() => {
    const clampedNodes = Math.max(selectedPlan.minNodes, Math.min(selectedPlan.maxNodes, nodeCount || selectedPlan.minNodes));
    const monthlyEur = selectedPlan.baseMonthlyEur + clampedNodes * selectedPlan.perNodeMonthlyEur;
    const totalEur = billingCycle === 'annual' ? Math.round(monthlyEur * 12 * 0.85) : monthlyEur;
    const rate = CURRENCY_MULT[currency] || CURRENCY_MULT.EUR;
    return {
      symbol: rate.symbol,
      amount: Math.round(totalEur * rate.mult),
    };
  }, [selectedPlan, nodeCount, billingCycle, currency]);

  const handleCheckoutSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!termsAccepted) {
      setErrorMsg('Please review and accept the Terms & Conditions of Purchase and Limitation of Liability below before generating an enterprise order.');
      return;
    }
    setIsSubmitting(true);

    try {
      const res = await fetch('/api/payments/create-checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          planId,
          nodeCount,
          billingCycle,
          currency,
          paymentMethod,
          organization,
          billingEmail,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Unable to process enterprise order.');
      } else if (data.invoice) {
        setLatestReceipt(data.invoice);
        setInvoices((prev) => [data.invoice, ...prev]);
        setOrganization('');
        setBillingEmail('');
      }
    } catch {
      setErrorMsg('Network error reaching payment settlement endpoint.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDownloadReceipt = (inv: ServerInvoice) => {
    const blob = new Blob([JSON.stringify(inv, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${inv.invoiceId}-Receipt.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <CreditCard className="w-5 h-5 text-cyan-400" />
            <span>{t.billing.title}</span>
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">{t.billing.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex flex-wrap p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs">
            {(
              [
                { id: 'all', label: 'Full Overview' },
                { id: 'infra_investment_security', label: 'Infrastructure Investment Security' },
                { id: 'esg_impact', label: 'Stakeholder ESG Impact PDF' },
                { id: 'roi_calculator', label: 'Investment Security ROI' },
                { id: 'revenue_forecast', label: 'Revenue Forecast' },
                { id: 'erp_governance', label: 'ERP · Paiements · SAS/SASU · Thèse' },
                { id: 'cfo_roi', label: 'Pan-EU Crisis & CFO ROI' },
                { id: 'investor_relations', label: 'Investor Relations Pitch' },
                { id: 'licensing', label: 'Enterprise Licensing' },
                { id: 'terms', label: 'Terms & Liability' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setViewSection(tab.id)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                  viewSection === tab.id
                    ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          {onOpenComplianceArtifacts && (
            <button
              type="button"
              onClick={onOpenComplianceArtifacts}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-mono font-semibold text-cyan-300 bg-slate-900 hover:bg-slate-800 border border-cyan-800 rounded-lg transition-colors whitespace-nowrap"
            >
              <Archive className="w-3.5 h-3.5 shrink-0" />
              <span>Compliance Vault</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleDownloadPitchDeck}
            disabled={isExportingPitchDeck}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            <FileDown className="w-4 h-4 shrink-0" />
            <span>
              {isExportingPitchDeck ? 'Generating PDF...' : 'Download Investor Pitch Deck'}
            </span>
          </button>
          <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>{pciBoundary}</span>
          </div>
        </div>
      </div>

      {/* REAL-TIME INVESTOR ALERT BANNER FOR SECURITY & SOVEREIGN MILESTONES */}
      <InvestorAlertBanner />

      {/* INFRASTRUCTURE INVESTMENT SECURITY: ACTIVE HARDWARE MAPPED TO PROJECT & TRADE FINANCE AGREEMENTS */}
      {(viewSection === 'all' || viewSection === 'infra_investment_security' || viewSection === 'investor_relations') && (
        <InfrastructureInvestmentSecurityView
          firewalls={firewalls}
          edrSensors={edrSensors}
          lifecycleAssets={lifecycleAssets}
          onOpenComplianceArtifacts={onOpenComplianceArtifacts}
        />
      )}

      {/* STAKEHOLDER ESG IMPACT PDF EXPORT TEMPLATE: SECURITY POSTURE TO INVESTMENT STABILITY */}
      {(viewSection === 'all' ||
        viewSection === 'esg_impact' ||
        viewSection === 'infra_investment_security' ||
        viewSection === 'investor_relations') && (
        <StakeholderEsgImpactExport
          firewalls={firewalls}
          edrSensors={edrSensors}
          lifecycleAssets={lifecycleAssets}
        />
      )}

      {/* INVESTMENT SECURITY ROI CALCULATOR: INCIDENT RESPONSE SAVINGS + PREVENTED BREACH COSTS */}
      {(viewSection === 'all' ||
        viewSection === 'roi_calculator' ||
        viewSection === 'infra_investment_security' ||
        viewSection === 'cfo_roi' ||
        viewSection === 'investor_relations') && (
        <InvestmentSecurityRoiCalculator
          onApplyNodesToLicensing={(nodes) => {
            setPlanId(nodes >= 1500 ? 'critical_infra_mssp' : 'sovereign_enterprise');
            setNodeCount(nodes);
            setBillingCycle('annual');
            setViewSection('licensing');
          }}
        />
      )}

      {/* D3.JS TOTAL ADDRESSABLE MARKET (TAM) PENETRATION WIDGET (B2G VS SECNUMCLOUD SPEND) */}
      {(viewSection === 'all' || viewSection === 'revenue_forecast' || viewSection === 'investor_relations') && (
        <TamPenetrationD3Widget />
      )}

      {/* D3.JS 12-24 MONTH REVENUE FORECAST TAB (SECNUMCLOUD & B2G ADOPTION) */}
      {(viewSection === 'revenue_forecast' || viewSection === 'all') && (
        <RevenueForecastD3Tab onDownloadPitchDeck={handleDownloadPitchDeck} />
      )}

      {/* ARR GROWTH VS. SECURITY INCIDENT MITIGATION COSTS & BRANDED PITCH DECK EXPORT */}
      {(viewSection === 'all' || viewSection === 'investor_relations' || viewSection === 'cfo_roi') && (
        <ArrVsMitigationCostChart
          selectedScenarioId={selectedInvestorScenario}
          onSelectScenario={setSelectedInvestorScenario}
          onDownloadPitchDeck={handleDownloadPitchDeck}
          isExportingPdf={isExportingPitchDeck}
          lastExportFileName={lastPitchDeckFile}
        />
      )}

      {/* PAN-EUROPEAN CRISIS COMMAND, CFO BUDGET JUSTIFICATION & AERO/MARITIME/MILITARY READINESS */}
      {(viewSection === 'all' || viewSection === 'cfo_roi') && (
        <EuropeanCrisisAndCfoRoiView
          onSimulateEuropeSurge={onSimulateEuropeSurge}
          onNavigateToHeatmap={onNavigateToHeatmap}
        />
      )}

      {/* INVESTOR RELATIONS PITCH PRESENTATION DASHBOARD */}
      {(viewSection === 'all' || viewSection === 'investor_relations') && (
        <>
          <InvestorRelationsDeck
            onJumpToDataRoom={() => {
              setViewSection('all');
              setTimeout(() => {
                document.getElementById('investor-data-room')?.scrollIntoView({ behavior: 'smooth' });
              }, 60);
            }}
          />
          <FounderCvQaPanel />
        </>
      )}

      {/* SECTION 1: Enterprise Pricing Tiers + Live Checkout */}
      {(viewSection === 'all' || viewSection === 'licensing') && (
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Tier Selection + Enterprise Order Form */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-base font-bold text-slate-100">{t.billing.checkoutHeading}</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Server-authoritative pricing verified in real time. Zero raw card credentials collected or stored.
              </p>
            </div>

            <div className="flex items-center gap-2 font-mono text-xs">
              <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800">
                <button
                  type="button"
                  onClick={() => setBillingCycle('annual')}
                  className={`px-2.5 py-1 rounded transition-colors ${
                    billingCycle === 'annual' ? 'bg-cyan-950 text-cyan-300 font-bold' : 'text-slate-400'
                  }`}
                >
                  Annual (-15%)
                </button>
                <button
                  type="button"
                  onClick={() => setBillingCycle('monthly')}
                  className={`px-2.5 py-1 rounded transition-colors ${
                    billingCycle === 'monthly' ? 'bg-cyan-950 text-cyan-300 font-bold' : 'text-slate-400'
                  }`}
                >
                  Monthly
                </button>
              </div>

              <select
                value={currency}
                onChange={(e) => setCurrency(e.target.value as 'EUR' | 'USD' | 'CHF' | 'GBP')}
                className="bg-slate-950 border border-slate-800 rounded-lg px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="EUR">EUR (€)</option>
                <option value="USD">USD ($)</option>
                <option value="CHF">CHF</option>
                <option value="GBP">GBP (£)</option>
              </select>
            </div>
          </div>

          {/* 3 Enterprise Plans */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {PLAN_DESCRIPTIONS.map((plan) => {
              const active = planId === plan.id;
              return (
                <button
                  key={plan.id}
                  type="button"
                  onClick={() => {
                    setPlanId(plan.id);
                    if (nodeCount < plan.minNodes) setNodeCount(plan.minNodes);
                  }}
                  className={`text-left p-4 rounded-xl border transition-colors flex flex-col justify-between space-y-2.5 ${
                    active
                      ? 'bg-cyan-950/40 border-cyan-600'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="space-y-1">
                    <div className="text-xs font-bold text-slate-100">{plan.name}</div>
                    <div className="text-[11px] text-slate-400">{plan.audience}</div>
                  </div>
                  <div className="font-mono text-xs tabular-nums text-cyan-300">
                    €{plan.baseMonthlyEur.toLocaleString()}/mo + €{plan.perNodeMonthlyEur}/node
                  </div>
                  <div className="text-[10px] text-slate-400 leading-relaxed pt-1 border-t border-slate-800/80">
                    {plan.highlights}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Checkout Form */}
          <form onSubmit={handleCheckoutSubmit} noValidate className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="billing-org" className="text-xs font-medium text-slate-300 block">
                  Legal Organization Name
                </label>
                <input
                  id="billing-org"
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="Nordic Energy Transmission SA"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="billing-email" className="text-xs font-medium text-slate-300 block">
                  Finance / Treasury Email
                </label>
                <input
                  id="billing-email"
                  type="email"
                  value={billingEmail}
                  onChange={(e) => setBillingEmail(e.target.value)}
                  placeholder="treasury@organization.eu"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="billing-nodes" className="text-xs font-medium text-slate-300 block">
                  Protected Endpoints, Firewalls &amp; OT Assets ({selectedPlan.minNodes}–{selectedPlan.maxNodes.toLocaleString()})
                </label>
                <input
                  id="billing-nodes"
                  type="number"
                  min={selectedPlan.minNodes}
                  max={selectedPlan.maxNodes}
                  value={nodeCount}
                  onChange={(e) => setNodeCount(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="billing-rail" className="text-xs font-medium text-slate-300 block">
                  Enterprise Settlement Rail
                </label>
                <select
                  id="billing-rail"
                  value={paymentMethod}
                  onChange={(e) =>
                    setPaymentMethod(
                      e.target.value as
                        | 'SEPA_INSTANT'
                        | 'SWIFT_WIRE'
                        | 'CARD_TOKENIZED'
                        | 'CHORUS_PRO_MANDAT'
                        | 'SEPA_B2B_DD'
                    )
                  }
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="SEPA_INSTANT">SEPA Instant (ISO 20022 EUR · EPC / ACPR)</option>
                  <option value="CHORUS_PRO_MANDAT">Chorus Pro / Mandat Administratif (B2G · DGFiP / AIFE)</option>
                  <option value="SEPA_B2B_DD">Prélèvement SEPA B2B (Mandat RUM · EPC)</option>
                  <option value="SWIFT_WIRE">SWIFT Wire / Net-30 Purchase Order</option>
                  <option value="CARD_TOKENIZED">Tokenized Corporate Card (PCI-DSS v4.0.1 SAQ-A)</option>
                </select>
              </div>
            </div>

            {errorMsg && <div className="text-xs text-red-400 font-medium">{errorMsg}</div>}

            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <div className="text-[11px] font-mono text-slate-400">
                  Authoritative {billingCycle === 'annual' ? 'Annual (15% Off)' : 'Monthly'} Settlement Total
                </div>
                <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
                  {estimatedTotal.symbol}
                  {estimatedTotal.amount.toLocaleString()}
                  <span className="text-xs font-normal text-slate-400 ml-1.5">
                    {currency} / {billingCycle === 'annual' ? 'year' : 'month'}
                  </span>
                </div>
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
              >
                {isSubmitting ? t.billing.verifyingOrder : t.billing.submitOrder}
              </button>
            </div>
          </form>

          {latestReceipt && (
            <div className="p-4 rounded-xl bg-emerald-950/30 border border-emerald-800 space-y-2 text-xs font-mono">
              <div className="flex items-center justify-between">
                <span className="text-emerald-300 font-bold flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  Order Confirmed: {latestReceipt.invoiceId}
                </span>
                <button
                  type="button"
                  onClick={() => handleDownloadReceipt(latestReceipt)}
                  className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 underline"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Receipt JSON</span>
                </button>
              </div>
              <div className="text-slate-300">
                {latestReceipt.organization} · {latestReceipt.planName} ({latestReceipt.nodeCount.toLocaleString()} nodes) ·{' '}
                {latestReceipt.currency} {latestReceipt.totalAmount.toLocaleString()}
              </div>
              <div className="text-[10px] text-slate-400">
                {latestReceipt.pciMode} · PQC Seal: {latestReceipt.receiptSignature}
              </div>
            </div>
          )}
        </div>

        {/* Right: Verified Enterprise Settlement Ledger */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <FileCheck className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-bold text-slate-100">Verified Enterprise Invoice Ledger</h3>
              </div>
              <span className="text-[11px] font-mono text-slate-400">{invoices.length} records</span>
            </div>

            <div className="space-y-2.5 max-h-[430px] overflow-y-auto pr-1">
              {invoices.length === 0 ? (
                <div className="p-6 rounded-lg bg-slate-950/90 border border-slate-800 text-center space-y-2">
                  <div className="text-xs font-bold text-slate-200">
                    Pre-Seed MVP Sandbox Ledger (0 Client Invoices Yet)
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    No fabricated customer records are seeded. Submit a test licensing order on the left to generate a live server-calculated, ML-DSA-65 signed settlement receipt.
                  </p>
                </div>
              ) : (
                invoices.map((inv) => (
                  <div
                    key={inv.invoiceId}
                    className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 text-xs font-mono"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-slate-100">{inv.organization}</span>
                      <span className="text-emerald-400 font-bold tabular-nums">
                        {inv.currency} {inv.totalAmount.toLocaleString()}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {inv.invoiceId} · {inv.nodeCount.toLocaleString()} nodes · {inv.billingCycle}
                    </div>
                    <div className="flex items-center justify-between text-[10px] text-slate-500 pt-1 border-t border-slate-800/70">
                      <span>{inv.pciMode}</span>
                      <button
                        type="button"
                        onClick={() => handleDownloadReceipt(inv)}
                        className="text-cyan-400 hover:text-cyan-300"
                      >
                        Receipt JSON
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="text-[11px] text-slate-400 border-t border-slate-800 pt-3">
            Every settlement record is sealed with NIST FIPS 204 ML-DSA-65 for statutory financial audit reconciliation.
          </div>
        </div>
      </div>
      )}

      {/* SECTION 2: Institutional Investors & Key Regulated Customers */}
      <div id="investor-data-room" className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Capitalization Status & Investor Relations */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Landmark className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-bold text-slate-100">{t.billing.investorsHeading}</h2>
              </div>
              <span className="text-[11px] font-mono text-cyan-400 font-semibold tabular-nums">
                {CAPITALIZATION_STATUS.externalInvestorsCount} External Investors
              </span>
            </div>

            <div className="p-4 rounded-lg bg-slate-950/90 border border-slate-800 space-y-2">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="text-sm font-bold text-slate-100">
                  {CAPITALIZATION_STATUS.ownershipModel}
                </span>
                <span className="text-[11px] font-mono text-emerald-400">
                  {CAPITALIZATION_STATUS.statusLabel}
                </span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                {CAPITALIZATION_STATUS.governanceNote}
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-mono uppercase text-slate-500">
                Future Strategic Alignment Criteria
              </div>
              <ul className="space-y-2 text-xs text-slate-300">
                {CAPITALIZATION_STATUS.partnershipCriteria.map((criterion, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                    <span>{criterion}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-bold text-slate-200">
                Request Confidential Data Room Access
              </div>
              {user ? (
                <span className="inline-flex items-center gap-1 text-[10px] font-mono text-emerald-400">
                  <Cloud className="w-3 h-3" />
                  <span>Firestore Synced ({partnerInquiries.length})</span>
                </span>
              ) : (
                <button
                  type="button"
                  onClick={() => void signInWithGoogle()}
                  className="inline-flex items-center gap-1 text-[10px] font-mono text-cyan-400 hover:text-cyan-300 underline"
                >
                  <Cloud className="w-3 h-3" />
                  <span>Sign in with Google to persist</span>
                </button>
              )}
            </div>
            {investorSubmitted ? (
              <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center justify-between gap-2">
                <span className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>
                    Inquiry logged for <strong>{investorFirm}</strong> ({investorEmail})
                    {investorRecordId ? ` · Firestore ID ${investorRecordId}` : ' · Local session'}.
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setInvestorSubmitted(false);
                    setInvestorRecordId(null);
                    setInvestorFirm('');
                    setInvestorEmail('');
                  }}
                  className="text-cyan-400 hover:text-cyan-300 shrink-0"
                >
                  Reset
                </button>
              </div>
            ) : (
              <form onSubmit={handleInvestorInquiry} className="space-y-2.5">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <input
                    type="text"
                    value={investorFirm}
                    onChange={(e) => setInvestorFirm(e.target.value)}
                    placeholder="Institution / Sovereign Fund"
                    className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                  <input
                    type="email"
                    value={investorEmail}
                    onChange={(e) => setInvestorEmail(e.target.value)}
                    placeholder="partner@institution.eu"
                    className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                {investorError && (
                  <p className="text-[11px] font-mono text-amber-400">{investorError}</p>
                )}
                <button
                  type="submit"
                  disabled={isSavingInvestor}
                  className="px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50"
                >
                  {isSavingInvestor ? 'Logging to Data Room...' : 'Request Strategic Briefing'}
                </button>
              </form>
            )}

            {user && partnerInquiries.length > 0 && (
              <div className="pt-2 space-y-1.5">
                <div className="text-[10px] font-mono uppercase text-slate-500">
                  Saved Inquiries in Firestore ({partnerInquiries.length})
                </div>
                <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1">
                  {partnerInquiries.slice(0, 5).map((inq) => (
                    <div
                      key={inq.id}
                      className="p-2 rounded bg-slate-950 border border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono"
                    >
                      <div className="truncate">
                        <span className="text-slate-200 font-semibold">{inq.organization}</span>{' '}
                        <span className="text-slate-500">· {inq.inquiryType === 'INVESTOR_DATA_ROOM' ? 'Investor' : 'Design Partner'}</span>
                      </div>
                      <span className="text-emerald-400 shrink-0">{inq.status}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Target MVP Design-Partner Profiles (0 Production Clients Yet) */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Briefcase className="w-4 h-4 text-emerald-400" />
              <h2 className="text-sm font-bold text-slate-100">{t.billing.customersHeading}</h2>
            </div>
            <span className="text-[11px] font-mono text-emerald-400 font-semibold tabular-nums">
              {CAPITALIZATION_STATUS.productionClientsCount} Clients · Pilots Open
            </span>
          </div>

          <div className="divide-y divide-slate-800/80">
            {TARGET_MVP_BLUEPRINTS.map((bp) => (
              <div key={bp.id} className="py-3.5 first:pt-0 last:pb-0 flex gap-3.5 items-start">
                <div className="w-20 h-16 rounded-lg overflow-hidden border border-slate-800 bg-slate-950 shrink-0">
                  <img
                    src={bp.imageUrl}
                    alt={bp.imageAlt}
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover"
                    onError={(e) => {
                      (e.currentTarget as HTMLElement).style.display = 'none';
                    }}
                  />
                </div>
                <div className="space-y-1 flex-1 min-w-0">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                      <Building2 className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                      <span>{bp.archetype}</span>
                    </span>
                    <span className="text-[11px] font-mono text-emerald-400">{bp.pilotScope}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">
                    {bp.sector} · {bp.targetGeography} · {bp.mandatesAddressed}
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{bp.mvpObjective}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* SECTION 2B: Open-Source ERP, Payment Rails Audit (Cour des comptes / ACPR / DGFiP), SAS/SASU & Thesis */}
      {(viewSection === 'all' || viewSection === 'erp_governance' || viewSection === 'licensing') && (
        <ErpGovernanceThesisPanel />
      )}

      {/* SECTION 3: Commercial Terms and Conditions of Purchase & Limitation of Liability */}
      {(viewSection === 'all' || viewSection === 'licensing' || viewSection === 'terms') && (
        <PurchaseTermsPanel
          accepted={termsAccepted}
          onAcceptanceChange={setTermsAccepted}
        />
      )}
    </div>
  );
};
