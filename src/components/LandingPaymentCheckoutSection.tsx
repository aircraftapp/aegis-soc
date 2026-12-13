import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  Cloud,
  CreditCard,
  Download,
  ExternalLink,
  Landmark,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import {
  PersistedProcurementOrder,
  ProcurementSignatoryRole,
  useFirebase,
} from '../context/FirebaseContext';

export type PlanId =
  | 'soc_starter'
  | 'sovereign_enterprise'
  | 'critical_infra_mssp'
  | 'airgap_defense_enclave';

type CurrencyCode = 'EUR' | 'USD' | 'CHF' | 'GBP';
export type BillingCycle = 'annual' | 'pilot_90d' | 'monthly';
type PaymentRail =
  | 'CARD_TOKENIZED'
  | 'SEPA_INSTANT'
  | 'SEPA_B2B_DD'
  | 'CHORUS_PRO_MANDAT'
  | 'SWIFT_WIRE';

export interface CheckoutPrefillConfig {
  planId: PlanId;
  nodeCount: number;
  billingCycle: BillingCycle;
  nonce: number;
}

interface LandingPaymentCheckoutSectionProps {
  onLaunchBillingRoom: () => void;
  prefillConfig?: CheckoutPrefillConfig | null;
}

interface PlanSpec {
  id: PlanId;
  audience: string;
  name: string;
  baseMonthlyEur: number;
  perNodeMonthlyEur: number;
  minNodes: number;
  maxNodes: number;
  defaultNodes: number;
  sla: string;
  highlights: string[];
}

interface CheckoutInvoice {
  invoiceId: string;
  createdAt: string;
  organization: string;
  billingEmail: string;
  planId: PlanId;
  planName: string;
  nodeCount: number;
  billingCycle: BillingCycle;
  paymentMethod: PaymentRail;
  currency: CurrencyCode;
  totalAmount: number;
  status: 'PAID_VERIFIED' | 'INVOICE_ISSUED' | 'SETTLEMENT_PENDING';
  pciMode: string;
  receiptSignature: string;
  stripeSessionId?: string;
  purchaseOrderRef?: string;
  vatOrSiret?: string;
  signatoryRole?: ProcurementSignatoryRole;
}

const SIGNATORY_ROLES: Array<{ id: ProcurementSignatoryRole; label: string }> = [
  { id: 'CISO_RSSI', label: 'CISO / RSSI (Security Authority)' },
  { id: 'CFO_FINANCE', label: 'CFO / Finance & Treasury' },
  { id: 'CIO_INFRA', label: 'CIO / VP Infrastructure' },
  { id: 'CEO_BOARD', label: 'CEO / Managing Director' },
  { id: 'PROCUREMENT_LEGAL', label: 'Procurement & Legal Counsel' },
];

const PLAN_SPECS: PlanSpec[] = [
  {
    id: 'soc_starter',
    audience: 'For IT & RSSI teams (10–500 nodes)',
    name: 'SOC Essentials & NIS2 / RéCyF',
    baseMonthlyEur: 1490,
    perNodeMonthlyEur: 9,
    minNodes: 10,
    maxNodes: 500,
    defaultNodes: 50,
    sla: '99.9% SLA · Business Hours CSIRT',
    highlights: [
      'NIS2 & ANSSI RéCyF SI Governance Hub (Linux, Windows, Proxmox, Docker, Terraform, Veeam, Cisco, FortiGate)',
      'Hourly Chronological Threat Timeline & SHA-256 CTI CSV / SIEM JSON exports',
      'Layer 7 DPI modal, ASN/BGP lookup & Permissive OSS SBOM compliance catalog',
    ],
  },
  {
    id: 'sovereign_enterprise',
    audience: 'For regulated enterprises (50–25,000 nodes)',
    name: 'Sovereign Enterprise SOC & PQC',
    baseMonthlyEur: 4800,
    perNodeMonthlyEur: 14,
    minNodes: 50,
    maxNodes: 25000,
    defaultNodes: 250,
    sla: '99.95% SLA · 24/7 Sovereign CSIRT',
    highlights: [
      'Everything in SOC Essentials plus ML-KEM-768 PQC ZTNA & DORA CISO Audit Ledger',
      'Darktrace AI Analyst autonomous firewall blocking & SOAR efficacy JSON/CSV exports',
      'Interactive D3 force-directed network topology & live hardware TPM 2.0 attestation',
    ],
  },
  {
    id: 'critical_infra_mssp',
    audience: 'For OIV / OSE & industrial OT operators (250+ nodes)',
    name: 'Critical Infrastructure & OT MSSP',
    baseMonthlyEur: 11500,
    perNodeMonthlyEur: 11,
    minNodes: 250,
    maxNodes: 100000,
    defaultNodes: 1000,
    sla: '99.99% SLA · Dedicated Incident Commander',
    highlights: [
      'Nozomi Networks Guardian SCADA / OT anomaly telemetry & OT/IT PQC File Gateway',
      'Multi-tenant MSSP workspaces, subsea/satcom link overlays & legal evidence vault',
      'Chorus Pro B2G, SEPA B2B Direct Debit & Factur-X sovereign procurement support',
    ],
  },
];

const CURRENCY_META: Record<CurrencyCode, { symbol: string; multiplier: number }> = {
  EUR: { symbol: '€', multiplier: 1.0 },
  USD: { symbol: '$', multiplier: 1.08 },
  CHF: { symbol: 'CHF ', multiplier: 0.96 },
  GBP: { symbol: '£', multiplier: 0.85 },
};

const PAYMENT_RAILS: Array<{
  id: PaymentRail;
  label: string;
  settlementNote: string;
}> = [
  {
    id: 'CARD_TOKENIZED',
    label: 'Card (Stripe Hosted Checkout)',
    settlementNote: 'PCI-DSS v4.0.1 SAQ-A · Zero raw card storage',
  },
  {
    id: 'SEPA_INSTANT',
    label: 'SEPA Instant Transfer',
    settlementNote: 'ISO 20022 SCT Inst · Real-time EU settlement',
  },
  {
    id: 'SEPA_B2B_DD',
    label: 'SEPA B2B Direct Debit',
    settlementNote: 'Recurring enterprise RUM mandate',
  },
  {
    id: 'CHORUS_PRO_MANDAT',
    label: 'Chorus Pro (Public B2G)',
    settlementNote: 'DGFiP / AIFE Factur-X Mandat Administratif',
  },
  {
    id: 'SWIFT_WIRE',
    label: 'SWIFT Wire Purchase Order',
    settlementNote: 'Net-30 corporate treasury settlement',
  },
];

export const LandingPaymentCheckoutSection: React.FC<LandingPaymentCheckoutSectionProps> = ({
  onLaunchBillingRoom,
  prefillConfig,
}) => {
  const {
    user,
    isSigningIn,
    signInWithGoogle,
    procurementOrders,
    saveProcurementOrder,
  } = useFirebase();

  const [selectedPlanId, setSelectedPlanId] = useState<PlanId>('sovereign_enterprise');
  const [billingCycle, setBillingCycle] = useState<BillingCycle>('annual');
  const [currency, setCurrency] = useState<CurrencyCode>('EUR');
  const [nodeCount, setNodeCount] = useState<number>(250);
  const [paymentMethod, setPaymentMethod] = useState<PaymentRail>('CARD_TOKENIZED');
  const [organization, setOrganization] = useState<string>('');
  const [billingEmail, setBillingEmail] = useState<string>('');
  const [signatoryRole, setSignatoryRole] = useState<ProcurementSignatoryRole>('CISO_RSSI');
  const [purchaseOrderRef, setPurchaseOrderRef] = useState<string>('');
  const [vatOrSiret, setVatOrSiret] = useState<string>('');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [isSyncingOrder, setIsSyncingOrder] = useState<boolean>(false);
  const [cloudSyncState, setCloudSyncState] = useState<'idle' | 'saved' | 'skipped'>('idle');
  const [checkoutError, setCheckoutError] = useState<string | null>(null);
  const [gatewayStatus, setGatewayStatus] = useState<{
    stripeLive: boolean;
    pciBoundary: string;
  }>({
    stripeLive: false,
    pciBoundary: 'PCI-DSS v4.0.1 SAQ-A (Zero Raw PAN Storage)',
  });
  const [completedCheckout, setCompletedCheckout] = useState<{
    invoice: CheckoutInvoice;
    stripeCheckoutUrl: string | null;
    gatewayMode: string;
  } | null>(null);

  const selectedPlan = useMemo(
    () => PLAN_SPECS.find((p) => p.id === selectedPlanId) || PLAN_SPECS[1],
    [selectedPlanId]
  );

  // Sync executive pre-fill configuration from the CISO ROI & Business Case section
  useEffect(() => {
    if (!prefillConfig) return;
    const matchedPlan = PLAN_SPECS.find((p) => p.id === prefillConfig.planId) || PLAN_SPECS[1];
    setSelectedPlanId(matchedPlan.id);
    const clampedNodes = Math.max(
      matchedPlan.minNodes,
      Math.min(matchedPlan.maxNodes, prefillConfig.nodeCount)
    );
    setNodeCount(clampedNodes);
    setBillingCycle(prefillConfig.billingCycle);
    setCompletedCheckout(null);
    setCloudSyncState('idle');
    setCheckoutError(null);
  }, [prefillConfig?.nonce]);

  // Pre-fill corporate billing email when Google account is authenticated
  useEffect(() => {
    if (user?.email && !billingEmail) {
      setBillingEmail(user.email);
    }
  }, [user?.email, billingEmail]);

  useEffect(() => {
    let active = true;
    fetch('/api/payments/ledger')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data) {
          setGatewayStatus({
            stripeLive: Boolean(data.gatewayConfigured),
            pciBoundary: String(
              data.pciComplianceBoundary || 'PCI-DSS v4.0.1 SAQ-A (Zero Raw PAN Storage)'
            ),
          });
        }
      })
      .catch(() => {
        // Non-blocking fallback
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSelectPlan = (plan: PlanSpec) => {
    setSelectedPlanId(plan.id);
    setNodeCount((prev) => {
      if (prev < plan.minNodes || prev > plan.maxNodes) return plan.defaultNodes;
      return prev;
    });
    setCheckoutError(null);
  };

  const currencyInfo = CURRENCY_META[currency];
  const monthlySubtotalEur =
    selectedPlan.baseMonthlyEur + nodeCount * selectedPlan.perNodeMonthlyEur;
  const totalEur =
    billingCycle === 'annual'
      ? Math.round(monthlySubtotalEur * 12 * 0.85)
      : billingCycle === 'pilot_90d'
        ? Math.round(monthlySubtotalEur * 3 * 0.9)
        : monthlySubtotalEur;
  const displayTotal = Math.round(totalEur * currencyInfo.multiplier);
  const effectiveMonthlyDisplay =
    billingCycle === 'annual'
      ? Math.round(displayTotal / 12)
      : billingCycle === 'pilot_90d'
        ? Math.round(displayTotal / 3)
        : displayTotal;

  const formatMoney = (amount: number) =>
    `${currencyInfo.symbol}${amount.toLocaleString()}`;

  const persistInvoiceToFirestore = async (invoice: CheckoutInvoice) => {
    const savedId = await saveProcurementOrder({
      orderId: invoice.invoiceId,
      organization: invoice.organization,
      billingEmail: invoice.billingEmail,
      signatoryRole: invoice.signatoryRole || signatoryRole,
      planId: invoice.planId,
      planName: invoice.planName,
      nodeCount: invoice.nodeCount,
      billingCycle: invoice.billingCycle,
      paymentMethod: invoice.paymentMethod,
      currency: invoice.currency,
      totalAmount: invoice.totalAmount,
      purchaseOrderRef: invoice.purchaseOrderRef || purchaseOrderRef.trim(),
      vatOrSiret: invoice.vatOrSiret || vatOrSiret.trim(),
      status: invoice.status,
      receiptSignature: invoice.receiptSignature,
    });
    setCloudSyncState(savedId ? 'saved' : 'skipped');
  };

  const handleCheckoutSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setCheckoutError(null);
    setCloudSyncState('idle');

    const trimmedOrg = organization.trim();
    const trimmedEmail = billingEmail.trim();
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (trimmedOrg.length < 2) {
      setCheckoutError('Enter your legal organization name to generate a checkout order.');
      return;
    }
    if (!emailPattern.test(trimmedEmail)) {
      setCheckoutError('Enter a valid corporate billing email address.');
      return;
    }

    setIsSubmitting(true);
    try {
      const response = await fetch('/api/payments/create-checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          planId: selectedPlan.id,
          nodeCount,
          billingCycle,
          currency,
          paymentMethod,
          organization: trimmedOrg,
          billingEmail: trimmedEmail,
          signatoryRole,
          purchaseOrderRef: purchaseOrderRef.trim() || undefined,
          vatOrSiret: vatOrSiret.trim() || undefined,
        }),
      });

      const payload = (await response.json()) as {
        error?: string;
        invoice?: CheckoutInvoice;
        stripeCheckoutUrl?: string | null;
        gatewayMode?: string;
      };

      if (!response.ok || !payload.invoice) {
        setCheckoutError(
          payload.error || 'Unable to process checkout order. Check your details and try again.'
        );
        return;
      }

      const verifiedStripeUrl =
        typeof payload.stripeCheckoutUrl === 'string' &&
        payload.stripeCheckoutUrl.startsWith('https://checkout.stripe.com/')
          ? payload.stripeCheckoutUrl
          : null;

      setCompletedCheckout({
        invoice: payload.invoice,
        stripeCheckoutUrl: verifiedStripeUrl,
        gatewayMode: payload.gatewayMode || 'pci_sandbox',
      });

      if (user && user.emailVerified) {
        await persistInvoiceToFirestore(payload.invoice);
      } else {
        setCloudSyncState('skipped');
      }
    } catch {
      setCheckoutError('Network error while contacting the billing server. Please retry.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSignInAndSyncCompletedOrder = async () => {
    if (!completedCheckout) return;
    setIsSyncingOrder(true);
    try {
      const signedInUser = user || (await signInWithGoogle());
      if (signedInUser && signedInUser.emailVerified) {
        await persistInvoiceToFirestore(completedCheckout.invoice);
      }
    } finally {
      setIsSyncingOrder(false);
    }
  };

  const triggerJsonDownload = (filename: string, data: unknown) => {
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadReceiptJson = () => {
    if (!completedCheckout) return;
    triggerJsonDownload(
      `${completedCheckout.invoice.invoiceId.toLowerCase()}_receipt.json`,
      completedCheckout.invoice
    );
  };

  const handleDownloadPersistedOrderJson = (order: PersistedProcurementOrder) => {
    triggerJsonDownload(`${order.orderId.toLowerCase()}_cloud_receipt.json`, order);
  };

  const billingCycleLabel = (cycle: BillingCycle) => {
    if (cycle === 'annual') return 'Annual (-15%)';
    if (cycle === 'pilot_90d') return '90-Day Pilot (100% Credit)';
    return 'Monthly';
  };

  return (
    <div className="space-y-8">
      {/* Controls Bar: Billing Cycle & Currency */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <h3 className="text-lg font-bold text-slate-100">
            Transparent Licensing &amp; Direct Subscription Checkout
          </h3>
          <p className="text-xs text-slate-400">
            Server-authoritative pricing across Stripe Hosted Checkout, SEPA Instant, SEPA B2B, Chorus Pro B2G, and SWIFT Wire.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {/* Annual / 90-Day Pilot / Monthly Segmented Control */}
          <div
            role="group"
            aria-label="Billing cycle"
            className="inline-flex items-center p-0.5 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono"
          >
            <button
              type="button"
              onClick={() => setBillingCycle('annual')}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                billingCycle === 'annual'
                  ? 'bg-cyan-400 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Annual (-15%)
            </button>
            <button
              type="button"
              onClick={() => setBillingCycle('pilot_90d')}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                billingCycle === 'pilot_90d'
                  ? 'bg-emerald-400 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              90-Day Pilot
            </button>
            <button
              type="button"
              onClick={() => setBillingCycle('monthly')}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                billingCycle === 'monthly'
                  ? 'bg-cyan-400 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Monthly
            </button>
          </div>

          {/* Currency Selector */}
          <div
            role="group"
            aria-label="Currency selector"
            className="inline-flex items-center p-0.5 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono"
          >
            {(['EUR', 'USD', 'CHF', 'GBP'] as const).map((code) => (
              <button
                key={code}
                type="button"
                onClick={() => setCurrency(code)}
                className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  currency === code
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {code}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* 3 Selectable Plan Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {PLAN_SPECS.map((plan) => {
          const isSelected = plan.id === selectedPlan.id;
          const baseConverted = Math.round(plan.baseMonthlyEur * currencyInfo.multiplier);
          const perNodeConverted = Math.round(plan.perNodeMonthlyEur * currencyInfo.multiplier);
          return (
            <div
              key={plan.id}
              className={`rounded-xl border p-6 flex flex-col justify-between transition-colors ${
                isSelected
                  ? 'border-cyan-500 bg-slate-900/90'
                  : 'border-slate-800 bg-slate-900/40 hover:border-slate-700'
              }`}
            >
              <div className="space-y-4">
                <div className="space-y-1">
                  <div className="text-xs font-mono text-cyan-400">{plan.audience}</div>
                  <h4 className="text-base font-bold text-slate-100">{plan.name}</h4>
                  <div className="text-xs font-mono text-slate-400">{plan.sla}</div>
                </div>

                <div className="pt-3 border-t border-slate-800/90">
                  <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
                    <span className="text-2xl font-bold text-slate-100">
                      {formatMoney(baseConverted)}
                    </span>
                    <span className="text-xs text-slate-400">/ month base</span>
                  </div>
                  <div className="text-xs font-mono text-slate-400 mt-1 tabular-nums">
                    + {formatMoney(perNodeConverted)} per protected node / mo ·{' '}
                    {plan.minNodes.toLocaleString()}–{plan.maxNodes.toLocaleString()} nodes
                  </div>
                </div>

                <ul className="space-y-2.5 pt-2 text-xs text-slate-300 leading-relaxed">
                  {plan.highlights.map((item, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="pt-6 mt-4 border-t border-slate-800/80">
                <button
                  type="button"
                  onClick={() => handleSelectPlan(plan)}
                  className={`w-full py-2.5 px-4 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                    isSelected
                      ? 'bg-cyan-400 text-slate-950 hover:bg-cyan-300'
                      : 'bg-slate-950 text-slate-200 border border-slate-700 hover:border-cyan-500/60 hover:text-cyan-300'
                  }`}
                >
                  {isSelected ? 'Selected for Checkout' : `Select ${plan.name.split(' ')[0]} Tier`}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* Live Payment Checkout & Server-Authoritative Order Panel */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 lg:p-8">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* Left: Fleet Sizing & Order Summary */}
          <div className="lg:col-span-5 space-y-5">
            <div className="space-y-1.5">
              <div className="text-xs font-mono text-emerald-400 font-semibold">
                {gatewayStatus.pciBoundary}
              </div>
              <h4 className="text-base font-bold text-slate-100">
                Order Summary — {selectedPlan.name}
              </h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Final totals are computed strictly on the server before creating your Stripe Hosted Checkout session or enterprise settlement order.
              </p>
            </div>

            {/* Protected Nodes Slider */}
            <div className="space-y-2 pt-2">
              <div className="flex items-center justify-between text-xs font-mono">
                <label htmlFor="landing-checkout-nodes" className="text-slate-300">
                  Protected Nodes / Firewalls / Endpoints
                </label>
                <span className="text-cyan-300 font-bold tabular-nums">
                  {nodeCount.toLocaleString()} nodes
                </span>
              </div>
              <input
                id="landing-checkout-nodes"
                type="range"
                min={selectedPlan.minNodes}
                max={Math.min(selectedPlan.maxNodes, 5000)}
                step={selectedPlan.minNodes < 50 ? 10 : 50}
                value={Math.min(nodeCount, Math.min(selectedPlan.maxNodes, 5000))}
                onChange={(e) => setNodeCount(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
              <div className="flex justify-between text-[11px] font-mono text-slate-500 tabular-nums">
                <span>{selectedPlan.minNodes.toLocaleString()} min</span>
                <span>{Math.min(selectedPlan.maxNodes, 5000).toLocaleString()} slider cap</span>
              </div>
            </div>

            {/* Numeric Breakdown */}
            <div className="space-y-2.5 pt-4 border-t border-slate-800 text-xs font-mono tabular-nums">
              <div className="flex items-center justify-between text-slate-400">
                <span>Platform Base ({billingCycleLabel(billingCycle)})</span>
                <span className="text-slate-200">
                  {formatMoney(Math.round(selectedPlan.baseMonthlyEur * currencyInfo.multiplier))}/mo
                </span>
              </div>
              <div className="flex items-center justify-between text-slate-400">
                <span>Node Licensing ({nodeCount.toLocaleString()} nodes)</span>
                <span className="text-slate-200">
                  {formatMoney(
                    Math.round(nodeCount * selectedPlan.perNodeMonthlyEur * currencyInfo.multiplier)
                  )}
                  /mo
                </span>
              </div>
              {billingCycle === 'annual' && (
                <div className="flex items-center justify-between text-emerald-400">
                  <span>Annual Commitment Discount</span>
                  <span>-15% applied</span>
                </div>
              )}
              {billingCycle === 'pilot_90d' && (
                <div className="flex items-center justify-between text-emerald-400">
                  <span>Executive 90-Day Pilot Credit</span>
                  <span>-10% · 100% credited to Year 1</span>
                </div>
              )}
              <div className="flex items-baseline justify-between pt-3 border-t border-slate-800">
                <span className="text-slate-200 font-semibold">
                  {billingCycle === 'annual'
                    ? 'Annual Total Due'
                    : billingCycle === 'pilot_90d'
                      ? '90-Day Pilot Total Due'
                      : 'Monthly Total Due'}
                </span>
                <div className="text-right">
                  <div className="text-xl font-bold text-cyan-300">
                    {formatMoney(displayTotal)}
                  </div>
                  {(billingCycle === 'annual' || billingCycle === 'pilot_90d') && (
                    <div className="text-[11px] text-slate-400">
                      {formatMoney(effectiveMonthlyDisplay)} / month equivalent
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="pt-2 flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>
                  {gatewayStatus.stripeLive
                    ? 'Stripe Live Checkout Enabled'
                    : 'PCI-DSS SAQ-A Sandbox + Live SEPA/Wire Ready'}
                </span>
              </span>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                onClick={onLaunchBillingRoom}
                className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer whitespace-nowrap"
              >
                Open Full Billing &amp; ERP Ledger
              </button>
            </div>
          </div>

          {/* Right: Checkout Form or Confirmed Receipt */}
          <div className="lg:col-span-7 space-y-4">
            {/* Google Sign-In & Cloud Procurement Sync Bar */}
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 rounded-lg border border-slate-800 bg-slate-950/80 text-xs">
              <div className="flex items-center gap-2 text-slate-300 min-w-0">
                <Cloud
                  className={`w-4 h-4 shrink-0 ${
                    user ? 'text-emerald-400' : 'text-slate-500'
                  }`}
                />
                {user ? (
                  <span className="truncate font-mono text-[11px]">
                    Firestore Cloud Ledger active ·{' '}
                    <span className="text-emerald-300">{user.email}</span>
                  </span>
                ) : (
                  <span className="text-slate-400">
                    Sign in with Google to persist signed PO orders &amp; receipts to your Cloud Ledger.
                  </span>
                )}
              </div>
              {!user && (
                <button
                  type="button"
                  onClick={() => void signInWithGoogle()}
                  disabled={isSigningIn}
                  className="px-3 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 font-mono text-[11px] font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer disabled:opacity-50"
                >
                  {isSigningIn ? 'Authenticating...' : 'Sign in with Google'}
                </button>
              )}
            </div>

            {completedCheckout ? (
              <div className="rounded-xl border border-emerald-800/80 bg-emerald-950/20 p-6 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-emerald-900/60">
                  <div className="flex items-center gap-2 text-emerald-400 font-semibold text-sm">
                    <CheckCircle2 className="w-5 h-5 shrink-0" />
                    <span>
                      {completedCheckout.stripeCheckoutUrl
                        ? 'Stripe Hosted Checkout Session Created'
                        : 'Enterprise Settlement Order Confirmed'}
                    </span>
                  </div>
                  <span className="text-xs font-mono text-slate-300 tabular-nums">
                    {completedCheckout.invoice.invoiceId}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono tabular-nums">
                  <div>
                    <div className="text-slate-500">Organization</div>
                    <div className="text-slate-100 font-semibold mt-0.5">
                      {completedCheckout.invoice.organization}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Billing Contact &amp; Signatory</div>
                    <div className="text-slate-200 mt-0.5">
                      {completedCheckout.invoice.billingEmail}
                      {completedCheckout.invoice.signatoryRole
                        ? ` · ${completedCheckout.invoice.signatoryRole}`
                        : ''}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Subscription &amp; Scale</div>
                    <div className="text-slate-200 mt-0.5">
                      {completedCheckout.invoice.planName} ·{' '}
                      {completedCheckout.invoice.nodeCount.toLocaleString()} nodes (
                      {billingCycleLabel(completedCheckout.invoice.billingCycle)})
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Server-Verified Total</div>
                    <div className="text-cyan-300 font-bold mt-0.5">
                      {completedCheckout.invoice.currency}{' '}
                      {completedCheckout.invoice.totalAmount.toLocaleString()} ·{' '}
                      {completedCheckout.invoice.status}
                    </div>
                  </div>
                  {(completedCheckout.invoice.purchaseOrderRef ||
                    completedCheckout.invoice.vatOrSiret) && (
                    <div className="sm:col-span-2 flex flex-wrap gap-x-6 gap-y-1 pt-2 border-t border-emerald-900/50 text-[11px] text-slate-300">
                      {completedCheckout.invoice.purchaseOrderRef && (
                        <span>PO Ref: {completedCheckout.invoice.purchaseOrderRef}</span>
                      )}
                      {completedCheckout.invoice.vatOrSiret && (
                        <span>VAT / SIRET: {completedCheckout.invoice.vatOrSiret}</span>
                      )}
                    </div>
                  )}
                </div>

                <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-3 text-[11px] font-mono text-slate-400 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-slate-300">
                    <span>{completedCheckout.invoice.pciMode}</span>
                    {cloudSyncState === 'saved' && (
                      <span className="text-emerald-400 font-semibold">
                        Synced to Firestore Ledger
                      </span>
                    )}
                  </div>
                  <div className="truncate">
                    Receipt Seal:{' '}
                    <span className="text-emerald-300">
                      {completedCheckout.invoice.receiptSignature}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  {completedCheckout.stripeCheckoutUrl && (
                    <a
                      href={completedCheckout.stripeCheckoutUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                    >
                      <span>Continue to Stripe Hosted Checkout</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={handleDownloadReceiptJson}
                    className="px-4 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Download Signed Receipt (.json)</span>
                  </button>
                  {cloudSyncState !== 'saved' && (
                    <button
                      type="button"
                      onClick={() => void handleSignInAndSyncCompletedOrder()}
                      disabled={isSyncingOrder || isSigningIn}
                      className="px-4 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-emerald-700/70 text-emerald-300 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer disabled:opacity-50"
                    >
                      <Cloud className="w-3.5 h-3.5" />
                      <span>
                        {isSyncingOrder
                          ? 'Syncing...'
                          : user
                            ? 'Save Order to Firestore'
                            : 'Sign in with Google to Save'}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      setCompletedCheckout(null);
                      setCloudSyncState('idle');
                    }}
                    className="px-3 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
                  >
                    Configure Another Order
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleCheckoutSubmit} noValidate className="space-y-5">
                {/* Payment Rail Selector */}
                <div className="space-y-2">
                  <label className="text-xs font-medium text-slate-300 block">
                    Payment &amp; Procurement Rail
                  </label>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {PAYMENT_RAILS.map((rail) => {
                      const active = paymentMethod === rail.id;
                      return (
                        <button
                          key={rail.id}
                          type="button"
                          onClick={() => setPaymentMethod(rail.id)}
                          className={`p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                            active
                              ? 'border-cyan-500 bg-cyan-950/30 text-slate-100'
                              : 'border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center gap-2 text-xs font-semibold">
                            {rail.id === 'CARD_TOKENIZED' ? (
                              <CreditCard className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                            ) : rail.id === 'CHORUS_PRO_MANDAT' ? (
                              <Landmark className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                            ) : (
                              <Building2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                            )}
                            <span className="truncate">{rail.label}</span>
                          </div>
                          <div className="text-[11px] text-slate-400 mt-1 truncate">
                            {rail.settlementNote}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Organization & Corporate Billing Email */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="checkout-org"
                      className="text-xs font-medium text-slate-300 block"
                    >
                      Legal Organization Name
                    </label>
                    <input
                      id="checkout-org"
                      type="text"
                      required
                      value={organization}
                      onChange={(e) => setOrganization(e.target.value)}
                      placeholder="Meridian Grid Systems SAS"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="checkout-email"
                      className="text-xs font-medium text-slate-300 block"
                    >
                      Corporate Billing Email
                    </label>
                    <input
                      id="checkout-email"
                      type="email"
                      required
                      value={billingEmail}
                      onChange={(e) => setBillingEmail(e.target.value)}
                      placeholder="finance@organization.eu"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>

                {/* Executive Signatory Role, PO Number & EU VAT / SIRET */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="checkout-signatory"
                      className="text-xs font-medium text-slate-300 block"
                    >
                      Authorizing Role
                    </label>
                    <select
                      id="checkout-signatory"
                      value={signatoryRole}
                      onChange={(e) =>
                        setSignatoryRole(e.target.value as ProcurementSignatoryRole)
                      }
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {SIGNATORY_ROLES.map((role) => (
                        <option key={role.id} value={role.id}>
                          {role.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="checkout-po"
                      className="text-xs font-medium text-slate-300 block"
                    >
                      PO Number (Optional)
                    </label>
                    <input
                      id="checkout-po"
                      type="text"
                      value={purchaseOrderRef}
                      onChange={(e) => setPurchaseOrderRef(e.target.value)}
                      placeholder="PO-2026-SEC-401"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="checkout-vat"
                      className="text-xs font-medium text-slate-300 block"
                    >
                      EU VAT / SIRET / Chorus
                    </label>
                    <input
                      id="checkout-vat"
                      type="text"
                      value={vatOrSiret}
                      onChange={(e) => setVatOrSiret(e.target.value)}
                      placeholder="FR42 891023456"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>

                {checkoutError && (
                  <div role="alert" className="text-xs text-rose-400 font-medium">
                    {checkoutError}
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-slate-800">
                  <div className="text-xs text-slate-400 inline-flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>Zero card numbers stored · Server-signed receipt</span>
                  </div>
                  <button
                    type="submit"
                    disabled={isSubmitting}
                    className="px-5 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-2 whitespace-nowrap shrink-0 transition-colors disabled:opacity-50 cursor-pointer"
                  >
                    <span>
                      {isSubmitting
                        ? 'Processing Order...'
                        : paymentMethod === 'CARD_TOKENIZED'
                          ? `Pay ${formatMoney(displayTotal)} via Checkout`
                          : `Generate ${formatMoney(displayTotal)} Settlement Order`}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      </div>

      {/* Synced Firestore Procurement Orders & Signed Receipts Ledger */}
      {user && procurementOrders.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Cloud className="w-4 h-4 text-emerald-400 shrink-0" />
              <h4 className="text-sm font-bold text-slate-100">
                Your Saved Cloud Procurement Orders &amp; Receipts
              </h4>
            </div>
            <span className="text-xs font-mono text-slate-400 tabular-nums">
              {procurementOrders.length} synced in Firestore ({user.email})
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2 pr-4 font-semibold">Order ID</th>
                  <th className="py-2 pr-4 font-semibold">Organization</th>
                  <th className="py-2 pr-4 font-semibold">Tier &amp; Term</th>
                  <th className="py-2 pr-4 font-semibold">Rail / PO</th>
                  <th className="py-2 pr-4 font-semibold text-right">Total</th>
                  <th className="py-2 text-right font-semibold">Receipt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 tabular-nums">
                {procurementOrders.slice(0, 6).map((order) => (
                  <tr key={order.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 text-cyan-300 font-semibold whitespace-nowrap">
                      {order.orderId}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-200">
                      <div>{order.organization}</div>
                      <div className="text-[10px] text-slate-500">
                        {order.signatoryRole} · {order.createdAtLabel}
                      </div>
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300 whitespace-nowrap">
                      {order.planName.split(' ')[0]} · {order.nodeCount.toLocaleString()} nodes (
                      {order.billingCycle})
                    </td>
                    <td className="py-2.5 pr-4 text-slate-400 whitespace-nowrap">
                      {order.paymentMethod}
                      {order.purchaseOrderRef ? ` · ${order.purchaseOrderRef}` : ''}
                    </td>
                    <td className="py-2.5 pr-4 text-right text-emerald-300 font-semibold whitespace-nowrap">
                      {order.currency} {order.totalAmount.toLocaleString()}
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleDownloadPersistedOrderJson(order)}
                        className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                      >
                        <Download className="w-3 h-3" />
                        <span>JSON</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
