import React, { useState, useEffect } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Terminal,
  Network,
  Lock,
  Leaf,
  BookOpen,
  CreditCard,
  Building2,
  Languages,
  Menu,
  X,
  Landmark,
  Ship,
  Scale,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import {
  REGULATORY_FRAMEWORKS,
  RegulatoryFrameworkSpec,
} from '../data/complianceAndSustainabilityData';
import {
  VISUAL_ASSETS,
  RESEARCH_PUBLICATIONS,
  CAPITALIZATION_STATUS,
  TARGET_MVP_BLUEPRINTS,
} from '../data/knowledgeAndEnterpriseData';
import {
  INVESTOR_BANKABILITY_PILLARS,
  PROJECT_TRADE_FINANCE_VEHICLES,
} from '../data/projectTradeFinanceData';
import { useI18n, SUPPORTED_LANGUAGES } from '../i18n/translations';
import { useFirebase } from '../context/FirebaseContext';
import { AegisCoreLogo } from './AegisCoreLogo';
import heroProjectTradeFinanceImg from '../assets/images/hero_project_trade_finance_1795984748558.jpg';
import tradeFinanceCorridorImg from '../assets/images/trade_finance_corridor_1795984748932.jpg';

interface LandingPageProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({ onLaunchApp }) => {
  const { lang, setLang, t } = useI18n();
  const { user, signInWithGoogle, submitPartnerInquiry } = useFirebase();
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [investorRole, setInvestorRole] = useState('Infrastructure Lender / Development Bank');
  const [fleetScale, setFleetScale] = useState('€2M – €10M Trade Credit / Senior Loan');
  const [primaryStack, setPrimaryStack] = useState('European Low-Energy Data Center Fund (€45M)');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitted, setIsSubmitted] = useState(false);
  const [persistedInquiryId, setPersistedInquiryId] = useState<string | null>(null);
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<string>('project-trade-finance');
  const [activeVehicleId, setActiveVehicleId] = useState<string>(PROJECT_TRADE_FINANCE_VEHICLES[0].id);

  // Interactive Regulatory Compliance tab
  const [activeFrameworkId, setActiveFrameworkId] = useState<RegulatoryFrameworkSpec['id']>('NIS2');

  // Live factual CISA KEV catalog telemetry from server proxy
  const [kevSummary, setKevSummary] = useState<{
    totalCount: number;
    dateReleased: string;
    sourceMode: string;
  } | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/live-security/kev')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data && typeof data.totalCount === 'number') {
          setKevSummary({
            totalCount: data.totalCount,
            dateReleased: String(data.dateReleased || ''),
            sourceMode: String(data.sourceMode || 'verified_catalog_snapshot'),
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

  // Scroll-spy for top navigation links
  useEffect(() => {
    const sectionIds = [
      'project-trade-finance',
      'architecture',
      'pqc-compliance',
      'sustainability',
      'investors-billing',
    ];
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        if (visible.length > 0 && visible[0].target.id) {
          setActiveSection(visible[0].target.id);
        }
      },
      { rootMargin: '-25% 0px -55% 0px', threshold: [0.1, 0.3, 0.6] }
    );
    sectionIds.forEach((id) => {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });
    return () => observer.disconnect();
  }, []);

  // Dismiss mobile nav drawer with Escape
  useEffect(() => {
    if (!isMobileNavOpen) return;
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsMobileNavOpen(false);
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [isMobileNavOpen]);

  const activeFramework =
    REGULATORY_FRAMEWORKS.find((f) => f.id === activeFrameworkId) || REGULATORY_FRAMEWORKS[0];
  const activeVehicle =
    PROJECT_TRADE_FINANCE_VEHICLES.find((v) => v.id === activeVehicleId) ||
    PROJECT_TRADE_FINANCE_VEHICLES[0];

  const handleRequestDemo = async (e: React.FormEvent) => {
    e.preventDefault();
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!organization.trim()) {
      setFormError('Enter your organization name to schedule a technical architecture review.');
      return;
    }
    if (!emailPattern.test(email.trim())) {
      setFormError('Enter a valid work email address.');
      return;
    }

    setFormError(null);
    setPersistedInquiryId(null);
    setIsSubmittingReview(true);
    try {
      if (user && user.emailVerified) {
        const id = await submitPartnerInquiry({
          organization: organization.trim(),
          contactEmail: email.trim(),
          inquiryType: 'DESIGN_PARTNER_PILOT',
          fleetScale,
          primaryStack,
        });
        setPersistedInquiryId(id);
      }
      setIsSubmitted(true);
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : 'Unable to save inquiry to Firestore. Try again.'
      );
    } finally {
      setIsSubmittingReview(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-cyan-500/20 selection:text-cyan-200">
      {/* Strict 3-Zone Top Bar Contract (Scroll-Spy Active Links + Responsive Drawer) */}
      <header className="sticky top-0 z-40 bg-slate-950/90 backdrop-blur-md border-b border-slate-800/90">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-6">
          {/* Zone 1: Single clean brand logo + wordmark */}
          <a
            href="#top"
            className="inline-flex items-center gap-2.5 text-base sm:text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0"
          >
            <AegisCoreLogo size="sm" />
            <span>AegisCore</span>
          </a>

          {/* Zone 2: 5 concise single-line nav links with active section indicator */}
          <nav
            aria-label="Primary landing navigation"
            className="hidden lg:flex items-center gap-6 xl:gap-8 text-sm font-medium"
          >
            {[
              { id: 'project-trade-finance', label: 'Project & Trade Finance' },
              { id: 'architecture', label: 'Risk Containment' },
              { id: 'pqc-compliance', label: 'Regulatory & Legal' },
              { id: 'sustainability', label: 'Energy Economics' },
              { id: 'investors-billing', label: 'Investor Terms' },
            ].map((item) => {
              const isCurrent = activeSection === item.id;
              return (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  aria-current={isCurrent ? 'location' : undefined}
                  className={`relative py-1 transition-colors whitespace-nowrap shrink-0 ${
                    isCurrent ? 'text-cyan-300' : 'text-slate-300 hover:text-white'
                  }`}
                >
                  {item.label}
                  {isCurrent && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-0 -bottom-[21px] h-0.5 bg-cyan-400 rounded-full"
                    />
                  )}
                </a>
              );
            })}
          </nav>

          {/* Zone 3: Single primary CTA + Responsive Drawer Trigger */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => onLaunchApp('overview')}
              className="px-3.5 sm:px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 cursor-pointer"
            >
              <span>{t.nav.openConsole}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setIsMobileNavOpen((prev) => !prev)}
              className="lg:hidden p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-200 hover:text-white hover:border-slate-700 transition-colors"
              aria-label={isMobileNavOpen ? t.consoleNav.actions.closeMenu : t.consoleNav.actions.openMenu}
              aria-expanded={isMobileNavOpen}
            >
              {isMobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Mobile / Tablet Navigation Drawer */}
        {isMobileNavOpen && (
          <nav
            aria-label="Mobile landing navigation"
            className="lg:hidden border-t border-slate-800 bg-slate-950/98 px-4 sm:px-6 py-4 space-y-3 text-sm shadow-2xl"
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              {[
                { id: 'project-trade-finance', label: 'Project & Trade Finance' },
                { id: 'architecture', label: 'Risk Containment' },
                { id: 'pqc-compliance', label: 'Regulatory & Legal' },
                { id: 'sustainability', label: 'Energy Economics' },
                { id: 'investors-billing', label: 'Investor Terms' },
              ].map((item) => {
                const isCurrent = activeSection === item.id;
                return (
                  <a
                    key={item.id}
                    href={`#${item.id}`}
                    onClick={() => setIsMobileNavOpen(false)}
                    className={`px-3 py-2 rounded-lg transition-colors border ${
                      isCurrent
                        ? 'bg-cyan-500/12 border-cyan-500/35 text-cyan-200 font-semibold'
                        : 'border-transparent text-slate-200 hover:bg-slate-900 hover:text-cyan-300'
                    }`}
                  >
                    {item.label}
                  </a>
                );
              })}
            </div>

            <div className="pt-3 border-t border-slate-800 grid grid-cols-2 gap-2 text-xs font-mono">
              <button
                type="button"
                onClick={() => {
                  setIsMobileNavOpen(false);
                  onLaunchApp('architecture');
                }}
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-cyan-500/50 text-cyan-300 text-left truncate transition-colors"
              >
                {t.consoleNav.tabs.architecture}
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsMobileNavOpen(false);
                  onLaunchApp('cti_maps');
                }}
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-cyan-500/50 text-cyan-300 text-left truncate transition-colors"
              >
                {t.consoleNav.tabs.cti_maps}
              </button>
            </div>

            <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                <Languages className="w-3.5 h-3.5" />
                {t.consoleNav.actions.language}
              </span>
              <div className="flex items-center gap-1">
                {SUPPORTED_LANGUAGES.map((opt) => (
                  <button
                    key={opt.code}
                    type="button"
                    onClick={() => setLang(opt.code)}
                    className={`px-2 py-0.5 rounded text-[11px] font-mono border transition-colors ${
                      lang === opt.code
                        ? 'bg-cyan-500/15 border-cyan-500/45 text-cyan-200 font-bold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </nav>
        )}
      </header>

      <main id="top">
        {/* Section 1: Asymmetric Editorial Hero */}
        <section className="max-w-7xl mx-auto px-6 pt-12 pb-16 lg:pt-20 lg:pb-20">
          {/* Editorial Language Selector Bar (preserves strict 3-zone header contract) */}
          <div className="flex flex-wrap items-center justify-between gap-4 pb-8 mb-8 border-b border-slate-800/70">
            <p className="text-xs font-medium text-cyan-400 tracking-wide">
              Project Finance · Trade Finance · Infrastructure Risk Management
            </p>
            <div className="flex items-center gap-1.5 text-xs font-mono">
              <Languages className="w-3.5 h-3.5 text-slate-500 mr-1" />
              {SUPPORTED_LANGUAGES.map((opt) => (
                <button
                  key={opt.code}
                  type="button"
                  onClick={() => setLang(opt.code)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer ${
                    lang === opt.code
                      ? 'bg-slate-800 text-cyan-300 font-bold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title={opt.nativeName}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-between space-y-8">
              <div className="space-y-6">
                <h1
                  className="font-bold tracking-tight text-slate-100 leading-[1.08]"
                  style={{
                    fontSize: 'clamp(2.25rem, 4vw, 3.5rem)',
                    textWrap: 'balance',
                  }}
                >
                  Protecting Cash Flows Across European Infrastructure &amp; Trade Finance
                </h1>

                <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                  A single cyber outage can halt a port, freeze an energy grid, or trigger loan defaults. We structure bankable European data centers, power grids, and trade credit facilities with built-in automated cyber defense—lowering loss probability, cutting energy bills, and satisfying European regulators from day one.
                </p>
              </div>

              <div className="space-y-6">
                <div className="flex flex-wrap items-center gap-5">
                  <a
                    href="#contact"
                    className="px-6 py-3 text-sm font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2"
                  >
                    <span>Request Investor Data Room</span>
                    <ArrowRight className="w-4 h-4" />
                  </a>

                  <button
                    type="button"
                    onClick={() => onLaunchApp('billing')}
                    className="text-sm font-medium text-slate-300 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 underline underline-offset-4 decoration-slate-700 hover:decoration-cyan-400 cursor-pointer"
                  >
                    <span>Open Revenue Forecast &amp; Investor Console</span>
                    <ArrowUpRight className="w-4 h-4" />
                  </button>
                </div>

                {/* Plain-English financial & regulatory standards strip */}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-slate-400 pt-4 border-t border-slate-800/80 font-mono">
                  <span>Equator Principles (Lender Risk Rules)</span>
                  <span aria-hidden="true">·</span>
                  <span>European Green Financing Rules</span>
                  <span aria-hidden="true">·</span>
                  <span>French Sovereign Cloud Certification</span>
                  <span aria-hidden="true">·</span>
                  <span>European Financial Resilience Law</span>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="relative w-full h-80 sm:h-96 lg:h-full min-h-[400px] rounded-xl overflow-hidden border border-slate-800 bg-slate-900">
                <img
                  src={heroProjectTradeFinanceImg}
                  alt="European deep-water maritime trade port, offshore wind energy corridor, and institutional financial district at dusk"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/25 to-transparent pointer-events-none" />
                <div className="absolute bottom-5 left-5 right-5 flex flex-col sm:flex-row sm:items-end justify-between gap-2 text-xs">
                  <div>
                    <div className="font-semibold text-slate-100">
                      Real-Asset Infrastructure &amp; Cross-Border Trade Corridors
                    </div>
                    <div className="text-slate-300 mt-0.5">
                      Low-energy data centers, maritime ports, and power grids structured for commercial lenders, development banks, export credit agencies, and equity funds.
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 4-Column Financial & Risk-Management Math Strip */}
          <div className="mt-14 grid grid-cols-2 lg:grid-cols-4 border-y border-slate-800 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
            <div className="py-6 lg:pr-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-100">
                €135M
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                Target financing pipeline across 3 structured infrastructure and trade-credit vehicles
              </div>
            </div>

            <div className="py-6 lg:px-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-emerald-400">
                1.38x–1.42x
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                Target cash-flow coverage ratio above annual debt payments, paired with 90–180 day trade cycles
              </div>
            </div>

            <div className="py-6 lg:px-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-100">
                {kevSummary ? kevSummary.totalCount.toLocaleString() : 'Live'}
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                {kevSummary
                  ? `Active global security threats checked daily (${kevSummary.sourceMode === 'live' ? 'live government feed' : `updated ${kevSummary.dateReleased}`}) to prevent asset shutdowns`
                  : 'Daily automated global threat checks protecting infrastructure uptime and insurance coverage'}
              </div>
            </div>

            <div className="py-6 lg:pl-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-cyan-300">
                1.14 Ratio
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                Data center energy efficiency (vs. 1.58 industry average), lowering electricity costs and qualifying for green loans
              </div>
            </div>
          </div>
        </section>

        {/* Section 1b: Project Finance & Trade Finance Investor Showcase */}
        <section
          id="project-trade-finance"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-12"
        >
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">
                Institutional Structuring · Development Banks · Export Credit Agencies · Commercial Lenders · Equity Funds
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Structured Project Finance &amp; Trade Finance Vehicles
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Select a financing vehicle below to review the debt-and-equity structure, collateral backing, target returns, and how built-in cyber protection reduces operational default risk for lenders.
              </p>
            </div>

            <button
              type="button"
              onClick={() => onLaunchApp('billing')}
              className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Landmark className="w-3.5 h-3.5" />
              <span>Open Revenue Forecast &amp; Pitch Deck</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Interactive 3-Vehicle Selector Tabs */}
          <div
            role="tablist"
            aria-label="Project Finance and Trade Finance Vehicles"
            className="grid grid-cols-1 md:grid-cols-3 gap-4"
          >
            {PROJECT_TRADE_FINANCE_VEHICLES.map((vehicle) => {
              const isActive = vehicle.id === activeVehicle.id;
              return (
                <button
                  key={vehicle.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => setActiveVehicleId(vehicle.id)}
                  className={`text-left p-5 rounded-xl border transition-colors cursor-pointer space-y-2 ${
                    isActive
                      ? 'bg-slate-900 border-cyan-500/70'
                      : 'bg-slate-900/40 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className={isActive ? 'text-cyan-300 font-semibold' : 'text-slate-400'}>
                      {vehicle.indexLabel}. {vehicle.category}
                    </span>
                    <span className="text-slate-100 font-bold tabular-nums">{vehicle.facilitySize}</span>
                  </div>
                  <div className="text-sm font-bold text-slate-100 leading-snug">{vehicle.title}</div>
                  <div className="text-[11px] font-mono text-slate-400">
                    {vehicle.tenor} · {vehicle.targetDscrOrYield}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Active Vehicle Deal Sheet & Capital Stack Visualizer */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 lg:p-8 space-y-8">
            <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-6 pb-6 border-b border-slate-800">
              <div className="space-y-2 max-w-2xl">
                <div className="text-xs font-mono text-cyan-400">
                  {activeVehicle.category} · {activeVehicle.jurisdiction}
                </div>
                <h3 className="text-xl font-bold text-slate-100">{activeVehicle.title}</h3>
                <p className="text-sm text-slate-300 leading-relaxed">{activeVehicle.thesis}</p>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 font-mono shrink-0">
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Target Facility</div>
                  <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
                    {activeVehicle.facilitySize}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">{activeVehicle.targetDscrOrYieldLabel}</div>
                  <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
                    {activeVehicle.targetDscrOrYield}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 col-span-2 sm:col-span-1">
                  <div className="text-[10px] text-slate-500">Equity Return Profile</div>
                  <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
                    {activeVehicle.targetIrr}
                  </div>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
              {/* Capital Stack Breakdown */}
              <div className="lg:col-span-7 space-y-4">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="font-bold text-slate-100">Indicative Capital Stack &amp; Syndication Tranches</span>
                  <span className="text-slate-400">{activeVehicle.tenor}</span>
                </div>

                {/* Stacked Bar */}
                <div className="w-full h-3 rounded-full overflow-hidden flex bg-slate-950 border border-slate-800">
                  {activeVehicle.capitalStack.map((tranche, i) => (
                    <div
                      key={tranche.tranche}
                      style={{ width: `${tranche.sharePct}%` }}
                      className={
                        i === 0 ? 'bg-cyan-400' : i === 1 ? 'bg-emerald-400' : 'bg-amber-400'
                      }
                      title={`${tranche.tranche}: ${tranche.sharePct}%`}
                    />
                  ))}
                </div>

                <div className="divide-y divide-slate-800 border border-slate-800 rounded-xl bg-slate-950">
                  {activeVehicle.capitalStack.map((tranche, i) => (
                    <div
                      key={tranche.tranche}
                      className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                    >
                      <div className="space-y-0.5">
                        <div className="font-semibold text-slate-100 flex items-center gap-2">
                          <span
                            className={`font-mono font-bold tabular-nums ${
                              i === 0 ? 'text-cyan-400' : i === 1 ? 'text-emerald-400' : 'text-amber-400'
                            }`}
                          >
                            {tranche.sharePct}%
                          </span>
                          <span>{tranche.tranche}</span>
                        </div>
                        <div className="text-[11px] text-slate-400">{tranche.providerArchetype}</div>
                      </div>
                      <span className="font-mono text-slate-200 font-semibold tabular-nums shrink-0">
                        {tranche.pricingBand}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Collateral, Standards & Cyber-Bankability Advantage */}
              <div className="lg:col-span-5 space-y-4">
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
                    <Scale className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Security Package &amp; Collateral</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{activeVehicle.assetCollateral}</p>
                </div>

                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
                    <Ship className="w-3.5 h-3.5 shrink-0" />
                    <span>Cyber-Resilience Covenant Advantage</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {activeVehicle.cyberBankabilityImpact}
                  </p>
                </div>

                <div className="text-xs font-mono text-slate-400 pt-1">
                  Standards:{' '}
                  <span className="text-slate-200">{activeVehicle.covenantStandards.join(' · ')}</span>
                </div>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-[11px] font-mono text-slate-500">
              <span>
                Illustrative structuring model for qualified institutional investors, development banks, export credit agencies, and commercial lenders. Not a public securities offering.
              </span>
              <a
                href="#contact"
                className="text-cyan-400 hover:text-cyan-300 font-semibold inline-flex items-center gap-1 shrink-0"
              >
                <span>Request Term Sheet &amp; Credit Model</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>

          {/* Editorial Split: Boardroom Deal-Flow Visual + 4 Bankability Pillars */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
            <div className="lg:col-span-6">
              <div className="relative w-full h-72 sm:h-80 lg:h-full min-h-[340px] rounded-xl overflow-hidden border border-slate-800 bg-slate-900">
                <img
                  src={tradeFinanceCorridorImg}
                  alt="European institutional project finance and trade finance structuring boardroom overlooking renewable energy grid and maritime port logistics"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-5 left-5 right-5 text-xs">
                  <div className="font-semibold text-slate-100">
                    Joint Credit-Committee &amp; Technical Architecture Diligence
                  </div>
                  <div className="text-slate-300 mt-0.5">
                    Bridging project-finance sponsors, export credit agencies, trade banks, and sovereign security engineers in one auditable platform.
                  </div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6 grid grid-cols-1 sm:grid-cols-2 gap-5">
              {INVESTOR_BANKABILITY_PILLARS.map((pillar) => (
                <div
                  key={pillar.index}
                  className="p-5 rounded-xl border border-slate-800 bg-slate-900/40 flex flex-col justify-between space-y-3"
                >
                  <div className="space-y-2">
                    <div className="text-xs font-mono text-cyan-400">
                      {pillar.index}. Bankability Pillar
                    </div>
                    <h3 className="text-sm font-bold text-slate-100">{pillar.title}</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">{pillar.outcome}</p>
                  </div>
                  <div className="pt-3 border-t border-slate-800 text-xs font-mono text-emerald-400 font-semibold">
                    {pillar.metric}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Section 2: Plain-English Risk Containment Across 4 Operational Zones */}
        <section id="architecture" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 mb-12">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">Operational Risk Containment</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Firewalls Between Office Computers and Revenue-Generating Assets
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Most major industrial losses happen because an employee&apos;s compromised email spreads into core data centers or physical plant controls. We isolate operations into four sealed compartments so an incident in one area cannot halt revenue or damage physical equipment.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-4 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('architecture')}
                className="px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              >
                <span>Inspect Technical Diagrams (For Engineers)</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('topology')}
                className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <span>View Live Network Map</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Architectural Visual */}
          <div className="relative mb-8 rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[21/9]">
            <img
              src={VISUAL_ASSETS.fourDomainMicroseg}
              alt="Four-zone security layout separating corporate networks, data centers, gateway buffers, and physical industrial substations"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.currentTarget as HTMLElement).style.display = 'none';
              }}
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-slate-950/20 to-transparent pointer-events-none" />
            <div className="absolute bottom-4 left-5 right-5 flex flex-wrap items-end justify-between gap-2 text-xs">
              <div className="font-semibold text-slate-100">
                Four-Zone Separation: Office Systems → Data Center → One-Way Security Gate → Physical Industrial Plant
              </div>
              <span className="font-mono text-cyan-300">
                Blast-Radius Contained by Design
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {[
              {
                num: '01',
                zone: 'Corporate Offices & User Devices',
                risk: 'Phishing emails and stolen passwords start over 70% of major corporate breaches.',
                protection:
                  'Every employee login is verified continuously, and any suspicious laptop is isolated automatically before it can reach financial or operational servers.',
                value: 'Stops everyday human error from becoming a balance-sheet event.',
              },
              {
                num: '02',
                zone: 'Core Data Centers & Cloud Databases',
                risk: 'Unauthorized movement between servers exposes customer records and triggers regulatory fines.',
                protection:
                  'Each database and application runs inside its own locked perimeter with encrypted European hosting and tamper-evident audit logs.',
                value: 'Protects recurring software revenue and limits legal fine exposure.',
              },
              {
                num: '03',
                zone: 'One-Way Security Buffer Zone',
                risk: 'Direct internet links into factories or ports allow ransomware to paralyze operations.',
                protection:
                  'Monitoring data flows out to dashboards across a strict one-way security barrier while blocking all incoming remote commands.',
                value: 'Gives lenders real-time performance reporting with zero remote-takeover risk.',
              },
              {
                num: '04',
                zone: 'Physical Infrastructure (Ports, Grids & Sensors)',
                risk: 'Outdated factory controllers and camera sensors are prime targets for state-level sabotage.',
                protection:
                  'Automated scans check equipment fingerprints daily and instantly quarantine any device showing tampering or weak factory passwords.',
                value: 'Safeguards physical collateral value and continuous availability payments.',
              },
            ].map((item) => (
              <article
                key={item.num}
                className="p-7 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-4"
              >
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span className="font-mono text-cyan-400 font-semibold">Zone {item.num}</span>
                    <Network className="w-4 h-4 text-slate-500" />
                  </div>
                  <h3 className="text-lg font-bold text-slate-100">{item.zone}</h3>
                  <p className="text-xs text-amber-300/90 leading-relaxed">
                    <strong className="text-slate-200">Exposure:</strong> {item.risk}
                  </p>
                  <p className="text-sm text-slate-300 leading-relaxed">{item.protection}</p>
                </div>
                <div className="pt-4 border-t border-slate-800 text-xs font-medium text-emerald-400">
                  Investor Impact: {item.value}
                </div>
              </article>
            ))}
          </div>
        </section>

        {/* Section 3: Long-Term Encryption & European Legal Compliance */}
        <section id="pqc-compliance" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-16">
          <div className="space-y-8">
            <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
              <div className="max-w-2xl space-y-3">
                <p className="text-xs font-medium text-cyan-400">Long-Horizon Asset Protection</p>
                <h2
                  className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                  style={{ textWrap: 'balance' }}
                >
                  Encryption Built to Last a 15-Year Loan Term
                </h2>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Infrastructure loans and government contracts last 10 to 15 years—longer than today&apos;s standard encryption is expected to stay safe against future quantum computers. We combine proven banking encryption with next-generation quantum-safe locks so sensitive records stay confidential for decades.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onLaunchApp('lifecycle')}
                className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Inspect Full Hardware &amp; Audit Console</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
              {[
                {
                  label: 'Protected Payment & Bank Transfers',
                  benefit: 'Secures wire transfers, trade credit documents, and inter-bank links against future decryption.',
                  proof: 'Meets latest US & European national encryption rules',
                },
                {
                  label: 'Tamper-Proof Signed Audit Logs',
                  benefit: 'Every invoice, contract receipt, and system change receives a permanent cryptographic seal.',
                  proof: 'Valid for 5-year statutory & tax archiving',
                },
                {
                  label: 'Hardware-Backed Key Vaults',
                  benefit: 'Master security keys stay inside physical European security hardware—never exposed to cloud admins.',
                  proof: 'Eliminates single-person insider theft risk',
                },
                {
                  label: 'European Legal Jurisdiction',
                  benefit: '100% hosted and governed in Europe so foreign laws cannot compel disclosure of sovereign records.',
                  proof: 'Required for French & EU public-sector contracts',
                },
              ].map((card) => (
                <div
                  key={card.label}
                  className="p-5 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-emerald-400 font-semibold">Verified Control</span>
                      <Lock className="w-3.5 h-3.5 text-slate-500" />
                    </div>
                    <h3 className="text-sm font-bold text-slate-100">{card.label}</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">{card.benefit}</p>
                  </div>
                  <div className="pt-3 border-t border-slate-800 text-[11px] font-mono text-cyan-300">
                    {card.proof}
                  </div>
                </div>
              ))}
            </div>

            {/* Visual Proof Strip */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5 pt-2">
              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[16/9]">
                <img
                  src={VISUAL_ASSETS.pqcHsmHardware}
                  alt="European physical hardware security vault protecting master encryption keys"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-4 right-4 text-xs">
                  <div className="font-semibold text-slate-100">Physical Security Vaults in Europe</div>
                  <div className="text-slate-300 mt-0.5">Keeps master encryption keys and legal audit seals under strict physical custody.</div>
                </div>
              </div>

              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[16/9]">
                <img
                  src={VISUAL_ASSETS.leoGroundStation}
                  alt="European satellite ground station and undersea fiber monitoring hub"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-4 right-4 text-xs">
                  <div className="font-semibold text-slate-100">Satellite &amp; Undersea Cable Continuity</div>
                  <div className="text-slate-300 mt-0.5">Detects signal interference and undersea fiber cuts early to keep international trade corridors online.</div>
                </div>
              </div>
            </div>
          </div>

          {/* 5-Framework Interactive Regulatory Compliance Matrix */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 lg:p-8 space-y-6">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-800">
              <div className="space-y-1">
                <p className="text-xs font-medium text-cyan-400">Statutory Compliance Engine</p>
                <h3 className="text-xl font-bold text-slate-100">
                  {t.sections.complianceTitle}
                </h3>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
                {REGULATORY_FRAMEWORKS.map((fw) => (
                  <button
                    key={fw.id}
                    type="button"
                    onClick={() => setActiveFrameworkId(fw.id)}
                    className={`px-3 py-1.5 rounded-lg border transition-colors ${
                      activeFrameworkId === fw.id
                        ? 'bg-cyan-950/90 border-cyan-700 text-cyan-200 font-bold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {fw.code}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-4">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                <div>
                  <span className="text-sm font-bold text-slate-100">{activeFramework.fullName}</span>
                  <span className="text-slate-400 ml-2 font-mono">{activeFramework.effectiveVersion}</span>
                </div>
                <span className="font-mono text-slate-400">{activeFramework.jurisdiction}</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {activeFramework.keyMandates.map((m) => (
                  <div
                    key={m.articleOrReq}
                    className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2"
                  >
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-cyan-400 font-bold">{m.articleOrReq}</span>
                      <span className="text-emerald-400">{m.status}</span>
                    </div>
                    <p className="text-xs text-slate-200 leading-relaxed">{m.requirement}</p>
                    <p className="text-[11px] text-slate-400 font-mono leading-relaxed pt-2 border-t border-slate-800/80">
                      Enforcement: {m.aegisEnforcement}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Blueprints moved directly into #architecture above for immediate visibility */}

        {/* Section 4: Lower Energy Costs & Green Financing Economics */}
        <section id="sustainability" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 mb-10">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-emerald-400">Operating Margin &amp; Green Debt Eligibility</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Lower Power Bills and Longer Equipment Lifespans Improve Net Returns
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Electricity is the largest ongoing operating expense in a data center, and legacy security appliances force costly hardware replacements every 4 years. Our water-cooled architecture and lightweight software cut wasted power and extend useful server life—boosting operating margins and unlocking lower-interest green loans.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onLaunchApp('green_dc')}
              className="text-xs font-semibold text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Leaf className="w-3.5 h-3.5" />
              <span>Open Energy &amp; Cost Dashboard</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Liquid-Cooled Sustainable Datacenter Showcase */}
          <div className="relative mb-8 rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[21/9]">
            <img
              src={VISUAL_ASSETS.greenDatacenterHall}
              alt="Water-cooled European data center server hall"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.currentTarget as HTMLElement).style.display = 'none';
              }}
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
            <div className="absolute bottom-4 left-5 right-5 flex flex-wrap items-end justify-between gap-2 text-xs">
              <div className="font-semibold text-slate-100">
                Direct Water-Cooled European Data Centers · Waste-Heat Reuse for Local Grids
              </div>
              <span className="font-mono text-emerald-400">
                1.14 Energy Efficiency Ratio · Green Bond Eligible
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              {
                label: 'Electricity Efficiency Ratio',
                target: '1.14',
                benchmark: 'vs. 1.58 industry average',
                detail: 'Direct liquid cooling eliminates air-conditioning waste and cuts ongoing utility expenses.',
              },
              {
                label: 'Hardware Replacement Cycle',
                target: '7+ Years',
                benchmark: 'vs. 4-year standard refresh',
                detail: 'Efficient software keeps servers fast longer, reducing recurring capital expenditure.',
              },
              {
                label: 'Waste Heat Captured',
                target: '65% Reused',
                benchmark: 'District heating partnerships',
                detail: 'Excess server heat is sold or credited back to nearby municipal heating networks.',
              },
              {
                label: 'Green Debt Qualification',
                target: 'EU Aligned',
                benchmark: 'Lower borrowing spread',
                detail: 'Meets European environmental reporting thresholds required by green bond investors.',
              },
            ].map((item) => (
              <div
                key={item.label}
                className="p-5 rounded-xl border border-slate-800 bg-slate-900/40 flex flex-col justify-between space-y-3"
              >
                <div className="space-y-1.5">
                  <h3 className="text-xs font-bold text-slate-100">{item.label}</h3>
                  <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 pt-1">
                    {item.target}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">{item.benchmark}</div>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{item.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Section 5: Automated Risk Controls & Business Continuity */}
        <section id="edr-engine" className="max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
            <div className="lg:col-span-5 space-y-4">
              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[4/3]">
                <img
                  src={VISUAL_ASSETS.kernelSiliconNic}
                  alt="High-efficiency enterprise server hardware and fiber network interface"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-transparent to-transparent pointer-events-none" />
                <div className="absolute bottom-3 left-4 right-4 text-[11px] font-mono text-slate-200">
                  High-Speed Automated Threat Filtering
                </div>
              </div>
              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[16/10]">
                <img
                  src={VISUAL_ASSETS.otSubstationRack}
                  alt="Protected industrial control equipment inside a European power substation"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-transparent to-transparent pointer-events-none" />
                <div className="absolute bottom-3 left-4 right-4 text-[11px] font-mono text-slate-200">
                  Power Substation &amp; Industrial Equipment Protection
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 space-y-8">
              <div className="space-y-3">
                <p className="text-xs font-medium text-cyan-400">Operational Risk Controls</p>
                <h2
                  className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                  style={{ textWrap: 'balance' }}
                >
                  Automated Controls That Compress Downtime and Loss Severity
                </h2>
                <p className="text-sm text-slate-300 leading-relaxed">
                  For risk managers and lenders, speed of containment determines whether an attack is a minor IT ticket or a multi-million-euro shutdown. Our platform detects, isolates, and documents threats automatically in seconds.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-6 pt-2">
                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Instant Isolation of Compromised Machines</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Suspicious activity triggers automatic quarantine into a locked holding zone, preventing ransomware from spreading across offices or industrial sites.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">24-Month Hardware Replacement Forecasting</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Tracks equipment end-of-life dates two years ahead and flags newly discovered security flaws daily so capital budgets have zero surprise write-offs.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Safe Testing Before Network Changes</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Every security policy update is tested in a simulated twin before going live—preventing accidental outages on banking or utility networks.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Global Undersea Cable &amp; Satellite Monitoring</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Tracks seismic events near undersea fiber cables and satellite disruptions to warn trading desks and port operators before connectivity fails.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={() => onLaunchApp('billing')}
                  className="px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2 cursor-pointer"
                >
                  <Landmark className="w-3.5 h-3.5" />
                  <span>View 12–24 Month Revenue Forecast</span>
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('edr')}
                  className="px-5 py-2.5 text-xs font-semibold text-slate-200 hover:text-slate-100 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2 cursor-pointer"
                >
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Technical Security Console (For Auditors)</span>
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* Section 5b: White Papers, Engineering Blog, Glossary & Academic Sources (ISBN-13) */}
        <section id="research" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">{t.sections.researchKicker}</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                {t.sections.researchTitle}
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Explore peer-reviewed cryptographic briefs, engineering deep-dives on subsea fiber &amp; DORA readiness, an 18-term operational glossary, and authoritative textbooks with verified ISBN-13 citations.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onLaunchApp('knowledge')}
              className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <BookOpen className="w-3.5 h-3.5" />
              <span>Open Full Research Library, Glossary &amp; ISBNs</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {[
              RESEARCH_PUBLICATIONS.find((p) => p.id === 'wp-quantumgate-ztna-v3') || RESEARCH_PUBLICATIONS[0],
              RESEARCH_PUBLICATIONS.find((p) => p.id === 'wp-pqc-fips-203') || RESEARCH_PUBLICATIONS[1],
            ].map((pub) => (
              <article
                key={pub.id}
                className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden flex flex-col justify-between"
              >
                <div className="aspect-[16/9] bg-slate-950 overflow-hidden border-b border-slate-800">
                  <img
                    src={pub.image}
                    alt={pub.imageAlt}
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover"
                    onError={(e) => {
                      (e.currentTarget as HTMLElement).style.display = 'none';
                    }}
                  />
                </div>
                <div className="p-6 flex-1 flex flex-col justify-between space-y-4">
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span className="text-cyan-400 font-semibold uppercase">
                        {pub.kind === 'whitepaper' ? 'White Paper' : 'Engineering Blog'} · {pub.category}
                      </span>
                      <span>{pub.readTime}</span>
                    </div>
                    <h3 className="text-base font-bold text-slate-100 leading-snug">{pub.title}</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">{pub.abstract}</p>
                  </div>
                  <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-xs font-mono">
                    <span className="text-slate-500">{pub.publishedDate}</span>
                    <button
                      type="button"
                      onClick={() => onLaunchApp('knowledge')}
                      className="text-cyan-400 hover:text-cyan-300 font-semibold inline-flex items-center gap-1"
                    >
                      <span>{t.knowledge.readArticle}</span>
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </article>
            ))}
          </div>
        </section>

        {/* Section 5c: Pre-Seed MVP Pitch, Target Design-Partner Profiles & Interactive Licensing */}
        <section id="investors-billing" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-12">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">{t.sections.investorsKicker}</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                {t.sections.investorsTitle}
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                We do not fabricate logos or imaginary deployments. Review our live unit economics, test the European bank-transfer and public-sector billing calculator, and inspect our 90-day pilot structure for founding institutional partners.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onLaunchApp('billing')}
              className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <CreditCard className="w-3.5 h-3.5" />
              <span>Open Revenue Forecast &amp; Pitch Room</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Target MVP Design-Partner Profiles (Zero Named Clients) */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            {TARGET_MVP_BLUEPRINTS.map((bp) => (
              <div
                key={bp.id}
                className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden flex flex-col justify-between"
              >
                <div className="aspect-[16/10] w-full bg-slate-950 border-b border-slate-800 overflow-hidden">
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
                <div className="p-6 flex-1 flex flex-col justify-between space-y-4">
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span className="text-cyan-400 font-semibold">{bp.sector}</span>
                      <span>{bp.targetGeography}</span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                      <Building2 className="w-4 h-4 text-emerald-400 shrink-0" />
                      <span>{bp.archetype}</span>
                    </h3>
                    <p className="text-xs text-slate-300 leading-relaxed">{bp.mvpObjective}</p>
                  </div>
                  <div className="pt-3 border-t border-slate-800 text-[11px] font-mono text-slate-400 space-y-0.5">
                    <div className="text-emerald-400">{bp.pilotScope}</div>
                    <div className="text-slate-500">{bp.mandatesAddressed}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>

          {/* Pre-Seed Independent Capitalization Status */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2.5">
                <AegisCoreLogo size="sm" />
                <h3 className="text-sm font-bold text-slate-100">{t.billing.investorsHeading}</h3>
              </div>
              <span className="text-xs font-mono text-cyan-400 font-semibold tabular-nums">
                {CAPITALIZATION_STATUS.externalInvestorsCount} External Investors · {CAPITALIZATION_STATUS.productionClientsCount} Production Clients
              </span>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              <div className="lg:col-span-5 space-y-2">
                <div className="text-xs font-mono text-emerald-400 font-semibold">
                  {CAPITALIZATION_STATUS.stage}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {CAPITALIZATION_STATUS.governanceNote}
                </p>
                <div className="pt-2">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('billing')}
                    className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
                  >
                    <span>Request Seed Pitch Deck &amp; Data Room Access</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
              <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-3 gap-4">
                {CAPITALIZATION_STATUS.partnershipCriteria.map((criterion, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-1.5"
                  >
                    <div className="flex items-center gap-1.5 text-[11px] font-mono text-cyan-400">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      <span>Thesis 0{idx + 1}</span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{criterion}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Section 6: Investor Data Room, Project/Trade Finance & Technical Diligence Form */}
        <section id="contact" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-start">
            <div className="lg:col-span-5 space-y-4">
              <p className="text-xs font-medium text-cyan-400">
                Investor Relations · Credit Committees · Project &amp; Trade Finance Sponsors
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Request Data Room Access, Term Sheets &amp; Technical Diligence
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Speak directly with our finance structuring and risk-management team to review cash-flow models, lender covenant terms, export-credit guarantee structures, and verified security audit reports.
              </p>
              <div className="pt-3">
                <button
                  type="button"
                  onClick={() => onLaunchApp('billing')}
                  className="text-sm font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <span>Skip ahead and open the Revenue Forecast &amp; Pitch Console</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-7">
              {isSubmitted ? (
                <div className="p-8 rounded-xl border border-emerald-800/80 bg-emerald-950/20 space-y-4">
                  <div className="flex items-center gap-2.5 text-emerald-400 font-semibold text-base">
                    <CheckCircle2 className="w-5 h-5" />
                    <span>Investor &amp; Diligence Data Room Request Confirmed</span>
                  </div>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    We received the briefing request for <strong className="text-slate-100">{organization}</strong> ({investorRole} · {fleetScale} · {primaryStack}). Term sheets and risk-diligence files have been queued for <span className="font-mono text-cyan-300">{email}</span>.
                  </p>
                  {persistedInquiryId ? (
                    <div className="text-xs font-mono text-emerald-300">
                      Saved to Cloud Data Room · Record ID: <strong>{persistedInquiryId}</strong>
                    </div>
                  ) : (
                    <div className="text-xs font-mono text-slate-400">
                      Local preview confirmation — sign in with Google in the Console to sync inquiries cross-device.
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-3 pt-2">
                    <button
                      type="button"
                      onClick={() => onLaunchApp('billing')}
                      className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Open Investor Pitch &amp; Revenue Forecast
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setIsSubmitted(false);
                        setPersistedInquiryId(null);
                        setEmail('');
                        setOrganization('');
                      }}
                      className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-slate-100 cursor-pointer"
                    >
                      Submit another inquiry
                    </button>
                  </div>
                </div>
              ) : (
                <form
                  onSubmit={handleRequestDemo}
                  noValidate
                  className="p-7 rounded-xl border border-slate-800 bg-slate-900/50 space-y-5"
                >
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <label htmlFor="org-name" className="text-xs font-medium text-slate-300 block">
                        Institution / Organization
                      </label>
                      <input
                        id="org-name"
                        type="text"
                        value={organization}
                        onChange={(e) => setOrganization(e.target.value)}
                        placeholder="European Infrastructure & Trade Bank SA"
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="work-email" className="text-xs font-medium text-slate-300 block">
                        Institutional Email
                      </label>
                      <input
                        id="work-email"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="structuring@institution.eu"
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <div className="space-y-1.5">
                      <label htmlFor="investor-role" className="text-xs font-medium text-slate-300 block">
                        Investor / Counterparty Role
                      </label>
                      <select
                        id="investor-role"
                        value={investorRole}
                        onChange={(e) => setInvestorRole(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>Infrastructure Lender / Development Bank</option>
                        <option>Trade Finance Bank / Export Credit Agency</option>
                        <option>Institutional Equity / Family Office</option>
                        <option>Project Sponsor / Risk Officer</option>
                      </select>
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="fleet-scale" className="text-xs font-medium text-slate-300 block">
                        Indicative Ticket / Facility Size
                      </label>
                      <select
                        id="fleet-scale"
                        value={fleetScale}
                        onChange={(e) => setFleetScale(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>€500K – €2M Seed / Co-Investment</option>
                        <option>€2M – €10M Trade Credit / Senior Loan</option>
                        <option>€10M – €25M Senior Infrastructure Debt</option>
                        <option>€25M+ Syndicated Project Loan</option>
                      </select>
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="primary-stack" className="text-xs font-medium text-slate-300 block">
                        Target Financing Vehicle
                      </label>
                      <select
                        id="primary-stack"
                        value={primaryStack}
                        onChange={(e) => setPrimaryStack(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>European Low-Energy Data Center Fund (€45M)</option>
                        <option>Maritime Port &amp; Trade Credit Line (€30M)</option>
                        <option>Power Grid &amp; Industrial Upgrade Loan (€60M)</option>
                        <option>Sovereign Enterprise Security Pilot</option>
                      </select>
                    </div>
                  </div>

                  {formError && (
                    <div className="text-xs text-red-400 font-medium">{formError}</div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                    <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-500">
                      <span>Equator Principles · European Green Financing · Sovereign Cloud Ready</span>
                      {user ? (
                        <span className="text-emerald-400">Cloud Sync Active ({user.email})</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void signInWithGoogle()}
                          className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                        >
                          Optional: Sign in with Google to save to Cloud
                        </button>
                      )}
                    </div>
                    <button
                      type="submit"
                      disabled={isSubmittingReview}
                      className="px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
                    >
                      {isSubmittingReview ? 'Submitting Request...' : 'Request Data Room & Term Sheet'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Editorial Footer */}
      <footer className="border-t border-slate-800/80 bg-slate-950">
        <div className="max-w-7xl mx-auto px-6 py-10 flex flex-col md:flex-row md:items-center justify-between gap-6 text-xs text-slate-400">
          <div className="flex items-center gap-3">
            <AegisCoreLogo size="sm" />
            <div className="space-y-0.5">
              <div className="text-sm font-bold text-slate-100">AegisCore</div>
              <div>European Sovereign Cyber Risk Management, Infrastructure &amp; Trade Finance Platform</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <a href="#architecture" className="hover:text-slate-200 transition-colors">
              {t.nav.architecture}
            </a>
            <a href="#pqc-compliance" className="hover:text-slate-200 transition-colors">
              {t.nav.pqcCompliance}
            </a>
            <a href="#sustainability" className="hover:text-slate-200 transition-colors">
              {t.nav.greenDc}
            </a>
            <button
              type="button"
              onClick={() => onLaunchApp('knowledge')}
              className="hover:text-slate-200 transition-colors"
            >
              {t.nav.research}
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('billing')}
              className="hover:text-slate-200 transition-colors"
            >
              {t.nav.investorsBilling}
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('overview')}
              className="text-cyan-400 hover:text-cyan-300 font-medium transition-colors"
            >
              {t.nav.openConsole}
            </button>
          </div>

          <div className="flex items-center gap-3 text-slate-500">
            <div className="flex items-center gap-1 font-mono">
              {SUPPORTED_LANGUAGES.map((opt) => (
                <button
                  key={opt.code}
                  type="button"
                  onClick={() => setLang(opt.code)}
                  className={`px-1.5 py-0.5 rounded ${
                    lang === opt.code ? 'text-cyan-300 font-bold' : 'text-slate-500 hover:text-slate-300'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            <span>© 2026 AegisCore Systems</span>
          </div>
        </div>
      </footer>
    </div>
  );
};
