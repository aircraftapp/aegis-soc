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
  ShieldCheck,
  Cpu,
  Radar,
  Archive,
  Cloud,
  ExternalLink,
  Radio,
  Server,
  Zap,
  Sparkles,
  ClipboardCheck,
  Activity,
  FileSpreadsheet,
  Presentation,
  Download,
  Sun,
  Moon,
  GitFork,
  HardDrive,
  RefreshCw,
  Layers,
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
import {
  INFRASTRUCTURE_STAKEHOLDER_ASSURANCES,
  STRATEGIC_PARTNER_BLUEPRINTS,
  StrategicPartnerId,
} from '../data/outscalePartnershipData';
import { useI18n, SUPPORTED_LANGUAGES } from '../i18n/translations';
import { useFirebase } from '../context/FirebaseContext';
import { useTheme } from '../context/ThemeContext';
import { AegisCoreLogo } from './AegisCoreLogo';
import { HeroNetworkTrafficCanvas } from './HeroNetworkTrafficCanvas';
import { exportExecutiveDeckPdf } from './ExecutivePresentationDeck';
import {
  CheckoutPrefillConfig,
  LandingPaymentCheckoutSection,
} from './LandingPaymentCheckoutSection';
import {
  CisoExecutiveConversionSection,
  ExecutiveBillingCycle,
  ExecutivePlanId,
} from './CisoExecutiveConversionSection';
import { LandingInvestorVideoSection } from './LandingInvestorVideoSection';
import { LandingQuantumAndNewFeaturesSection } from './LandingQuantumAndNewFeaturesSection';
import { LandingArchitectureDiagramsShowcase } from './LandingArchitectureDiagramsShowcase';
import { PrincipalArchitectCvSection } from './PrincipalArchitectCvSection';
import defenseRackVaultImg from '../assets/images/defense_rack_hardware_vault_1796239627468.jpg';
import tradeFinanceCorridorImg from '../assets/images/trade_finance_corridor_1795984748932.jpg';
import hsm7VaultImg from '../assets/images/hsm7_sovereign_vault_banner_1798040526841.jpg';

interface LandingPageProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
  onOpenPresentation?: (initialSlideIndex?: number) => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({
  onLaunchApp,
  onOpenPresentation,
}) => {
  const { lang, setLang, t } = useI18n();
  const { user, isSigningIn, signInWithGoogle, signOutUser, submitPartnerInquiry } = useFirebase();
  const { theme, setTheme } = useTheme();
  const [checkoutPrefill, setCheckoutPrefill] = useState<CheckoutPrefillConfig | null>(null);
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [investorRole, setInvestorRole] = useState('CISO / Enterprise Security Architect');
  const [fleetScale, setFleetScale] = useState('500 – 5,000 Critical Endpoints / Nodes');
  const [primaryStack, setPrimaryStack] = useState('Sovereign Cybersecurity & PQC ZTNA Pilot');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitted, setIsSubmitted] = useState(false);
  const [persistedInquiryId, setPersistedInquiryId] = useState<string | null>(null);
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<string>('cybersecurity');
  const [activeVehicleId, setActiveVehicleId] = useState<string>(PROJECT_TRADE_FINANCE_VEHICLES[0].id);
  const [activePartnerId, setActivePartnerId] = useState<StrategicPartnerId>('outscale');
  const [activeBriefingIdx, setActiveBriefingIdx] = useState<number>(0);

  const handleProceedToExecutiveCheckout = (config: {
    planId: ExecutivePlanId;
    nodeCount: number;
    billingCycle: ExecutiveBillingCycle;
  }) => {
    setCheckoutPrefill({
      planId: config.planId,
      nodeCount: config.nodeCount,
      billingCycle: config.billingCycle,
      nonce: Date.now(),
    });
    const target = document.getElementById('investors-billing');
    if (target) {
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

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
      'cybersecurity',
      'pqc-compliance',
      'infrastructure-finance',
      'outscale-partnership',
      'investors-billing',
      'principal-architect',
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
  const activePartner =
    STRATEGIC_PARTNER_BLUEPRINTS.find((p) => p.id === activePartnerId) ||
    STRATEGIC_PARTNER_BLUEPRINTS[0];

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
              { id: 'cybersecurity', label: t.landingNav.cyberDefense },
              { id: 'pqc-compliance', label: t.landingNav.quantumCompliance },
              { id: 'infrastructure-finance', label: t.landingNav.infraAssurance },
              { id: 'outscale-partnership', label: t.landingNav.cloudPartners },
              { id: 'investors-billing', label: t.landingNav.investorsLicensing },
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
                { id: 'cybersecurity', label: t.landingNav.cyberDefense },
                { id: 'pqc-compliance', label: t.landingNav.quantumCompliance },
                { id: 'infrastructure-finance', label: t.landingNav.infraAssurance },
                { id: 'outscale-partnership', label: t.landingNav.cloudPartners },
                { id: 'investors-billing', label: t.landingNav.investorsLicensing },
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
              {onOpenPresentation && (
                <button
                  type="button"
                  onClick={() => {
                    setIsMobileNavOpen(false);
                    onOpenPresentation(0);
                  }}
                  className="col-span-2 px-3 py-2 rounded-lg bg-cyan-500/15 border border-cyan-500/45 text-cyan-200 font-semibold text-left flex items-center justify-between transition-colors"
                >
                  <span>Present 10-Slide Executive Deck</span>
                  <Presentation className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setIsMobileNavOpen(false);
                  onLaunchApp('routing_protocols');
                }}
                className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-cyan-500/50 text-cyan-300 text-left truncate transition-colors"
              >
                {t.consoleNav.tabs.routing_protocols}
              </button>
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
        {/* Section 1: Military-Grade Sovereign Defense Command Hero */}
        <section className="marketing-hero-grid border-b border-slate-800/70">
          <div className="max-w-7xl mx-auto px-6 pt-10 pb-16 lg:pt-16 lg:pb-20">
          {/* Top Domain Metadata, Theme Toggle, Cloud Identity & Language Selector Bar (preserves strict 3-zone header contract) */}
          <div className="flex flex-wrap items-center justify-between gap-4 pb-6 mb-10 border-b border-slate-800/80">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono text-slate-400">
              <span className="text-amber-400 font-semibold">{t.hero.kicker}</span>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
              <button
                type="button"
                onClick={() => setTheme(theme === 'soc-light' ? 'dark' : 'soc-light')}
                className="inline-flex items-center gap-1.5 pr-3 border-r border-slate-800 text-[11px] text-slate-300 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
                title="Switch daylight / dark presentation theme"
              >
                {theme === 'soc-light' ? (
                  <Moon className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                ) : (
                  <Sun className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                )}
                <span>{theme === 'soc-light' ? 'Dark Mode' : 'Light Mode'}</span>
              </button>
              {user ? (
                <div className="inline-flex items-center gap-2 pr-3 border-r border-slate-800 text-[11px]">
                  <Cloud className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span className="text-emerald-300 max-w-[180px] truncate">{user.email}</span>
                  <button
                    type="button"
                    onClick={() => void signOutUser()}
                    className="text-slate-400 hover:text-slate-200 underline cursor-pointer whitespace-nowrap"
                  >
                    Sign out
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => void signInWithGoogle()}
                  disabled={isSigningIn}
                  className="inline-flex items-center gap-1.5 pr-3 border-r border-slate-800 text-[11px] text-cyan-300 hover:text-cyan-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  <Cloud className="w-3.5 h-3.5 shrink-0" />
                  <span>{isSigningIn ? 'Signing in...' : 'Google Sign-In (Cloud Sync)'}</span>
                </button>
              )}
              <div className="flex items-center gap-1.5">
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
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-between space-y-8">
              <div className="space-y-6">
                <h1
                  className="font-bold tracking-tight text-slate-100 leading-[1.06]"
                  style={{
                    fontSize: 'clamp(2.35rem, 4.1vw, 3.6rem)',
                    textWrap: 'balance',
                  }}
                >
                  {t.hero.headline}
                </h1>

                <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                  {t.hero.subheadline}
                </p>

                {/* Operational Specifications Matrix */}
                <div className="grid grid-cols-2 gap-x-6 gap-y-3 pt-2 text-xs border-t border-slate-800/80">
                  <div>
                    <div className="text-slate-500 font-mono">+15,000 Multi-Tenant Firewalls</div>
                    <div className="text-slate-200 font-semibold mt-0.5">
                      VRF / 24-bit VNI · 3-Wave Canary Rollout · OpenBSD PF · FreeBSD IPFW · Linux eBPF/XDP
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 font-mono">VXLAN, GENEVE &amp; D3 Geo-IP Maps</div>
                    <div className="text-slate-200 font-semibold mt-0.5">
                      RFC 7348 (UDP/4789) · RFC 8926 TLV (UDP/6081) · Geodesic Threat Vector Trajectories
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 font-mono">Thales HSM-7, ML-DSA-65 &amp; Zeroization</div>
                    <div className="text-slate-200 font-semibold mt-0.5">
                      FIPS 140-3 L3 HA Health Rings · NIST FIPS 204 Cert Chains · SP 800-88 Purge Proofs
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 font-mono">TOGAF 10, ArchiMate 3.2 &amp; EU Sovereign DCs</div>
                    <div className="text-slate-200 font-semibold mt-0.5">
                      RBAC/ABAC/PAM Governance · Dassault OUTSCALE · SVG / GIF89a / HD Video Exports
                    </div>
                  </div>
                </div>
              </div>

              <div className="space-y-5">
                <div className="flex flex-wrap items-center gap-3.5">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('overview')}
                    className="px-5 py-3 text-sm font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2 cursor-pointer"
                  >
                    <span>{t.hero.primaryCta}</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>

                  <a
                    href="#executive-film"
                    className="px-4 py-3 text-sm font-semibold text-slate-100 bg-slate-900 hover:bg-slate-800 border border-cyan-500/45 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2 cursor-pointer"
                  >
                    <Radio className="w-4 h-4 text-emerald-400" />
                    <span>Watch Briefing Video</span>
                  </a>

                  {onOpenPresentation && (
                    <button
                      type="button"
                      onClick={() => onOpenPresentation(0)}
                      className="text-sm font-medium text-cyan-300 hover:text-cyan-200 transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 underline underline-offset-4 decoration-cyan-800 hover:decoration-cyan-400 cursor-pointer"
                    >
                      <Presentation className="w-3.5 h-3.5" />
                      <span>10-Slide Deck</span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={exportExecutiveDeckPdf}
                    className="text-sm font-medium text-emerald-300 hover:text-emerald-200 transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 underline underline-offset-4 decoration-emerald-700 hover:decoration-emerald-400 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Deck PDF</span>
                  </button>

                  <a
                    href="#executive-roi"
                    className="text-sm font-medium text-slate-300 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 underline underline-offset-4 decoration-slate-700 hover:decoration-cyan-400"
                  >
                    <span>C-Suite ROI</span>
                    <ArrowUpRight className="w-4 h-4" />
                  </a>
                </div>

                {/* Unboxed Sovereign Assurance Line */}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-slate-400 pt-4 border-t border-slate-800/80 font-mono">
                  <span>Thales HSM-7 FIPS 140-3 L3 &amp; ML-DSA-65</span>
                  <span aria-hidden="true">·</span>
                  <span>TOGAF 10 ADM &amp; ArchiMate 3.2 Blueprints</span>
                  <span aria-hidden="true">·</span>
                  <span>RBAC / ABAC / PAM &amp; Dassault OUTSCALE</span>
                  <span aria-hidden="true">·</span>
                  <span>15,000+ Multi-OS Firewalls</span>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6">
              <HeroNetworkTrafficCanvas />
            </div>
          </div>

          {/* 4-Column Quantified Defense Proof Strip */}
          <div className="mt-14 grid grid-cols-2 lg:grid-cols-4 border-y border-slate-800 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
            <div className="py-6 lg:pr-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-cyan-300">
                15,000+ Nodes
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                Multi-tenant hyperscale firewall fleet across isolated VRFs/VNIs with 3-wave canary rollout, VXLAN/GENEVE tunnel inspection, and live D3 Geo-IP threat trajectories
              </div>
            </div>

            <div className="py-6 lg:px-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-emerald-400">
                &lt; 0.4 ms PQC
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                Real-time ML-KEM-768 vs. AES-256-GCM latency telemetry with AVX-512 offload, ETSI GS QKD 014 optical rollover, and 3m 20s early behavioral divergence lead
              </div>
            </div>

            <div className="py-6 lg:px-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-100">
                {kevSummary ? `${kevSummary.totalCount.toLocaleString()} KEV` : '< 1.2 s SOAR'}
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                {kevSummary
                  ? `CISA KEV advisories correlated live with Autonomous Ransomware SOAR & Zero Trust Agents across 10+ firewall engines (${kevSummary.sourceMode === 'live' ? 'live feed' : `updated ${kevSummary.dateReleased}`})`
                  : 'Autonomous Ransomware SOAR & Zero Trust Agents execute multi-OS firewall containment with blast-radius forecasting in under 1.2 seconds'}
              </div>
            </div>

            <div className="py-6 lg:pl-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-amber-400">
                24/7 DORA
              </div>
              <div className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                SHA-256 sealed forensic custody, ArchiMate 3.1 XML &amp; SVG blueprint exports, CIS Drift heatmaps, cyber insurance binders, and RPKI BGP hijack forensics
              </div>
            </div>
          </div>
          </div>
        </section>

        {/* Interactive Reference Architecture Diagrams Studio (TOGAF 10, SABSA, ArchiMate 3.2 & SVG Export) */}
        <LandingArchitectureDiagramsShowcase onLaunchApp={onLaunchApp} />

        {/* Sovereign Cryptographic Vault, Thales HSM-7 & TOGAF 10 Marketing Spotlight */}
        <section className="max-w-7xl mx-auto px-6 py-14 lg:py-16 border-b border-slate-800/80">
          <div className="relative rounded-2xl overflow-hidden border border-slate-800 bg-slate-900">
            <img
              src={hsm7VaultImg}
              alt="Tier-IV European sovereign hardware security module vault running Thales Luna HSM 7 and optical PQC interconnects"
              referrerPolicy="no-referrer"
              className="w-full h-[360px] sm:h-[400px] object-cover opacity-55"
            />
            <div
              className="absolute inset-0 bg-gradient-to-r from-slate-950/95 via-slate-950/80 to-slate-950/45"
              aria-hidden="true"
            />
            <div className="absolute inset-0 p-6 sm:p-10 flex flex-col justify-between">
              <div className="max-w-2xl space-y-3">
                <div className="text-xs font-mono text-emerald-300 font-semibold">
                  Hardware Root of Trust · Thales Luna HSM 7 · NIST FIPS 204 ML-DSA-65 · FIPS 140-3 L3
                </div>
                <h2
                  className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100 leading-tight"
                  style={{ textWrap: 'balance' }}
                >
                  Cryptographically Provable Sovereignty — From Silicon HSM Partitions to Boardroom TOGAF 10 Blueprints
                </h2>
                <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                  Monitor 4-node European Thales HSM-7 HA clusters with live pulsing health rings, verify 4-tier ML-DSA-65 signing certificate chains in real time, and audit sub-15ms NIST SP 800-88 partition zeroization logs—deployed on Dassault Systèmes OUTSCALE, OVH SecNumCloud, or air-gapped on-premises enclaves.
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 pt-4 border-t border-slate-800/80">
                <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs font-mono text-slate-300 tabular-nums">
                  <span>
                    <strong className="text-emerald-300">4/4</strong> HSM-7 HA Quorum
                  </span>
                  <span>
                    <strong className="text-cyan-300">ML-DSA-65</strong> 4-Tier X.509 Chain
                  </span>
                  <span>
                    <strong className="text-rose-300">0.000 bits</strong> Post-Zeroization Entropy
                  </span>
                  <span>
                    <strong className="text-amber-300">TOGAF 10</strong> ADM A–H Ready
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('pam_microseg_hub')}
                    className="px-4 py-2 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>Open HSM-7 Proof Inspector</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('green_dc')}
                    className="px-4 py-2 text-xs font-semibold text-slate-100 bg-slate-900/90 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>EU Sovereign DC Matrix</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Executive Marketing Showcase & Interactive Presentation Suite */}
        <section
          id="executive-presentation"
          className="max-w-7xl mx-auto px-6 py-16 lg:py-20 border-b border-slate-800/80 space-y-10"
        >
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-3xl space-y-2.5">
              <div className="text-xs font-mono text-cyan-400 font-semibold">
                Executive Marketing &amp; Boardroom Presentation Suite
              </div>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Present the Full Sovereign Defense Architecture in One Click
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Run a widescreen 10-slide boardroom presentation with speaker notes, projector light/dark mode, and offline 16:9 PDF export—or jump straight into any live interactive engineering module below.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              {onOpenPresentation && (
                <button
                  type="button"
                  onClick={() => onOpenPresentation(0)}
                  className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Presentation className="w-4 h-4" />
                  <span>Start Fullscreen Presentation</span>
                </button>
              )}
              <button
                type="button"
                onClick={exportExecutiveDeckPdf}
                className="px-4 py-2.5 text-xs font-semibold text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4 text-emerald-400" />
                <span>Export 10-Slide PDF</span>
              </button>
            </div>
          </div>

          {/* Asymmetric Marketing Bento Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-12 gap-5">
            {[
              {
                span: 'lg:col-span-6',
                num: '01',
                slideIdx: 2,
                tab: 'firewalls' as AppNavTab,
                icon: Network,
                meta: '15,000+ Multi-Tenant VRF/VNI · D3 Geo-IP Map · VXLAN 4789 & GENEVE 6081',
                title: '+15,000 Multi-Tenant Firewall Fleet, D3 Geo-IP Trajectories & VXLAN / GENEVE Architecture',
                desc: 'Command 15,000+ heterogeneous firewalls across isolated tenant VRFs with 3-wave canary rollouts, interactive D3 Geo-IP threat origin arcs, live VXLAN (RFC 7348) & GENEVE (RFC 8926) TLV decapsulation diagrams, sortable hit-count heatbars, and IT/DMZ/OT policy filtering.',
              },
              {
                span: 'lg:col-span-6',
                num: '02',
                slideIdx: 3,
                tab: 'zero_trust_agents' as AppNavTab,
                icon: ShieldCheck,
                meta: 'SPIFFE/SPIRE Agents · Purdue L0–L5 IT/DMZ/OT · Multi-OS Ransomware SOAR',
                title: 'Zero Trust Workload Agents, IT ↔ OT Microsegmentation & Autonomous Ransomware Containment',
                desc: 'Enforce continuous SPIFFE SVID attestation and Purdue L3.5 conduit isolation across IT Campus, DMZ, and OT SCADA subnets—paired with automated ransomware containment playbooks that quarantine compromised hosts across OpenBSD PF, Linux eBPF/nftables, and NSX-T in under 1.2 seconds.',
              },
              {
                span: 'lg:col-span-6',
                num: '03',
                slideIdx: 4,
                tab: 'routing_protocols' as AppNavTab,
                icon: GitFork,
                meta: '26 Router & IEEE Protocols · IS-IS · OSPF · DOI/ISBN Glossary',
                title: 'ECMP, WCMP/DLB, IS-IS, OSPF & Routing Control Plane Lab',
                desc: 'Interactive 5-tuple ECMP hash & polarization simulator, IS-IS NSAP/NET builder, OSPF cost/LSA workbench, <50ms TI-LFA failover diagram, and verified IEEE/DOI/ISBN technical glossary.',
              },
              {
                span: 'lg:col-span-6',
                num: '04',
                slideIdx: 5,
                tab: 'anssi_backup' as AppNavTab,
                icon: HardDrive,
                meta: 'ANSSI 3-2-1-1-0 · Atempo Tina/Miria/Lina · SecNumCloud 3.2',
                title: 'ANSSI-Certified & Atempo Sovereign Backup & Restore',
                desc: 'Live Atempo telemetry connectors, automated 5-point recovery point validation sweeps, isolated Clean-Room AD recovery drills, and SHA-256 hash-chained verification logs.',
              },
              {
                span: 'lg:col-span-4',
                num: '05',
                slideIdx: 6,
                tab: 'cyber_insurance' as AppNavTab,
                icon: ShieldCheck,
                meta: 'Chubb · Beazley · AXA XL · Coalition · LMA5567',
                title: 'Cyber Insurance & Continuous Assurance',
                desc: 'Map live telemetry to underwriter controls, model 18–35% renewal premium credits, and export signed broker evidence binders.',
              },
              {
                span: 'lg:col-span-4',
                num: '06',
                slideIdx: 7,
                tab: 'full_circle_epc' as AppNavTab,
                icon: RefreshCw,
                meta: '8 Phases · 32 Stage Gates · FIDIC Silver & Yellow',
                title: 'Full-Circle EPC (360°) Infrastructure Delivery',
                desc: 'Closed-loop Engineering, Procurement, Construction, FAT/SAT/FAC Commissioning, Cyber Ops, and NIST 800-88 circular decommissioning.',
              },
              {
                span: 'lg:col-span-4',
                num: '07',
                slideIdx: 2,
                tab: 'routing_protocols' as AppNavTab,
                icon: Layers,
                meta: 'Edge LSR · LSP Loss/Jitter · ZeroTrustBSD CE · SRv6 · QoS · DNSSEC',
                title: 'MPLS L3VPN Edge LSR, ZeroTrustBSD CE & Multi-OS NetEng Lab',
                desc: 'Real-time MPLS Edge LSR path loss & jitter telemetry, CIDR/VLSM, multi-tunnel MTU/MSS (WireGuard, IPsec, VXLAN, GENEVE, MPLS, SRv6), DiffServ QoS/ECN shaper, and DNSSEC/DoT/DoH/DoQ Anycast—generating ready-to-copy OpenBSD PF, FreeBSD ipfw, Linux iproute2/nftables/tc, FRRouting & Unbound configs.',
              },
              {
                span: 'lg:col-span-6',
                num: '08',
                slideIdx: 1,
                tab: 'pam_microseg_hub' as AppNavTab,
                icon: Lock,
                meta: 'Thales Luna HSM 7 · ML-DSA-65 Cert Chain · Partition Zeroization Proof Modal',
                title: 'Thales HSM-7 HA Cluster Health Rings, ML-DSA-65 Provenance & Partition Zeroization Inspector',
                desc: 'Verify 4-tier NIST FIPS 204 ML-DSA-65 signing certificate chains, inspect live FIPS 140-3 Level 3 / NIST SP 800-88 partition zeroization logs with 0.000 residual entropy proofs, and run interactive key rotation & zeroization drills with pulsing multi-state health rings, TOGAF 10 ADM, ArchiMate 3.2, SVG, and GIF89a exports.',
              },
              {
                span: 'lg:col-span-6',
                num: '09',
                slideIdx: 2,
                tab: 'rbac_abac' as AppNavTab,
                icon: ShieldCheck,
                meta: 'RBAC / ABAC Governance · PAM / IAM Vault · Dassault OUTSCALE & EU Sovereign DCs',
                title: 'Privilege-Tier RBAC/ABAC Governance, Four-Eyes PAM & EU Sovereign On-Premises Blueprints',
                desc: 'Govern SOC analysts, Tier-3 leads, CISOs, and auditors with smooth role-switch animations, real-time privilege-escalation audit trails with CSV export, CyberArk/WALLIX JIT PAM sessions, and SecNumCloud 3.2 deployment blueprints for Dassault Systèmes OUTSCALE, OVHcloud, Equinix, and air-gapped vaults.',
              },
            ].map((card) => {
              const Icon = card.icon;
              return (
                <div
                  key={card.num}
                  className={`${card.span} marketing-showcase-card rounded-xl bg-slate-900/90 border border-slate-800 p-6 flex flex-col justify-between gap-5`}
                >
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-400 font-semibold">{card.num}.</span>
                      <span className="truncate">{card.meta}</span>
                    </div>
                    <h3 className="text-base sm:text-lg font-semibold text-slate-100 leading-snug">
                      {card.title}
                    </h3>
                    <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                      {card.desc}
                    </p>
                  </div>

                  <div className="pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
                    <button
                      type="button"
                      onClick={() => onLaunchApp(card.tab)}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Icon className="w-3.5 h-3.5" />
                      <span>Open Live Module</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                    {onOpenPresentation && (
                      <button
                        type="button"
                        onClick={() => onOpenPresentation(card.slideIdx)}
                        className="inline-flex items-center gap-1 text-xs font-mono text-slate-400 hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap"
                      >
                        <Presentation className="w-3.5 h-3.5" />
                        <span>Slide 0{card.slideIdx + 1}</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Executive Briefing Video & Live 60fps Technical Product Reel */}
        <LandingInvestorVideoSection
          onOpenInvestorRoom={() => onLaunchApp('billing')}
          onOpenRedTeam={() => onLaunchApp('red_team')}
          onOpenMatrixOfFlows={() => onLaunchApp('telemetry_matrix')}
          onOpenHsmConsole={() => onLaunchApp('pam_microseg_hub')}
          onOpenArchitecture={() => onLaunchApp('architecture')}
        />

        {/* CISO & C-Suite Executive Business Case, ROI Payback Calculator & Fast-Track Procurement */}
        <CisoExecutiveConversionSection
          onProceedToCheckout={handleProceedToExecutiveCheckout}
          onOpenSecurityConsole={() => onLaunchApp('overview')}
        />

        {/* New Release Capabilities Bento Grid: Operational Governance, AI/OT Integrations & Compliance Exports */}
        <section className="max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-2xl space-y-2.5">
              <div className="text-xs font-mono text-cyan-400 font-semibold">
                Platform Release · Operational Governance, Autonomous AI &amp; Industrial OT
              </div>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Built for Day-to-Day SOC Operations, Audits, and Multi-Vendor Infrastructure
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Every workflow below runs live inside the console—from ANSSI RéCyF compliance tracking across nine core infrastructure technologies to autonomous Darktrace firewall blocking and SCADA anomaly detection.
              </p>
            </div>
            <a
              href="#investors-billing"
              className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <CreditCard className="w-3.5 h-3.5" />
              <span>Compare Plans &amp; Subscribe</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </a>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            {/* 01. Marquee 2-column card: NIS2, RéCyF & 9-Tech Perimeter */}
            <article className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/50 p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span className="text-emerald-400 font-semibold">01. Regulatory &amp; SI Governance</span>
                  <span aria-hidden="true">·</span>
                  <span>EU NIS2 · ANSSI RéCyF (EE 20 / EI 15)</span>
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  NIS2, RéCyF &amp; Internal SI Audit Command Hub
                </h3>
                <p className="text-sm text-slate-300 leading-relaxed max-w-2xl">
                  Manage operational security dashboards, phishing and user-awareness training campaigns, alert triage queues, internal SI audits, and Security-by-Design project reviews across your full technical estate with downloadable JSON and CSV audit dossiers.
                </p>
                <div className="pt-2 grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-2 text-xs font-mono text-slate-300 border-t border-slate-800/80">
                  <span>Linux &amp; Windows Hardening</span>
                  <span>Proxmox · Docker · Terraform</span>
                  <span>Veeam Backup 3-2-1-1-0</span>
                  <span>Cisco · Fortinet · FortiGate</span>
                  <span>Phishing &amp; User Awareness KPIs</span>
                  <span>Internal Audit &amp; SI Projects</span>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-slate-800">
                <span className="text-xs font-mono text-slate-400 tabular-nums">
                  {lang === 'fr'
                    ? '9 technologies SI · Contrôles N1, Dérogations & MCO · KPI temps réel'
                    : '9 infrastructure technologies · L1 Controls, Waivers & MCO · Live KPIs'}
                </span>
                <div className="flex flex-wrap items-center gap-4">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('security_policy_ops')}
                    className="text-xs font-semibold text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>
                      {lang === 'fr' ? 'Hub PSSI, N1 & MCO' : 'Security Policy & MCO Hub'}
                    </span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('nis2_recyf')}
                    className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                  >
                    <ClipboardCheck className="w-3.5 h-3.5" />
                    <span>{lang === 'fr' ? 'Hub NIS2 & RéCyF' : 'Open NIS2 & RéCyF Hub'}</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </article>

            {/* 02. Darktrace AI Analyst & Nozomi Guardian OT */}
            <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-3">
                <div className="text-xs font-mono text-amber-400 font-semibold">
                  02. Autonomous AI &amp; OT Telemetry
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  Darktrace AI Analyst &amp; Nozomi Guardian SCADA
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Ingest Darktrace behavioral threat models directly into SOAR to trigger automatic perimeter firewall blocks, export historical efficacy scores in JSON/CSV, and monitor real-time Nozomi Networks Guardian industrial protocol anomalies across Modbus, DNP3, and S7comm gateways.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-4 pt-4 border-t border-slate-800 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => onLaunchApp('soar')}
                  className="text-amber-300 hover:text-amber-200 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <span>Darktrace SOAR</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
                <span className="text-slate-700" aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={() => onLaunchApp('file_gateway')}
                  className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <span>Nozomi OT Gateway</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </article>

            {/* 03. Interactive D3 Topology & Chronological Threat Timeline */}
            <article className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-3">
                <div className="text-xs font-mono text-cyan-400 font-semibold">
                  03. Real-Time Visual Telemetry
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  Interactive D3 Network Topology &amp; Hourly Spike Timeline
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  Inspect live link states and animated packet flow across perimeter firewalls, EDR nodes, and internal DMZ gateways via force-directed D3 graphs, paired with an hourly chronological timeline isolating Critical, High, Medium, and Info alert spikes.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-4 pt-4 border-t border-slate-800 text-xs font-semibold">
                <button
                  type="button"
                  onClick={() => onLaunchApp('architecture')}
                  className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <Network className="w-3.5 h-3.5" />
                  <span>D3 Topology</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
                <span className="text-slate-700" aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={() => onLaunchApp('overview')}
                  className="text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>Hourly Timeline</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </article>

            {/* 04. Marquee 2-column card: Threat Intel Exports, L7 DPI, ASN/BGP & OSS SBOM */}
            <article className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/50 p-6 flex flex-col justify-between space-y-6">
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span className="text-cyan-400 font-semibold">04. Incident Reporting &amp; Supply Chain</span>
                  <span aria-hidden="true">·</span>
                  <span>SIEM ECS JSON · SHA-256 CSV · Layer 7 DPI · BSD/Apache/GPL SBOM</span>
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  Threat Intelligence Compliance Exports, Layer 7 DPI &amp; Instant BGP/ASN Lookup
                </h3>
                <p className="text-sm text-slate-300 leading-relaxed max-w-2xl">
                  Filter active IOCs by geographical theater or critical classification, inspect Layer 7 payload signatures in a dedicated deep-packet modal, query real-time BGP routing origins, export SHA-256 verified CSV logs and SIEM JSON payloads, and audit permissive open-source software bills of materials including CVE-2026-136270 coverage.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-slate-800">
                <span className="text-xs font-mono text-slate-400">
                  Splunk HEC · IBM QRadar LEEF · Sentinel · Wazuh · Elastic · OpenSearch · Graylog
                </span>
                <div className="flex flex-wrap items-center gap-4 text-xs font-semibold">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('siem_hub')}
                    className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                  >
                    <span>SIEM Connectors Hub</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                  <span className="text-slate-700" aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('threat_intel')}
                    className="text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                  >
                    <FileSpreadsheet className="w-3.5 h-3.5" />
                    <span>Threat Intel &amp; Exports</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                  <span className="text-slate-700" aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('oss_sbom')}
                    className="text-slate-300 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                  >
                    <span>OSS SBOM Catalog</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </article>
          </div>
        </section>

        {/* Section 1a: Interactive Military-Grade Defense Briefing & Hardware Assurance Showcase */}
        <section className="max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-2xl space-y-2.5">
              <div className="text-xs font-mono text-amber-400 font-semibold">
                Executive Defense Briefing · Architecture &amp; Hardware Assurance
              </div>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Engineered for Contested Environments and Zero-Trust Continuity
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Step through the four operational pillars governing AegisCore deployments across military-grade datacenters, TEMPEST-shielded hardware cages, and regulated national operators.
              </p>
            </div>

            {/* Interactive Briefing Stage Selector */}
            <div
              role="tablist"
              aria-label="Defense architecture briefing chapters"
              className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg shrink-0"
            >
              {[
                '01. ZTNA & Multi-OS',
                '02. Hardware & OOB Audit',
                '03. QKD & Subsea Fiber',
                '04. Sovereign Cloud & NIS2',
              ].map((label, idx) => (
                <button
                  key={label}
                  role="tab"
                  aria-selected={activeBriefingIdx === idx}
                  type="button"
                  onClick={() => setActiveBriefingIdx(idx)}
                  className={`px-3 py-1.5 rounded-md text-xs font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    activeBriefingIdx === idx
                      ? 'bg-slate-800 text-cyan-300 font-semibold border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {(() => {
            const briefingChapters = [
              {
                index: '01',
                domain: 'ZTNA Micro-Segmentation & Perimeter Doctrine',
                title: 'Identity-Aware Rule Synthesis Across Multi-OS Firewalls & Segregated IT/OT Radars',
                summary:
                  'A zero-day exploit against a single firewall vendor must never collapse a sovereign enclave. Synthesize ready-to-copy policies across OpenBSD PF (CARP/pfsync + MPLS Edge LSR mpe0/ldpd), FreeBSD ipfw (CARP + ng_mpls), Linux iproute2/nftables/tc/eBPF (SR-MPLS, SRv6, DiffServ QoS/ECN), FRRouting, Unbound (DNSSEC/DoT/DoH/DoQ Anycast), Stormshield SNS, Palo Alto, Fortinet, Cisco, and Check Point—backed by real-time LSP loss/jitter telemetry and IT/OT radars.',
                specs: [
                  { label: 'Multi-OS Config Synthesis', value: 'OpenBSD PF · FreeBSD ipfw · Linux tc/nft · FRR · Unbound' },
                  { label: 'MPLS Edge LSR & Transport', value: 'Real-Time LSP Loss/Jitter · WireGuard/IPsec/VXLAN/L2TPv3/SRv6' },
                  { label: 'QoS, DNS & Radar Ops', value: 'DiffServ QoS/ECN · DNSSEC/DoT/DoH/DoQ Anycast · IT/OT Radar' },
                  { label: 'Policy Push Convergence', value: '< 1.2s Fleet-Wide Verified Rollout · < 50ms TI-LFA FRR' },
                ],
                ctaLabel: 'Launch ZTNA Rule Builder & Console',
                ctaTab: 'ztna' as AppNavTab,
              },
              {
                index: '02',
                domain: 'Physical Hardware, Supply Chain & Interconnect Audit',
                title: 'Bulk OOB Firmware Scans, 90-Day Warranty Alerts & Monte Carlo Failure Forecasting',
                summary:
                  'Audit rack-mounted firewalls, Thales Luna HSMs, and Equinix Fabric colocation cross-connects down to UEFI/BMC microcode. Trigger bulk out-of-band scans against centralized manufacturer firmware databases, flag appliances within 90 days of warranty expiry for procurement renewal, map high-risk NIS2 vendor sourcing, simulate 24-month hardware failure probabilities, and export signed Asset Integrity & Audit Trail PDFs.',
                specs: [
                  { label: 'Bulk OOB Inventory Scan', value: 'Vendor PSIRT / Redfish DB + Auto-Patch' },
                  { label: 'Predictive Lifecycle', value: '24-Mo Monte Carlo & ≤90d Warranty Alerts' },
                  { label: 'Equinix Fabric Audit', value: 'EU Cross-Connect < 15ms Threshold Alerts' },
                  { label: 'Regulatory Export', value: 'Signed Asset Integrity & Audit Trail PDF' },
                ],
                ctaLabel: 'Launch Physical Hardware Audit',
                ctaTab: 'hardware_audit' as AppNavTab,
              },
              {
                index: '03',
                domain: 'QKD Optical Backbone, Global & UAE–India Subsea + Satcom',
                title: 'ETSI GS QKD 014 Rotation, UAE ↔ India Arabian Sea Fibers & Multi-Orbit Satcom',
                summary:
                  'Pair NIST FIPS 203/204 ML-KEM-768 post-quantum tunnels with live QKD optical links and full subsea corridor auditing across Transatlantic (EllaLink, Amitié, Grace Hopper) and UAE ↔ India routes (EIG, IMEWE, BBG, FALCON, Tata TGN-Gulf, AAE-1, 2Africa PEARLS, IEX, SEA-ME-WE 6, Blue-Raman)—backed by OneWeb LEO, SES O3b mPOWER MEO, and Space42/Yahsat GEO failover.',
                specs: [
                  { label: 'QKD & PQC Backbone', value: 'ID Quantique / Toshiba · ML-KEM-768 Monitor' },
                  { label: 'UAE ↔ India Subsea', value: '11 Arabian Sea Systems (Fujairah ↔ Mumbai/Kochi)' },
                  { label: 'Multi-Orbit Satcom', value: 'OneWeb LEO · O3b mPOWER MEO · Yahsat GEO' },
                  { label: 'Dark Fiber & SecNumCloud', value: 'VXLAN / EVPN-BGP · SecNumCloud v3.2 CLS' },
                ],
                ctaLabel: 'Inspect Global & UAE–India Fiber Audit',
                ctaTab: 'topology' as AppNavTab,
              },
              {
                index: '04',
                domain: 'OpenStack, Kubernetes, Ceph Self-Healing & DORA Drift Governance',
                title: 'Ceph PG Backfill Velocity, Digital Twin Topology & CIS Drift Reconciliation',
                summary:
                  'Monitor sovereign OpenStack, OpenShift/Kubernetes, and Ceph all-NVMe storage with real-time OSD Rebalance/Recovery Latency heatmaps, PG Peering/Backfill Velocity gauges with hardware-swap re-redundancy ETAs, 3D-like Digital Twin cluster exploration, and automated DORA CIS Drift Reconciliation paired with cyber insurance underwriting evidence.',
                specs: [
                  { label: 'Ceph Self-Healing', value: 'PG Backfill Velocity Gauge & Rebalance Heatmap' },
                  { label: 'Cloud & Container Ops', value: 'OpenStack HA · K8s/etcd · eBPF CIS Auditor' },
                  { label: 'DORA Drift Delta', value: 'Exact OpenStack / K8s / Ceph CIS Remediation' },
                  { label: 'Cyber Insurance Binder', value: 'MFA · 100% EDR · 3-2-1-1 WORM · PAM · ZTNA' },
                ],
                ctaLabel: 'Open DORA Compliance & Drift Console',
                ctaTab: 'dora_compliance' as AppNavTab,
              },
            ];
            const active = briefingChapters[activeBriefingIdx] || briefingChapters[0];

            return (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch bg-slate-900 border border-slate-800 rounded-xl p-6 lg:p-8">
                {/* Left: Hardened Rack Hardware Vault Visual */}
                <div className="lg:col-span-5 flex flex-col justify-between space-y-4">
                  <div className="relative rounded-lg overflow-hidden border border-slate-800 bg-slate-950 h-64 lg:h-full min-h-[260px]">
                    <img
                      src={defenseRackVaultImg}
                      alt="Hardened TEMPEST-shielded sovereign server rack cage containing enterprise firewalls, Thales Luna HSM modules, and armored fiber cross-connects"
                      referrerPolicy="no-referrer"
                      className="w-full h-full object-cover"
                      onError={(e) => {
                        (e.currentTarget as HTMLElement).style.display = 'none';
                      }}
                    />
                    <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                    <div className="absolute bottom-4 left-4 right-4 text-xs">
                      <div className="font-mono text-emerald-400 font-semibold">
                        TEMPEST Cage · Hardware Root of Trust
                      </div>
                      <div className="text-slate-200 mt-0.5">
                        Rack-mounted NGFW blades, FIPS 140-3 Level 3 HSM vaults, and continuous TPM 2.0 PCR0/PCR7 verification.
                      </div>
                    </div>
                  </div>
                </div>

                {/* Right: Structured Military-Grade Specification Readout */}
                <div className="lg:col-span-7 flex flex-col justify-between space-y-6">
                  <div className="space-y-3">
                    <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-400 font-bold">Chapter {active.index}</span>
                      <span aria-hidden="true">·</span>
                      <span>{active.domain}</span>
                    </div>
                    <h3 className="text-xl sm:text-2xl font-bold text-slate-100 leading-snug">
                      {active.title}
                    </h3>
                    <p className="text-sm text-slate-300 leading-relaxed">{active.summary}</p>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-slate-800">
                    {active.specs.map((spec) => (
                      <div
                        key={spec.label}
                        className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1"
                      >
                        <div className="text-[11px] font-mono text-slate-500">{spec.label}</div>
                        <div className="text-xs font-semibold text-slate-100 font-mono tabular-nums">
                          {spec.value}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="pt-2 flex flex-wrap items-center justify-between gap-4">
                    <button
                      type="button"
                      onClick={() => onLaunchApp(active.ctaTab)}
                      className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg transition-colors inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
                    >
                      <span>{active.ctaLabel}</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>

                    <div className="flex items-center gap-2 text-xs font-mono text-slate-400">
                      <span>Slide {activeBriefingIdx + 1} / 4</span>
                      <button
                        type="button"
                        onClick={() =>
                          setActiveBriefingIdx((prev) => (prev + 1) % briefingChapters.length)
                        }
                        className="text-cyan-400 hover:text-cyan-300 underline underline-offset-4 cursor-pointer ml-2"
                      >
                        Next Chapter
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            );
          })()}
        </section>

        {/* Section 1b: Modernized Command Center & Autonomous SOAR Capabilities Grid */}
        <section
          id="cybersecurity"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10"
        >
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">
                Autonomous SOAR &amp; Unified Command Center · Built for Critical Infrastructure
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Autonomous SOAR Response &amp; Sovereign Defense Capabilities
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Orchestrate sub-second threat containment across multi-OS firewalls, kernel eBPF/XDP rings, ZTNA micro-segments, QKD optical trunks, subsea corridors, and regulated clouds from one cohesive European command plane.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('soar')}
                className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>Launch SOAR Command Console</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('knowledge')}
                className="px-3.5 py-2.5 text-xs font-semibold text-cyan-300 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
                <span>AI Best Practices Guide</span>
              </button>
            </div>
          </div>

          {/* Featured SOAR Orchestration Spotlight Anchor */}
          <div className="rounded-xl border border-cyan-500/35 bg-slate-900/75 p-6 lg:p-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            <div className="lg:col-span-7 space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-amber-400 font-semibold">
                <Zap className="w-3.5 h-3.5 shrink-0" />
                <span>Flagship Engine · Predictive SOAR Impact Forecast &amp; Containment</span>
              </div>
              <h3 className="text-xl sm:text-2xl font-bold text-slate-100 leading-snug">
                Forecast Service Degradation First, Then Quarantine Across 10+ Firewall &amp; EDR Engines in Under 1.2 Seconds
              </h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Before any containment playbook touches production traffic, AegisCore runs an AI Impact Forecast to quantify expected throughput drop, latency delta, and affected enclaves—then pushes native rules to OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, Stormshield SNS, Palo Alto PAN-OS, and FortiGate with one-click rollback and Ed25519 custody sealing.
              </p>

              {/* 4-Stage Deterministic SOAR Pipeline */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-2 text-xs font-mono">
                {[
                  { step: '01', name: 'Divergence Watch', detail: 'σ Instability Index' },
                  { step: '02', name: 'Rule Synthesis', detail: 'Multi-OS Native' },
                  { step: '03', name: 'AI Impact Forecast', detail: 'Pre-Run Blast Radius' },
                  { step: '04', name: 'Contain & Seal', detail: 'VLAN 999 · Ed25519' },
                ].map((stage) => (
                  <div
                    key={stage.step}
                    className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5"
                  >
                    <div className="text-[10px] text-cyan-400 font-bold">Stage {stage.step}</div>
                    <div className="text-slate-100 font-semibold">{stage.name}</div>
                    <div className="text-[10px] text-slate-400">{stage.detail}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-5 grid grid-cols-2 gap-3.5 font-mono">
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-slate-500">Fleet Convergence</div>
                <div className="text-2xl font-bold text-cyan-300 tabular-nums">&lt; 1.2 s</div>
                <div className="text-[11px] text-slate-400">Synchronized multi-OS push</div>
              </div>
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-slate-500">Early-Warning Lead</div>
                <div className="text-2xl font-bold text-emerald-400 tabular-nums">3m 20s</div>
                <div className="text-[11px] text-slate-400">Verified via Anomaly Replay</div>
              </div>
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-slate-500">ML-KEM-768 Delta</div>
                <div className="text-2xl font-bold text-amber-400 tabular-nums">+0.38 ms</div>
                <div className="text-[11px] text-slate-400">93/100 PQC Impact Score</div>
              </div>
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-slate-500">Forensic Custody</div>
                <div className="text-2xl font-bold text-slate-100 tabular-nums">Ed25519</div>
                <div className="text-[11px] text-slate-400">SHA-256 chain &amp; DORA JSON</div>
              </div>
            </div>
          </div>

          {/* Responsive 8-Card Command Center Capabilities Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
            {[
              {
                icon: Zap,
                code: '01 · Autonomous SOAR & Impact Forecast',
                title: 'Pre-Execution AI Blast-Radius Forecast & Instant Rollback',
                description:
                  'Predict network-wide service degradation, throughput delta, and affected enclaves before confirming playbook execution across heterogeneous edge firewalls and EDR sensors.',
                proof: 'AI Impact Forecast + sandbox zero-shadow check',
                tab: 'soar' as AppNavTab,
              },
              {
                icon: Lock,
                code: '02 · ZTNA & ML-KEM-768 Latency Gauge',
                title: 'PQC Tunnelling Latency Gauge & Classical Downgrade Guard',
                description:
                  'Measure real-time ML-KEM-768 encryption overhead against standard AES-256-GCM tunnels with a live Performance Impact Score, AVX-512 offload toggle, and instant re-key bursts.',
                proof: 'D3 PQC latency gauge + live nftables synthesis',
                tab: 'ztna' as AppNavTab,
              },
              {
                icon: Radar,
                code: '03 · Predictive Divergence & Replay',
                title: 'Autonomous Anomaly Replay & Behavioral σ Evolution',
                description:
                  'Re-simulate past C2, BGP hijack, and SCADA intrusion telemetry through the behavioral model frame-by-frame to audit Instability Index progression and early-warning lead time.',
                proof: 'Interactive D3 replay + Z-score inspector',
                tab: 'predictive' as AppNavTab,
              },
              {
                icon: Network,
                code: '04 · RPKI BGP Hijack & ECMP Heatmap',
                title: 'Invalid-ROA Geo-Trace Maps, 24h Trend & ECMP Balance',
                description:
                  'Detect BGP hijacks with embedded Geo-Trace origin maps inside every Invalid ROA alert, 24-hour D3 ROA validation trend lines, forensic timeline, and high-contrast ECMP load heatmaps.',
                proof: 'Geo-Trace maps + 24h D3 ROA trend + ECMP',
                tab: 'topology' as AppNavTab,
              },
              {
                icon: Cpu,
                code: '05 · Hardware Audit & Bulk Scan',
                title: 'Bulk OOB Firmware Checks, ≤90d Alerts & Monte Carlo Engine',
                description:
                  'Sweep rack assets against centralized vendor firmware DBs, alert procurement on ≤90-day warranty expiry, run 24-month Monte Carlo failure projections, and export signed PDFs.',
                proof: 'TPM 2.0 + Supply Chain Graph + Audit Trail PDF',
                tab: 'hardware_audit' as AppNavTab,
              },
              {
                icon: Radio,
                code: '06 · QKD Optical & Flow Matrix',
                title: 'ETSI GS QKD 014 Heartbeat & Subsea / Multi-Orbit Satcom',
                description:
                  'Monitor live key-rotation across ID Quantique, Toshiba, and NEC QKD appliances alongside 11 UAE ↔ India Arabian Sea cables and OneWeb LEO / O3b mPOWER MEO failover.',
                proof: 'Live QKD rollover + 11 UAE–India cables',
                tab: 'telemetry_matrix' as AppNavTab,
              },
              {
                icon: Server,
                code: '07 · System Health & Instability Gauge',
                title: 'D3 Predictive Divergence Gauge, Ceph Backfill & K8s Quorum',
                description:
                  'Monitor fleet standard deviation from behavioral baselines before anomalies cross critical thresholds, alongside Ceph PG backfill velocity, OSD latency heatmaps, and OpenStack/K8s health.',
                proof: 'D3 Instability Index gauge · Ceph · K8s/etcd',
                tab: 'health' as AppNavTab,
              },
              {
                icon: Sparkles,
                code: '08 · Autonomous DORA Auditor & Insurance',
                title: 'SHA-256 Resilience Snapshots, Drift Heatmap & Revenue-at-Risk',
                description:
                  'Background Autonomous Auditor records time-stamped DORA snapshots while D3 Drift Density heatmaps, 30-day Risk Transfer curves, and Lloyds vs. CRA calculators prove underwriting maturity.',
                proof: 'Autonomous Auditor JSON · Lloyds & CRA filter',
                tab: 'dora_compliance' as AppNavTab,
              },
            ].map((feature) => {
              const IconComp = feature.icon;
              return (
                <article
                  key={feature.code}
                  className="p-5 rounded-xl border border-slate-800 bg-slate-900/50 hover:border-slate-700 transition-colors flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-cyan-400 font-semibold">{feature.code}</span>
                      <IconComp className="w-4 h-4 text-slate-400 shrink-0" />
                    </div>
                    <h3 className="text-sm font-bold text-slate-100 leading-snug">
                      {feature.title}
                    </h3>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {feature.description}
                    </p>
                  </div>
                  <div className="pt-3.5 border-t border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-emerald-400 truncate">{feature.proof}</span>
                    <button
                      type="button"
                      onClick={() => onLaunchApp(feature.tab)}
                      className="text-cyan-400 hover:text-cyan-300 font-semibold inline-flex items-center gap-1 shrink-0 cursor-pointer"
                    >
                      <span>Inspect</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </button>
                  </div>
                </article>
              );
            })}
          </div>

          {/* 2026 Enterprise Release Showcase: Calm SOC, Quantum Readiness & Boardroom Proof */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
              <div className="space-y-1">
                <div className="text-xs font-mono text-emerald-400 font-semibold">
                  2026 Release Showcase · Built for Zero Alert Fatigue, Post-Quantum Readiness &amp; Underwriting Proof
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  From Predictive Threat Simulation to Auditor-Ready Compliance in One Operational Plane
                </h3>
              </div>
              <div className="flex flex-wrap items-center gap-3 self-start lg:self-auto">
                <a
                  href="#contact"
                  className="px-3.5 py-2 text-xs font-semibold text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                >
                  <span>Book 90-Day Pilot</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </a>
                <button
                  type="button"
                  onClick={() => onLaunchApp('dora_compliance')}
                  className="px-3.5 py-2 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
                >
                  <span>Open DORA &amp; Insurance Binder</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2 flex flex-col justify-between">
                <div className="space-y-1.5">
                  <div className="font-mono text-[11px] text-cyan-400 font-semibold">
                    01 · Behavioral Forensics
                  </div>
                  <div className="font-bold text-slate-100">
                    Autonomous Anomaly Replay &amp; Instability Index
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Re-run past C2, SCADA Modbus, and BGP hijack captures through the σ-divergence engine to demonstrate proactive early-warning lead time to executives and auditors.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onLaunchApp('predictive')}
                  className="text-cyan-400 hover:text-cyan-300 font-mono text-[11px] inline-flex items-center gap-1 pt-2 cursor-pointer"
                >
                  <span>Run Anomaly Replay</span>
                  <ArrowUpRight className="w-3 h-3" />
                </button>
              </div>

              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2 flex flex-col justify-between">
                <div className="space-y-1.5">
                  <div className="font-mono text-[11px] text-purple-400 font-semibold">
                    02 · Quantum-Safe Performance
                  </div>
                  <div className="font-bold text-slate-100">
                    ML-KEM-768 Tunnelling Latency Gauge
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Prove to network engineering teams that FIPS 203 post-quantum ZTNA tunnels add under 0.4 ms with AVX-512 offload—complete with live Performance Impact Score telemetry.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onLaunchApp('ztna')}
                  className="text-cyan-400 hover:text-cyan-300 font-mono text-[11px] inline-flex items-center gap-1 pt-2 cursor-pointer"
                >
                  <span>Benchmark PQC Latency</span>
                  <ArrowUpRight className="w-3 h-3" />
                </button>
              </div>

              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2 flex flex-col justify-between">
                <div className="space-y-1.5">
                  <div className="font-mono text-[11px] text-amber-400 font-semibold">
                    03 · Safe Autonomous Response
                  </div>
                  <div className="font-bold text-slate-100">
                    AI SOAR Impact Forecast &amp; RPKI Geo-Trace
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Eliminate accidental outages with pre-execution AI blast-radius modeling while pinpointing rogue BGP hijacks via embedded Geo-Trace origin maps and 24h ROA trend charts.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onLaunchApp('soar')}
                  className="text-cyan-400 hover:text-cyan-300 font-mono text-[11px] inline-flex items-center gap-1 pt-2 cursor-pointer"
                >
                  <span>Inspect SOAR Forecast</span>
                  <ArrowUpRight className="w-3 h-3" />
                </button>
              </div>

              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2 flex flex-col justify-between">
                <div className="space-y-1.5">
                  <div className="font-mono text-[11px] text-emerald-400 font-semibold">
                    04 · Continuous Audit &amp; Insurance
                  </div>
                  <div className="font-bold text-slate-100">
                    Autonomous Auditor &amp; Revenue-at-Risk Engine
                  </div>
                  <p className="text-slate-400 leading-relaxed">
                    Generate SHA-256 Resilience Snapshots automatically, map CIS drift by tier, toggle Lloyds of London vs. Cyber Resilience Act standards, and quantify financial risk transfer.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onLaunchApp('dora_compliance')}
                  className="text-cyan-400 hover:text-cyan-300 font-mono text-[11px] inline-flex items-center gap-1 pt-2 cursor-pointer"
                >
                  <span>Open Compliance Suite</span>
                  <ArrowUpRight className="w-3 h-3" />
                </button>
              </div>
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
              <div className="flex flex-wrap items-center gap-4 shrink-0">
                <button
                  type="button"
                  onClick={() => onLaunchApp('hardware_audit')}
                  className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <span>Inspect Hardware &amp; Audit Console</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('pqc_readiness')}
                  className="text-xs font-semibold text-purple-400 hover:text-purple-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <span>Open PQC &amp; QKD Physics Lab</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('telemetry_matrix')}
                  className="text-xs font-semibold text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <span>Live QKD Link Status</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
              {[
                {
                  label: 'Hybrid PQC + Optical QKD Custody',
                  benefit: 'Pairs NIST FIPS 203/204 cryptography with live ID Quantique, Toshiba, and NEC ETSI GS QKD 014 optical key rotation across inter-site trunks.',
                  proof: 'Zero RSA/ECC fallback · Live key rollover',
                },
                {
                  label: 'Tamper-Proof Signed Audit Trails',
                  benefit: 'Compiles firmware CVE trends, lifecycle status, and compliance events into Ed25519-sealed Asset Integrity & Audit Trail PDFs.',
                  proof: 'Valid for 5-year ANSSI, NIS2 & DORA inspection',
                },
                {
                  label: 'Hardware-Backed OOB Attestation',
                  benefit: 'TPM 2.0 PCR0/PCR7 measurements and bulk Redfish/IPMI vendor firmware sweeps keep keys and microcode verified in physical EU vaults.',
                  proof: 'Eliminates unpatched firmware & insider risk',
                },
                {
                  label: 'SecNumCloud Subsea & Regional Governance',
                  benefit: 'Maps EllaLink, Amitié, and Grace Hopper terrestrial landing stations and European fiber nodes to SecNumCloud 3.2 and NIS2/LPM controls.',
                  proof: 'Required for French & EU public-sector tenders',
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
                  alt="European physical hardware security vault protecting master encryption keys and QKD optical key appliances"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-4 right-4 text-xs">
                  <div className="font-semibold text-slate-100">HSM Vaults &amp; QKD Optical Key Appliances in Europe</div>
                  <div className="text-slate-300 mt-0.5">Continuous ETSI GS QKD 014 heartbeat monitoring and FIPS 140-3 Level 3 hardware key custody.</div>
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
                  <div className="font-semibold text-slate-100">Subsea Consortium Health &amp; 2D LEO Constellation Stability</div>
                  <div className="text-slate-300 mt-0.5">Audits EllaLink, Amitié, and Grace Hopper routes alongside SecNumCloud landing stations and coherent 2D LEO tracking.</div>
                </div>
              </div>
            </div>
          </div>

          {/* Interactive PQC (FIPS 203-206, HQC, CBOM), QKD (TF-QKD, EAGLE-1) & Newly Added Capabilities Showcase */}
          <LandingQuantumAndNewFeaturesSection onLaunchApp={onLaunchApp} />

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

        {/* Section 3b: Dedicated Space — How AegisCore Cybersecurity De-Risks Project Finance & Trade Finance */}
        <section
          id="infrastructure-finance"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-12"
        >
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-3xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">
                Cyber Assurance for Infrastructure Capital · Institutional Investors · Export Credit Agencies (ECAs) · Private Investors
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                How AegisCore Cybersecurity Protects Project Finance &amp; Trade Finance Investments
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                AegisCore is a cybersecurity company—not a bank. When institutional investors, Export Credit Agencies (ECAs), commercial lenders, or private investors finance data centers, maritime ports, or energy grids, a single cyber outage can stop cash flows and trigger loan default. Deploying AegisCore inside those assets gives capital providers verifiable, continuous proof that their financed infrastructure stays resilient, insured, and compliant.
              </p>
            </div>

            <button
              type="button"
              onClick={() => onLaunchApp('billing')}
              className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Landmark className="w-3.5 h-3.5" />
              <span>Open TAM Penetration &amp; Investor Console</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* 3-Audience Investor Confidence Strip: Institutional, ECAs, Private Investors */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            {INFRASTRUCTURE_STAKEHOLDER_ASSURANCES.map((stakeholder, idx) => (
              <div
                key={stakeholder.id}
                className="p-6 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-4"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-cyan-400 font-semibold">
                      0{idx + 1} · Capital Provider Assurance
                    </span>
                    <Landmark className="w-4 h-4 text-slate-500 shrink-0" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-slate-100">{stakeholder.audience}</h3>
                    <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                      {stakeholder.subtitle}
                    </p>
                  </div>
                  <p className="text-xs text-amber-300/90 leading-relaxed">
                    <strong className="text-slate-200">Exposure:</strong> {stakeholder.cyberRiskAddressed}
                  </p>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    <strong className="text-slate-100">AegisCore Safeguard:</strong> {stakeholder.howAegisHelps}
                  </p>
                </div>
                <div className="pt-3.5 border-t border-slate-800 text-xs font-mono text-emerald-400 font-semibold">
                  {stakeholder.keyAssuranceMetric}
                </div>
              </div>
            ))}
          </div>

          {/* Reference Infrastructure & Trade Finance Deployment Profiles */}
          <div className="space-y-5">
            <div className="space-y-1">
              <h3 className="text-sm font-bold text-slate-100 uppercase tracking-wider font-mono">
                Reference Infrastructure &amp; Trade Finance Deployment Profiles
              </h3>
              <p className="text-xs text-slate-400">
                Select a financed asset class to see how AegisCore&apos;s security controls reduce lender risk and protect collateral value.
              </p>
            </div>

            <div
              role="tablist"
              aria-label="Infrastructure and Trade Finance Reference Profiles"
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

            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 lg:p-8 space-y-8">
              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-6 pb-6 border-b border-slate-800">
                <div className="space-y-2 max-w-2xl">
                  <div className="text-xs font-mono text-cyan-400">
                    {activeVehicle.category} · {activeVehicle.jurisdiction}
                  </div>
                  <h4 className="text-xl font-bold text-slate-100">{activeVehicle.title}</h4>
                  <p className="text-sm text-slate-300 leading-relaxed">{activeVehicle.thesis}</p>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 font-mono shrink-0">
                  <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[10px] text-slate-500">Reference Asset Pool</div>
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
                    <div className="text-[10px] text-slate-500">Target Return Profile</div>
                    <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
                      {activeVehicle.targetIrr}
                    </div>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
                <div className="lg:col-span-7 space-y-4">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="font-bold text-slate-100">Protected Capital Stack Breakdown</span>
                    <span className="text-slate-400">{activeVehicle.tenor}</span>
                  </div>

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

                <div className="lg:col-span-5 space-y-4">
                  <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
                      <Ship className="w-3.5 h-3.5 shrink-0" />
                      <span>How AegisCore Cyber Defense Protects Lenders</span>
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {activeVehicle.cyberBankabilityImpact}
                    </p>
                  </div>

                  <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
                      <Scale className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Underlying Asset Collateral Protected</span>
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">{activeVehicle.assetCollateral}</p>
                  </div>

                  <div className="text-xs font-mono text-slate-400 pt-1">
                    Standards:{' '}
                    <span className="text-slate-200">{activeVehicle.covenantStandards.join(' · ')}</span>
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-[11px] font-mono text-slate-500">
                <span>
                  Illustrative cyber-bankability reference models showing how AegisCore protects infrastructure assets funded by institutional lenders, ECAs, and private investors.
                </span>
                <a
                  href="#contact"
                  className="text-cyan-400 hover:text-cyan-300 font-semibold inline-flex items-center gap-1 shrink-0"
                >
                  <span>Request Lender Cyber-Diligence Brief</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          </div>

          {/* Editorial Split: Diligence Visual + 4 Cyber-Bankability Pillars */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
            <div className="lg:col-span-6">
              <div className="relative w-full h-72 sm:h-80 lg:h-full min-h-[340px] rounded-xl overflow-hidden border border-slate-800 bg-slate-900">
                <img
                  src={tradeFinanceCorridorImg}
                  alt="Infrastructure investment diligence room reviewing cyber resilience across energy grids and maritime ports"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-5 left-5 right-5 text-xs">
                  <div className="font-semibold text-slate-100">
                    Closing the Gap Between Security Engineers and Credit Committees
                  </div>
                  <div className="text-slate-300 mt-0.5">
                    Translating live firewall health, signed SBOMs, and post-quantum tunnel status into clear risk assurance for lenders, ECAs, and equity sponsors.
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
                      {pillar.index}. Assurance Outcome
                    </div>
                    <h4 className="text-sm font-bold text-slate-100">{pillar.title}</h4>
                    <p className="text-xs text-slate-400 leading-relaxed">{pillar.outcome}</p>
                  </div>
                  <div className="pt-3 border-t border-slate-800 text-xs font-mono text-emerald-400 font-semibold">
                    {pillar.metric}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Cyber Assurance & Cyber Insurance Underwriting Readiness Callout */}
          <div className="rounded-xl border border-emerald-500/30 bg-slate-900/75 p-6 space-y-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1.5 max-w-3xl">
                <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
                  Cyber Assurance &amp; Tier-1 Cyber Insurance Underwriting Readiness
                </div>
                <h3 className="text-lg sm:text-xl font-bold text-slate-100 tracking-tight">
                  Built to Satisfy Chubb, Beazley, AXA XL, Coalition, Travelers &amp; Munich Re
                </h3>
                <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                  Insurers have shifted from static questionnaires to evidence-based underwriting. AegisCore’s <strong className="text-slate-200">Continuous Control Monitoring (CCM)</strong> eliminates “attestation gap” claim denials across all 7 mandatory underwriting controls—while sealing SHA-256 forensic attribution evidence to navigate <strong className="text-slate-200">Lloyd’s LMA5567 / LMA5569</strong> cyber-war exclusions.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                <button
                  type="button"
                  onClick={() => onLaunchApp('cyber_insurance')}
                  className="px-4 py-2.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/45 text-xs font-semibold text-emerald-200 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Cyber Insurance &amp; Assurance Hub</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('full_circle_epc')}
                  className="px-4 py-2.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/45 text-xs font-semibold text-cyan-200 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Building2 className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Full-Circle EPC (1 GW Waterless)</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('security_policy_ops')}
                  className="px-4 py-2.5 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/45 text-xs font-semibold text-indigo-200 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-indigo-400" />
                  <span>Security Policy (PSSI) &amp; MCO</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('anssi_backup')}
                  className="px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-xs font-semibold text-slate-100 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Archive className="w-3.5 h-3.5 text-emerald-400" />
                  <span>ANSSI Backup &amp; Atempo</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-4 border-t border-slate-800/80 text-xs">
              <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase tracking-wider text-cyan-400">
                  ANSSI 3-2-1-1-0 &amp; Atempo Clean-Room Restore
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Non-AD-joined Atempo (Tina/Miria/Lina) backups, SecNumCloud 3.2 Compliance-Mode WORM, Eviden/Prim’X CSPN encryption, offline LTO-9 air-gap, and tested AD forest recovery.
                </p>
              </div>
              <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase tracking-wider text-emerald-400">
                  6 Assurance Frameworks Unified
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Collect cryptographic proof once to satisfy NIST CSF 2.0 (Govern), ISO/IEC 27001, SOC 2 Type II, Cyber Essentials Plus, EU DORA, and NIS2 simultaneously.
                </p>
              </div>
              <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase tracking-wider text-amber-400">
                  SHA-256 Broker Evidence Binder
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Export verifiable underwriting JSON packs and CFO renewal briefs to negotiate preferred pricing, lower retentions, and zero ransomware coinsurance.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Section 3c: Strategic Sovereign Cloud & Cybersecurity Partner Ecosystem */}
        <section
          id="outscale-partnership"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10"
        >
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-3xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">
                Strategic Sovereign Cloud, Trusted Hyperscaler &amp; Academic Cyber Ecosystem
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Multi-Cloud &amp; Sovereign Cyber Alliances Across Europe
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                AegisCore operates without single-cloud lock-in across European sovereign providers, carrier-grade <strong className="text-slate-200">OpenStack NFV, Ceph All-NVMe &amp; VMware VCF/NSX-T</strong> clusters, and permissive <strong className="text-emerald-300">BSD / MIT / Apache-2.0</strong> stacks—with live <strong className="text-cyan-300">MariaDB Galera &amp; RabbitMQ HA Alerting</strong>, per-tenant RAM/CPU/Disk trend telemetry, and 48-hour Predictive SLA forecasting across <strong className="text-slate-200">OVHcloud</strong>, <strong className="text-slate-200">3DS OUTSCALE</strong>, <strong className="text-slate-200">Scaleway</strong>, <strong className="text-slate-200">IONOS Cloud</strong>, <strong className="text-slate-200">Google Cloud / S3NS</strong>, <strong className="text-slate-200">Microsoft Azure / Bleu</strong>, and <strong className="text-slate-200">Oracle Cloud / OCI EU Sovereign</strong>.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('health')}
                className="px-4 py-2.5 text-xs font-semibold text-cyan-300 bg-slate-900 hover:bg-slate-800 border border-cyan-800 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Cloud className="w-3.5 h-3.5 text-cyan-400" />
                <span>OpenStack HA &amp; Ceph Telemetry</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('topology')}
                className="px-3.5 py-2.5 text-xs font-semibold text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Server className="w-3.5 h-3.5 text-emerald-400" />
                <span>Proposed OpenStack &amp; Ceph Topology</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('oss_sbom')}
                className="px-3.5 py-2.5 text-xs font-semibold text-emerald-300 bg-slate-950 hover:bg-slate-800 border border-emerald-800/80 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <span>BSD · MIT · Apache SBOM</span>
              </button>
            </div>
          </div>

          {/* Interactive 5-Partner Selector Tabs */}
          <div
            role="tablist"
            aria-label="Strategic cloud and cybersecurity partner blueprints"
            className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-4"
          >
            {STRATEGIC_PARTNER_BLUEPRINTS.map((partner) => {
              const isSelected = partner.id === activePartner.id;
              return (
                <button
                  key={partner.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => setActivePartnerId(partner.id)}
                  className={`px-4 py-2.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer border ${
                    isSelected
                      ? 'bg-cyan-950/80 border-cyan-500/70 text-cyan-200'
                      : 'bg-slate-900/60 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700'
                  }`}
                >
                  {partner.shortLabel}
                </button>
              );
            })}
          </div>

          {/* Active Partner Banner Summary */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/50 p-6">
            <div className="space-y-2 max-w-3xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-cyan-400 font-semibold">{activePartner.partnerType}</span>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-400 font-semibold">{activePartner.headlineBadge}</span>
              </div>
              <h3 className="text-lg sm:text-xl font-bold text-slate-100">
                {activePartner.partnerName}
              </h3>
              <p className="text-sm text-slate-300 leading-relaxed">{activePartner.summary}</p>
            </div>

            <a
              href={activePartner.partnerWebsite}
              target="_blank"
              rel="noopener noreferrer"
              className="px-4 py-2.5 text-xs font-semibold text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <span>{activePartner.websiteLabel}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>

          {/* Active Partner Credentials & Complementary Architecture */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <h4 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>Why {activePartner.shortLabel} Fits AegisCore&apos;s Architecture</span>
                </h4>
                <span className="text-[11px] font-mono text-emerald-400 font-semibold whitespace-nowrap">
                  {activePartner.headlineBadge}
                </span>
              </div>
              <ul className="space-y-2.5 text-xs text-slate-300">
                {activePartner.qualificationFacts.map((fact) => (
                  <li key={fact} className="flex items-start gap-2.5">
                    <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                    <span className="leading-relaxed">{fact}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/50 p-6 flex flex-col justify-between space-y-4">
              <div className="space-y-3">
                <h4 className="text-sm font-bold text-slate-100">
                  {activePartner.ecosystemHeading}
                </h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  {activePartner.ecosystemSummary}
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                  {activePartner.complementaryEcosystemPeers.map((peer) => (
                    <div
                      key={peer}
                      className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-200"
                    >
                      {peer}
                    </div>
                  ))}
                </div>
              </div>
              <div className="pt-3 border-t border-slate-800 text-[11px] font-mono text-slate-500">
                {activePartner.statusDisclaimer}
              </div>
            </div>
          </div>

          {/* 4 Concrete Partnership Tracks for the Selected Partner */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {activePartner.pillars.map((pillar) => (
              <article
                key={`${activePartner.id}-${pillar.index}`}
                className="p-6 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-4"
              >
                <div className="space-y-2.5">
                  <div className="text-xs font-mono text-cyan-400 font-semibold">
                    Track {pillar.index} · {pillar.track}
                  </div>
                  <h4 className="text-base font-bold text-slate-100 leading-snug">
                    {pillar.title}
                  </h4>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {pillar.description}
                  </p>
                </div>
                <div className="pt-3.5 border-t border-slate-800 text-xs text-emerald-400 font-medium">
                  Joint Value: {pillar.jointOutcome}
                </div>
              </article>
            ))}
          </div>
        </section>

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
                  <h3 className="text-sm font-semibold text-slate-100">ZTNA Micro-Segmentation &amp; Instant Quarantine</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Identity-aware policies auto-generate nftables and ingress firewall rules while suspicious hosts are quarantined into VLAN 999 before lateral spread occurs.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Monte Carlo Failure &amp; ≤90-Day Warranty Alerts</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Combines bulk OOB vendor firmware sweeps with 24-month Monte Carlo failure simulations and automated 90-day procurement renewal alerts so capital budgets have zero surprises.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Dark Fiber VXLAN / EVPN-BGP &amp; Equinix Audits</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Isolates multi-tenant traffic across DWDM dark fiber pairs using VXLAN/GENEVE EVPN-BGP while alerting whenever EU Equinix cross-connect latency breaches 15 ms.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Subsea Consortium Health &amp; 2D LEO Stability</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Tracks EllaLink, Amitié, and Grace Hopper uptime, SecNumCloud terrestrial landing stations, and coherent 2D Natural Earth LEO telemetry before connectivity fails.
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

          {/* Integrated Pricing Tiers & Live Multi-Rail Payment Checkout */}
          <LandingPaymentCheckoutSection
            onLaunchBillingRoom={() => onLaunchApp('billing')}
            prefillConfig={checkoutPrefill}
          />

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
                Enterprise Security Teams · Sovereign Cloud Partners · Institutional &amp; ECA Diligence
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Schedule a Sovereign Cybersecurity Briefing or Investor Diligence Review
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Speak directly with our cybersecurity architects and risk-assurance team to evaluate a 90-day pilot, discuss cloud &amp; academic partnerships (3DS OUTSCALE, Scaleway, IONOS Cloud, IONIS Group, Google Cloud / S3NS, Microsoft Azure / Bleu, Oracle Cloud / OCI EU Sovereign), or review 1 GW waterless turnkey EPC and cyber-bankability documentation for infrastructure lenders and Export Credit Agencies.
              </p>
              <div className="pt-3">
                <button
                  type="button"
                  onClick={() => onLaunchApp('overview')}
                  className="text-sm font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <span>Skip ahead and launch the live Security Console</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-7">
              {isSubmitted ? (
                <div className="p-8 rounded-xl border border-emerald-800/80 bg-emerald-950/20 space-y-4">
                  <div className="flex items-center gap-2.5 text-emerald-400 font-semibold text-base">
                    <CheckCircle2 className="w-5 h-5" />
                    <span>Security Architecture &amp; Diligence Request Confirmed</span>
                  </div>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    We received the briefing request for <strong className="text-slate-100">{organization}</strong> ({investorRole} · {fleetScale} · {primaryStack}). Architecture briefs and diligence files have been queued for <span className="font-mono text-cyan-300">{email}</span>.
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
                      onClick={() => onLaunchApp('overview')}
                      className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Launch Live Security Console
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
                        Organization / Institution
                      </label>
                      <input
                        id="org-name"
                        type="text"
                        value={organization}
                        onChange={(e) => setOrganization(e.target.value)}
                        placeholder="European Grid Operator / Bank / Cloud Partner"
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="work-email" className="text-xs font-medium text-slate-300 block">
                        Work Email
                      </label>
                      <input
                        id="work-email"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="security@organization.eu"
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <div className="space-y-1.5">
                      <label htmlFor="investor-role" className="text-xs font-medium text-slate-300 block">
                        Role / Counterparty
                      </label>
                      <select
                        id="investor-role"
                        value={investorRole}
                        onChange={(e) => setInvestorRole(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>CISO / Enterprise Security Architect</option>
                        <option>Cloud Partner (OUTSCALE / Scaleway / IONOS / Google S3NS / Microsoft Bleu / Oracle OCI EU)</option>
                        <option>Academic &amp; Cyber R&amp;D Partner (IONIS / EPITA / Epitech)</option>
                        <option>Institutional Investor / Infrastructure Lender</option>
                        <option>Export Credit Agency (ECA) / Trade Bank</option>
                        <option>Private Investor / Family Office</option>
                      </select>
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="fleet-scale" className="text-xs font-medium text-slate-300 block">
                        Deployment or Diligence Scope
                      </label>
                      <select
                        id="fleet-scale"
                        value={fleetScale}
                        onChange={(e) => setFleetScale(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>500 – 5,000 Critical Endpoints / Nodes</option>
                        <option>5,000+ Multi-Site / Sovereign Cloud Fleet</option>
                        <option>1 GW Waterless Sovereign AI Data Center (Turnkey EPC · Zero-WUE)</option>
                        <option>Infrastructure Project / ECA Cyber Diligence</option>
                        <option>Multi-Cloud ISV / Marketplace Co-Deployment</option>
                        <option>Academic Cyber-Range &amp; PQC/QKD Research Lab</option>
                      </select>
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="primary-stack" className="text-xs font-medium text-slate-300 block">
                        Primary Interest
                      </label>
                      <select
                        id="primary-stack"
                        value={primaryStack}
                        onChange={(e) => setPrimaryStack(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>Sovereign Cybersecurity &amp; PQC / QKD ZTNA Pilot</option>
                        <option>+15,000 Multi-Tenant Firewall Fleet &amp; VXLAN / GENEVE Overlay Security</option>
                        <option>Zero Trust Agents, Purdue IT/OT Microsegmentation &amp; Ransomware SOAR</option>
                        <option>1 GW Waterless (Zero-WUE) Turnkey AI Data Center EPC</option>
                        <option>3DS OUTSCALE / Scaleway / IONOS Cloud Alliance</option>
                        <option>Google Cloud / S3NS, Microsoft Azure / Bleu &amp; Oracle OCI EU</option>
                        <option>IONIS Group (EPITA / Epitech) Cyber-Range Partnership</option>
                        <option>Project Finance &amp; ECA Cyber Assurance</option>
                        <option>Trade Finance &amp; Port Cyber Protection</option>
                      </select>
                    </div>
                  </div>

                  {formError && (
                    <div className="text-xs text-red-400 font-medium">{formError}</div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                    <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-500">
                      <span>SecNumCloud 3.2 Ready · NIST FIPS 203–205 · NIS2 &amp; DORA</span>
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
                      {isSubmittingReview ? 'Submitting Request...' : 'Request Briefing & Diligence Pack'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        </section>

        {/* Principal PAM/IAM Architect & Vimana Systems R&D Credentials with Embedded CV PDF */}
        <PrincipalArchitectCvSection onLaunchApp={onLaunchApp} />
      </main>

      {/* Quiet Editorial Footer */}
      <footer className="border-t border-slate-800/80 bg-slate-950">
        <div className="max-w-7xl mx-auto px-6 py-10 flex flex-col md:flex-row md:items-center justify-between gap-6 text-xs text-slate-400">
          <div className="flex items-center gap-3">
            <AegisCoreLogo size="sm" />
            <div className="space-y-0.5">
              <div className="text-sm font-bold text-slate-100">AegisCore</div>
              <div>Sovereign European Cybersecurity Platform for Critical Infrastructure</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <a href="#architecture-diagrams" className="text-cyan-400 hover:text-cyan-300 font-medium transition-colors">
              Architecture Diagrams
            </a>
            <a href="#principal-architect" className="hover:text-slate-200 transition-colors">
              Principal Architect CV
            </a>
            <a href="#architecture" className="hover:text-slate-200 transition-colors">
              {t.nav.architecture}
            </a>
            <a href="#pqc-compliance" className="hover:text-slate-200 transition-colors">
              {t.nav.pqcCompliance}
            </a>
            <button
              type="button"
              onClick={() => onLaunchApp('hardware_audit')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Hardware Audit
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('topology')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              Subsea &amp; Dark Fiber
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('telemetry_matrix')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              QKD &amp; Flow Matrix
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('knowledge')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              {t.nav.research}
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('architecture')}
              className="hover:text-cyan-300 text-cyan-400/90 transition-colors cursor-pointer"
            >
              {lang === 'fr' ? 'Plans HLD/LLD PQC & QKD' : 'PQC & QKD HLD/LLD Docs'}
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('security_policy_ops')}
              className="hover:text-emerald-300 text-emerald-400/90 transition-colors cursor-pointer"
            >
              {lang === 'fr' ? 'PSSI, Contrôles N1 & MCO' : 'Security Policy, L1 & MCO'}
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('nis2_recyf')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              NIS2 &amp; RéCyF SI
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('cyber_insurance')}
              className="hover:text-emerald-300 text-emerald-400/90 transition-colors cursor-pointer"
            >
              Cyber Insurance &amp; Assurance
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('full_circle_epc')}
              className="hover:text-cyan-300 text-cyan-400/90 transition-colors cursor-pointer"
            >
              Full-Circle EPC (360°)
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('anssi_backup')}
              className="hover:text-emerald-300 text-emerald-400/90 transition-colors cursor-pointer"
            >
              ANSSI Backup &amp; Atempo
            </button>
            <a href="#investors-billing" className="hover:text-slate-200 transition-colors">
              Pricing &amp; Checkout
            </a>
            <button
              type="button"
              onClick={() => onLaunchApp('billing')}
              className="hover:text-slate-200 transition-colors cursor-pointer"
            >
              {t.nav.investorsBilling}
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('overview')}
              className="text-cyan-400 hover:text-cyan-300 font-medium transition-colors cursor-pointer"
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
