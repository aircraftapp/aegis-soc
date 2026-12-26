import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Download,
  ExternalLink,
  Languages,
  Lock,
  Menu,
  Moon,
  Network,
  Play,
  Presentation,
  Sun,
  X,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { TrademarkPatentFooterBar } from './TrademarkPatentNotice';
import { REGULATORY_FRAMEWORKS } from '../data/complianceAndSustainabilityData';
import { CAPITALIZATION_STATUS } from '../data/knowledgeAndEnterpriseData';
import {
  STRATEGIC_PARTNER_BLUEPRINTS,
  StrategicPartnerId,
} from '../data/outscalePartnershipData';
import { SUPPORTED_LANGUAGES, useI18n } from '../i18n/translations';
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
import { LandingArchitectureDiagramsShowcase } from './LandingArchitectureDiagramsShowcase';
import { LandingMarketingKitSection } from './LandingMarketingKitSection';
import { PrincipalArchitectCvSection } from './PrincipalArchitectCvSection';
import { VxlanGeneveArchitectureGraphicsCard } from './VxlanGeneveArchitectureGraphicsCard';
import sovereignHeroImg from '../assets/images/sovereign_command_hero_1798051620469.jpg';
import firewallRackImg from '../assets/images/firewall_dryrun_sandbox_1798051621273.jpg';
import euSovereignCampusImg from '../assets/images/eu_sovereign_campus_1798051622553.jpg';
import thalesHsmBlueprintImg from '../assets/images/thales_hsm7_appliance_blueprint_1798041909086.jpg';

interface LandingPageProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
  onOpenPresentation?: (initialSlideIndex?: number) => void;
}

const NAV_ITEMS = [
  { id: 'capabilities', label: 'Capabilities' },
  { id: 'architecture', label: 'Architecture' },
  { id: 'collateral', label: 'Collateral' },
  { id: 'sovereign-cloud', label: 'Sovereign Cloud' },
  { id: 'pricing', label: 'Pricing' },
] as const;

const HERO_PROOF_METRICS = [
  { value: '15,000+', label: 'Multi-OS VRF/VNI Firewalls' },
  { value: '< 1.2 s', label: 'Cross-Fleet SOAR Isolation' },
  { value: 'FIPS 140-3 L3', label: 'Luna HSM-7 / NetHSM Vault & ML-DSA-65' },
  { value: '20 Flows', label: 'Verified Security Matrix & USPTO IP' },
];

export const LandingPage: React.FC<LandingPageProps> = ({
  onLaunchApp,
  onOpenPresentation,
}) => {
  const { lang, setLang, t } = useI18n();
  const { user, signInWithGoogle, submitPartnerInquiry } = useFirebase();
  const { theme, setTheme } = useTheme();

  const [checkoutPrefill, setCheckoutPrefill] = useState<CheckoutPrefillConfig | null>(null);
  const [activeSection, setActiveSection] = useState<string>('capabilities');
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [activePartnerId, setActivePartnerId] = useState<StrategicPartnerId>('outscale');

  // Architecture Review & Diligence Form State
  const [organization, setOrganization] = useState('');
  const [email, setEmail] = useState('');
  const [investorRole, setInvestorRole] = useState('CISO / Enterprise Security Architect');
  const [fleetScale, setFleetScale] = useState('500 – 5,000 Critical Endpoints / Nodes');
  const [primaryStack, setPrimaryStack] = useState(
    '+15,000 Multi-Tenant Firewall Fleet & Pre-Flight Dry-Run'
  );
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitted, setIsSubmitted] = useState(false);
  const [persistedInquiryId, setPersistedInquiryId] = useState<string | null>(null);
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);

  const activePartner =
    STRATEGIC_PARTNER_BLUEPRINTS.find((p) => p.id === activePartnerId) ??
    STRATEGIC_PARTNER_BLUEPRINTS[0];

  useEffect(() => {
    const sectionIds = NAV_ITEMS.map((item) => item.id);
    const handleScroll = () => {
      const scrollY = window.scrollY + 180;
      for (let i = sectionIds.length - 1; i >= 0; i -= 1) {
        const el = document.getElementById(sectionIds[i]);
        if (el && el.offsetTop <= scrollY) {
          setActiveSection(sectionIds[i]);
          break;
        }
      }
    };
    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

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
    const el = document.getElementById('sovereign-checkout');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const handleRequestDemo = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedOrg = organization.trim();
    const trimmedEmail = email.trim();
    if (!trimmedOrg || trimmedOrg.length < 2) {
      setFormError('Enter your organization or institution name.');
      return;
    }
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setFormError('Enter a valid work email address.');
      return;
    }

    setFormError(null);
    setIsSubmittingReview(true);
    try {
      const isInvestorInquiry =
        investorRole.includes('Investor') || investorRole.includes('Export Credit');
      const inquiryId = await submitPartnerInquiry({
        organization: trimmedOrg,
        contactEmail: trimmedEmail,
        inquiryType: isInvestorInquiry ? 'INVESTOR_DATA_ROOM' : 'DESIGN_PARTNER_PILOT',
        fleetScale,
        primaryStack,
      });
      setPersistedInquiryId(inquiryId);
      setIsSubmitted(true);
    } catch {
      setPersistedInquiryId(null);
      setIsSubmitted(true);
    } finally {
      setIsSubmittingReview(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-100">
      {/* Strict 3-Zone Top Bar */}
      <header className="sticky top-0 z-40 h-16 border-b border-slate-800/80 bg-[#070b14]/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto h-full px-6 flex items-center justify-between gap-4">
          {/* Zone 1: Brand Wordmark (single line) */}
          <a
            href="#top"
            className="flex items-center gap-2.5 shrink-0 focus:outline-none"
            aria-label="AegisCore Home"
          >
            <AegisCoreLogo size="sm" />
            <span className="text-sm font-bold tracking-tight text-slate-100 whitespace-nowrap">
              AegisCore
            </span>
          </a>

          {/* Zone 2: 5 Single-Line Navigation Links */}
          <nav
            aria-label="Primary landing navigation"
            className="hidden lg:flex items-center gap-7"
          >
            {NAV_ITEMS.map((item) => {
              const isActive = activeSection === item.id;
              return (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  className={`text-xs font-medium whitespace-nowrap transition-colors ${
                    isActive
                      ? 'text-cyan-400'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {item.label}
                </a>
              );
            })}
          </nav>

          {/* Zone 3: Theme/Lang Utilities + Single Primary CTA */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setTheme(theme === 'dark' ? 'soc-light' : 'dark')}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors cursor-pointer"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <div className="hidden sm:flex items-center gap-1 text-[11px] font-mono text-slate-400 border border-slate-800 rounded-lg px-2 py-1">
              <Languages className="w-3.5 h-3.5 text-slate-500" />
              <select
                aria-label="Select language"
                value={lang}
                onChange={(e) => setLang(e.target.value as typeof lang)}
                className="bg-transparent text-slate-300 focus:outline-none cursor-pointer"
              >
                {SUPPORTED_LANGUAGES.map((opt) => (
                  <option key={opt.code} value={opt.code} className="bg-slate-950 text-slate-100">
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              onClick={() => onLaunchApp('overview')}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <span>{t.nav.openConsole}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              onClick={() => setIsMobileNavOpen((prev) => !prev)}
              aria-label="Toggle navigation menu"
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-slate-800/70 cursor-pointer"
            >
              {isMobileNavOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {isMobileNavOpen && (
          <div className="lg:hidden border-b border-slate-800 bg-[#070b14] px-6 py-4 space-y-3">
            <div className="flex flex-col space-y-2">
              {NAV_ITEMS.map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  onClick={() => setIsMobileNavOpen(false)}
                  className="text-sm font-medium text-slate-300 hover:text-cyan-400 py-1"
                >
                  {item.label}
                </a>
              ))}
            </div>
            <div className="pt-2 border-t border-slate-800 flex items-center gap-3">
              {SUPPORTED_LANGUAGES.map((opt) => (
                <button
                  key={opt.code}
                  type="button"
                  onClick={() => setLang(opt.code)}
                  className={`text-xs font-mono ${
                    lang === opt.code ? 'text-cyan-400 font-bold' : 'text-slate-500'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        )}
      </header>

      <main id="top">
        {/* HERO — Proposition & Quantified Sovereign Proof */}
        <section className="relative overflow-hidden border-b border-slate-800/80">
          <div className="max-w-7xl mx-auto px-6 pt-14 pb-16 lg:pt-20 lg:pb-20">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
              <div className="lg:col-span-6 space-y-6">
                <p className="text-xs font-mono text-cyan-400 tracking-wide">
                  {t.hero.kicker}
                </p>

                <h1
                  className="text-3xl sm:text-4xl lg:text-5xl font-bold tracking-tight text-slate-100 leading-[1.08]"
                  style={{ textWrap: 'balance' }}
                >
                  {t.hero.headline}
                </h1>

                <p className="text-sm sm:text-base text-slate-300 leading-relaxed max-w-xl">
                  {t.hero.subheadline}
                </p>

                <div className="flex flex-wrap items-center gap-4 pt-1">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('overview')}
                    className="inline-flex items-center gap-2 px-6 py-3 text-sm font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <span>{t.hero.primaryCta}</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>

                  {onOpenPresentation ? (
                    <button
                      type="button"
                      onClick={() => onOpenPresentation(0)}
                      className="inline-flex items-center gap-2 px-4 py-3 text-sm font-medium text-slate-200 hover:text-cyan-300 transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <Presentation className="w-4 h-4 text-cyan-400" />
                      <span>Open 10-Slide Board Deck</span>
                    </button>
                  ) : (
                    <a
                      href="#architecture"
                      className="inline-flex items-center gap-2 px-4 py-3 text-sm font-medium text-slate-200 hover:text-cyan-300 transition-colors whitespace-nowrap"
                    >
                      <Play className="w-4 h-4 text-cyan-400" />
                      <span>Watch Executive Briefing</span>
                    </a>
                  )}
                </div>

                <div className="pt-2 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-400">
                  <span>OpenBSD PF · FreeBSD IPFW · Linux eBPF · NSX-T</span>
                  <span className="text-slate-600">·</span>
                  <span>Open-Source HSM (NetHSM / CrypTech) PKCS#11 v3.0</span>
                  <span className="text-slate-600">·</span>
                  <span>Zero US CLOUD Act Custody</span>
                </div>
              </div>

              {/* Framed Architectural Visual with Subtle Live Telemetry Canvas */}
              <div className="lg:col-span-6">
                <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950 aspect-[16/10] shadow-2xl shadow-black/40">
                  <img
                    src={sovereignHeroImg}
                    alt="European sovereign cybersecurity command hall overlooking a fiber-optic vault"
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover"
                  />
                  <div className="absolute inset-0 opacity-30 pointer-events-none mix-blend-screen">
                    <HeroNetworkTrafficCanvas />
                  </div>
                  <div className="absolute inset-0 bg-gradient-to-t from-[#070b14]/90 via-[#070b14]/20 to-transparent" />
                  <div className="absolute bottom-0 inset-x-0 p-5 sm:p-6 flex flex-col sm:flex-row sm:items-end justify-between gap-3">
                    <div className="space-y-1">
                      <div className="text-xs font-mono text-cyan-300">
                        {t.hero.imageCaptionTitle}
                      </div>
                      <p className="text-xs text-slate-200 max-w-md leading-relaxed">
                        {t.hero.imageCaptionBody}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onLaunchApp('firewalls')}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 hover:text-cyan-200 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <span>Inspect Live Fleet</span>
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            </div>

            {/* Quantified Proof Strip — Clean 4-Column Row, Zero Pills */}
            <div className="mt-12 pt-8 border-t border-slate-800/80 grid grid-cols-2 lg:grid-cols-4 gap-6">
              {HERO_PROOF_METRICS.map((metric) => (
                <div key={metric.label} className="space-y-1">
                  <div className="text-2xl sm:text-3xl font-bold text-slate-100 font-mono tabular-nums tracking-tight">
                    {metric.value}
                  </div>
                  <div className="text-xs text-slate-400">{metric.label}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* SECTION 1 — Capabilities Asymmetric Bento */}
        <section
          id="capabilities"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-20"
        >
          <div className="max-w-3xl space-y-3 mb-12">
            <p className="text-xs font-medium text-cyan-400">
              Unified Sovereign Control Plane · Four Shipped Operational Pillars
            </p>
            <h2
              className="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight text-slate-100"
              style={{ textWrap: 'balance' }}
            >
              Deterministic Policy Control Before Commit, Hardware-Rooted Proof After
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Every module below runs live inside the AegisCore console—replacing fragmented firewall consoles, manual PKCS#11 scripts, static access spreadsheets, and outdated compliance diagrams.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Pillar 1: Wide 7-col Firewall Fleet & Pre-Flight Dry-Run */}
            <article className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/45 overflow-hidden flex flex-col justify-between group hover:border-slate-700 transition-colors">
              <div className="relative h-56 overflow-hidden border-b border-slate-800">
                <img
                  src={firewallRackImg}
                  alt="High-density carrier firewall and hardware security module rack with cyan and amber optical fiber"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover group-hover:scale-[1.02] transition-transform duration-500"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#0b1220] via-[#0b1220]/30 to-transparent" />
                <div className="absolute bottom-4 left-5 right-5 flex items-center justify-between text-xs font-mono">
                  <span className="text-cyan-300">OpenBSD PF · FreeBSD IPFW · eBPF · NSX-T 4.2</span>
                  <span className="text-slate-300 tabular-nums">15,000+ Nodes</span>
                </div>
              </div>
              <div className="p-6 space-y-4">
                <div className="space-y-2">
                  <h3 className="text-lg font-bold text-slate-100">
                    Multi-Tenant Firewall Fleet &amp; Pre-Flight Dry-Run Simulator
                  </h3>
                  <p className="text-sm text-slate-400 leading-relaxed">
                    Orchestrate VXLAN (UDP/4789) and GENEVE (UDP/6081) overlay policies across IT Campus, DMZ, and Purdue OT subnets. Test every rule modification against custom single-packet payloads or a 5-payload regression suite before committing to production.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80 text-xs">
                  <span className="font-mono text-emerald-400 tabular-nums">
                    CIDR + Port + SPIFFE SVID Match · 3-Wave Canary
                  </span>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('firewalls')}
                    className="inline-flex items-center gap-1 font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <span>Open Firewall Fleet &amp; Dry-Run</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </article>

            {/* Pillar 2: 5-col Open-Source HSM (NetHSM / CrypTech) & ML-DSA-65 Provenance */}
            <article className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/45 overflow-hidden flex flex-col justify-between group hover:border-slate-700 transition-colors">
              <div className="relative h-56 overflow-hidden border-b border-slate-800">
                <img
                  src={thalesHsmBlueprintImg}
                  alt="Open-Source HSM (Nitrokey NetHSM / CrypTech) hardware security module architectural blueprint"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover group-hover:scale-[1.02] transition-transform duration-500"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#0b1220] via-[#0b1220]/30 to-transparent" />
                <div className="absolute bottom-4 left-5 right-5 flex items-center justify-between text-xs font-mono">
                  <span className="text-cyan-300">PKCS#11 v3.0 · NIST FIPS 204</span>
                  <span className="text-emerald-300">FIPS 140-3 L3</span>
                </div>
              </div>
              <div className="p-6 space-y-4">
                <div className="space-y-2">
                  <h3 className="text-lg font-bold text-slate-100">
                    Hybrid Thales Luna HSM-7 &amp; Nitrokey NetHSM Vault + ML-DSA-65 Custody
                  </h3>
                  <p className="text-sm text-slate-400 leading-relaxed">
                    Operate dual-HA FIPS 140-3 L3 HSM partitions with automated TTL key rotation, PBKDF2 + AES-256-GCM encrypted backup vault verification, 3-of-5 Shamir custodian recovery logs, and SHA-256 cryptographic provenance exports.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80 text-xs">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('vpn_pqc')}
                    className="inline-flex items-center gap-1 font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
                  >
                    <span>OSS VPN &amp; PQC Tunnels</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('pqc_readiness')}
                    className="inline-flex items-center gap-1 font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <span>Inspect HSM-7 Vault</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </article>

            {/* Pillar 3: 5-col Autonomous Threat Sync Agents, MISP/STIX Scheduler & Behavioral ZTNA */}
            <article className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/45 p-6 flex flex-col justify-between space-y-5 hover:border-slate-700 transition-colors">
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-mono text-cyan-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5" />
                    <span>Autonomous Intel &amp; ZTNA</span>
                  </span>
                  <span className="text-slate-400">MISP 2.4 · STIX/TAXII 2.1</span>
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  CVE / Zero-Day / Dark-Web Sync Agents, Automated MISP Scheduler &amp; Behavioral ZTNA
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Three backend synchronization agents continuously harvest NVD/CISA KEV CVEs, Zero-Day PoCs, and Dark-Web leak indicators, dispatching verified feeds on scheduled MISP/STIX/TAXII cadences while auto-adjusting ZTNA identity risk scores and 60fps cross-border surge maps.
                </p>
              </div>
              <div className="space-y-3 pt-3 border-t border-slate-800/80">
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="font-mono text-slate-100 font-semibold">3 Sync Agents</div>
                    <div className="text-slate-400 mt-0.5">CVE · Zero-Day · Dark Web</div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="font-mono text-emerald-400 font-semibold">Auto ZTNA</div>
                    <div className="text-slate-400 mt-0.5">Continuous Risk Scoring</div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('threat_intel')}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <span>Open Sync Agents &amp; Scheduler</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('rbac_abac')}
                    className="inline-flex items-center gap-1 text-xs font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
                  >
                    <span>ZTNA &amp; PAM</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </article>

            {/* Pillar 4: 7-col Verified 20-Flow Matrix, USPTO IP Documentation & Automated Compliance */}
            <article className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/45 p-6 flex flex-col justify-between space-y-5 hover:border-slate-700 transition-colors">
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-mono text-cyan-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Network className="w-3.5 h-3.5" />
                    <span>20-Flow Matrix &amp; USPTO Patent Office Suite</span>
                  </span>
                  <span className="text-emerald-400 tabular-nums">20 Verified Flows · 37 CFR Ready</span>
                </div>
                <h3 className="text-lg font-bold text-slate-100">
                  20-Flow Sovereign Compliance Matrix &amp; USPTO Patent Office Documentation Vault
                </h3>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Maps every encrypted conduit—Thales Luna HSM-7 / NetHSM PKCS#11 HA links, Pre-Flight Dry-Run pipelines, behavioral ZTNA/PAM boundaries, and EU Sovereign DC interconnects—against NIS2, DORA, ANSSI RéCyF, PCI-DSS v4.0.1, and IEC 62443, backed by a full 35 U.S.C. § 111 USPTO patent filing documentation suite with SHA-256 signed dossiers and 37 CFR § 1.84 drawings.
                </p>
              </div>

              <div className="space-y-3 pt-3 border-t border-slate-800/80">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                  <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="font-mono text-cyan-300 font-semibold">TCP 1792 / TLS 1.3</div>
                    <div className="text-slate-400 mt-0.5">HSM-7 PKCS#11 Conduit</div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="font-mono text-emerald-400 font-semibold">Dry-Run Inline</div>
                    <div className="text-slate-400 mt-0.5">Flow Packet Verification</div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="font-mono text-slate-100 font-semibold">ANSSI 3-2-1-1-0</div>
                    <div className="text-slate-400 mt-0.5">Atempo WORM Clean-Room</div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="text-xs font-mono text-slate-400">
                    Plus ECMP / IS-IS Routing Lab &amp; ANSSI Backup Hub
                  </span>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('telemetry_matrix')}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <span>Explore 13-Flow Matrix</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </article>
          </div>
        </section>

        {/* SECTION 2 — Executive Briefing Video & TOGAF 10 / ArchiMate 3.2 Diagrams */}
        <section id="architecture" className="scroll-mt-24 border-t border-slate-800/80">
          <LandingInvestorVideoSection
            onOpenInvestorRoom={() => onLaunchApp('billing')}
            onOpenRedTeam={() => onLaunchApp('red_team')}
            onOpenMatrixOfFlows={() => onLaunchApp('telemetry_matrix')}
            onOpenHsmConsole={() => onLaunchApp('pqc_readiness')}
            onOpenArchitecture={() => onLaunchApp('architecture')}
          />

          <LandingArchitectureDiagramsShowcase onLaunchApp={onLaunchApp} />

          <div className="max-w-7xl mx-auto px-6 pb-20">
            <VxlanGeneveArchitectureGraphicsCard
              onOpenDeepRfcView={() => onLaunchApp('topology')}
            />
          </div>
        </section>

        {/* SECTION 3 — Marketing Materials & Executive Enablement Kit */}
        <LandingMarketingKitSection
          onOpenPresentation={onOpenPresentation}
          onLaunchConsole={() => onLaunchApp('overview')}
        />

        {/* SECTION 4 — EU Sovereign Cloud, On-Premises Blueprints & Regulatory Proof */}
        <section
          id="sovereign-cloud"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-20 border-t border-slate-800/80 space-y-14"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-6 space-y-4">
              <p className="text-xs font-medium text-cyan-400">
                EU Sovereign Infrastructure · SecNumCloud 3.2 · Zero-WUE Closed-Loop Cooling
              </p>
              <h2
                className="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Deploy On-Premises, Air-Gapped, or Across Qualified European Sovereign Clouds
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                AegisCore ships with production-hardened reference architectures for Dassault Systèmes 3DS OUTSCALE (SecNumCloud 3.2), OVHcloud Sovereign, Exoscale, Scaleway, IONOS, Google S3NS, Microsoft Bleu, and Oracle OCI EU—keeping cryptographic keys, telemetry, and backup vaults strictly inside European jurisdiction.
              </p>
              <div className="grid grid-cols-3 gap-4 pt-2 border-t border-slate-800/80">
                <div>
                  <div className="text-lg font-bold font-mono text-slate-100 tabular-nums">0.0 L/kWh</div>
                  <div className="text-[11px] text-slate-400">Closed-Loop Zero-WUE</div>
                </div>
                <div>
                  <div className="text-lg font-bold font-mono text-emerald-400 tabular-nums">PUE 1.14</div>
                  <div className="text-[11px] text-slate-400">Direct-to-Chip Cooling</div>
                </div>
                <div>
                  <div className="text-lg font-bold font-mono text-cyan-400 tabular-nums">100% EU</div>
                  <div className="text-[11px] text-slate-400">Key &amp; Telemetry Custody</div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="relative rounded-xl overflow-hidden border border-slate-800 aspect-[16/10]">
                <img
                  src={euSovereignCampusImg}
                  alt="European sovereign cloud datacenter facility at twilight with closed-loop dry coolers"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#070b14]/85 via-transparent to-transparent" />
                <div className="absolute bottom-4 left-5 right-5 flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-200">
                    3DS OUTSCALE · OVHcloud · Exoscale · Air-Gapped On-Premises
                  </span>
                  <button
                    type="button"
                    onClick={() => onLaunchApp('green_dc')}
                    className="inline-flex items-center gap-1 font-semibold text-cyan-300 hover:text-cyan-200 whitespace-nowrap cursor-pointer"
                  >
                    <span>Open Sovereign DC Lab</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Interactive Sovereign Cloud Partner Blueprint Selector */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 sm:p-8 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
              <div className="space-y-1">
                <div className="text-xs font-mono text-cyan-400">
                  Reference Deployment Blueprints
                </div>
                <h3 className="text-base font-bold text-slate-100">
                  Select a Sovereign Cloud or Academic Ecosystem Partner
                </h3>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {STRATEGIC_PARTNER_BLUEPRINTS.map((partner) => (
                  <button
                    key={partner.id}
                    type="button"
                    onClick={() => setActivePartnerId(partner.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                      activePartnerId === partner.id
                        ? 'bg-cyan-400 text-slate-950 font-semibold'
                        : 'bg-slate-950/70 text-slate-300 border border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {partner.shortLabel}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              <div className="lg:col-span-5 space-y-3">
                <div className="text-xs font-mono text-emerald-400">{activePartner.partnerType}</div>
                <h4 className="text-lg font-bold text-slate-100">{activePartner.partnerName}</h4>
                <p className="text-xs text-slate-300 leading-relaxed">{activePartner.summary}</p>
                <div className="pt-1 flex flex-wrap items-center gap-4 text-xs">
                  <a
                    href={activePartner.partnerWebsite}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    <span>{activePartner.websiteLabel}</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                  <span className="text-slate-500 text-[11px]">{activePartner.statusDisclaimer}</span>
                </div>
              </div>

              <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4">
                {activePartner.pillars.slice(0, 4).map((pillar) => (
                  <div
                    key={pillar.index}
                    className="p-4 rounded-lg bg-slate-950/75 border border-slate-800/80 space-y-1.5"
                  >
                    <div className="text-[11px] font-mono text-cyan-400">
                      {pillar.index} · {pillar.track}
                    </div>
                    <div className="text-xs font-semibold text-slate-100">{pillar.title}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{pillar.jointOutcome}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Concise Regulatory Alignment Table */}
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <h3 className="text-base font-bold text-slate-100">
                Continuous Technical Evidence Across Regulated European Frameworks
              </h3>
              <button
                type="button"
                onClick={() => onLaunchApp('dora_compliance')}
                className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                <span>Open DORA &amp; NIS2 Readiness Hub</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {REGULATORY_FRAMEWORKS.slice(0, 4).map((fw) => (
                <div
                  key={fw.id}
                  className="p-4 rounded-xl border border-slate-800 bg-slate-900/40 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-cyan-400 font-semibold">{fw.code}</span>
                    <span className="text-emerald-400 tabular-nums">{fw.readinessPct}% Ready</span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100">{fw.fullName}</div>
                  <p className="text-xs text-slate-400 leading-relaxed line-clamp-3">
                    {fw.keyMandates[0]?.aegisEnforcement ?? fw.effectiveVersion}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* SECTION 5 — CISO ROI Calculator, Sovereign Checkout & Independent Capitalization */}
        <section id="pricing" className="scroll-mt-24 border-t border-slate-800/80">
          <CisoExecutiveConversionSection
            onProceedToCheckout={handleProceedToExecutiveCheckout}
            onOpenSecurityConsole={() => onLaunchApp('overview')}
          />

          <div id="sovereign-checkout" className="scroll-mt-24">
            <LandingPaymentCheckoutSection
              onLaunchBillingRoom={() => onLaunchApp('billing')}
              prefillConfig={checkoutPrefill}
            />
          </div>

          {/* Transparent Pre-Seed Capitalization Strip */}
          <div className="max-w-7xl mx-auto px-6 pb-16">
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-2.5">
                  <AegisCoreLogo size="sm" />
                  <h3 className="text-sm font-bold text-slate-100">{t.billing.investorsHeading}</h3>
                </div>
                <span className="text-xs font-mono text-cyan-400 font-semibold tabular-nums">
                  {CAPITALIZATION_STATUS.externalInvestorsCount} External Investors ·{' '}
                  {CAPITALIZATION_STATUS.productionClientsCount} Production Clients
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
                  <div className="pt-2 flex flex-wrap items-center gap-4">
                    <button
                      type="button"
                      onClick={() => onLaunchApp('billing')}
                      className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
                    >
                      <span>Open Investor &amp; Billing Data Room</span>
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={exportExecutiveDeckPdf}
                      className="text-xs font-medium text-slate-300 hover:text-slate-100 inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Export Board Deck PDF</span>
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
          </div>
        </section>

        {/* SECTION 6 — Architecture Review & Diligence Request Form */}
        <section
          id="contact"
          className="scroll-mt-24 max-w-7xl mx-auto px-6 py-20 border-t border-slate-800/80"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-start">
            <div className="lg:col-span-5 space-y-4">
              <p className="text-xs font-medium text-cyan-400">
                Architecture Review · 90-Day Pilot · Institutional Diligence
              </p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                Schedule a Technical Briefing With Our Security Architects
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Scope a read-only 14-day telemetry rollout, validate Pre-Flight Dry-Run rules against your firewall estate, test Open-Source HSM (NetHSM / CrypTech) ML-DSA-65 provenance exports, or request sovereign cloud co-deployment documentation.
              </p>
              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => onLaunchApp('overview')}
                  className="text-sm font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <span>Skip ahead and open the live Command Console</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-7">
              {isSubmitted ? (
                <div className="p-8 rounded-xl border border-emerald-800/80 bg-emerald-950/20 space-y-4">
                  <div className="flex items-center gap-2.5 text-emerald-400 font-semibold text-base">
                    <CheckCircle2 className="w-5 h-5" />
                    <span>Architecture Briefing &amp; Diligence Request Confirmed</span>
                  </div>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    Request logged for <strong className="text-slate-100">{organization}</strong> (
                    {investorRole} · {fleetScale} · {primaryStack}). Architecture documentation has been queued for{' '}
                    <span className="font-mono text-cyan-300">{email}</span>.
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
                        <option>EU Sovereign Cloud Partner (3DS OUTSCALE / OVHcloud / Exoscale)</option>
                        <option>Academic &amp; Cyber R&amp;D Partner</option>
                        <option>Institutional Investor / Infrastructure Lender</option>
                        <option>Export Credit Agency (ECA) / Trade Bank</option>
                      </select>
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="fleet-scale" className="text-xs font-medium text-slate-300 block">
                        Deployment Scope
                      </label>
                      <select
                        id="fleet-scale"
                        value={fleetScale}
                        onChange={(e) => setFleetScale(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>500 – 5,000 Critical Endpoints / Nodes</option>
                        <option>5,000 – 15,000+ Multi-Tenant Firewall Fleet</option>
                        <option>Air-Gapped On-Premises / SecNumCloud Vault</option>
                        <option>1 GW Zero-WUE Sovereign AI Data Center</option>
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
                        <option>+15,000 Multi-Tenant Firewall Fleet &amp; Pre-Flight Dry-Run</option>
                        <option>Open-Source HSM (Nitrokey NetHSM / CrypTech) PKCS#11 v3.0 &amp; ML-DSA-65 Provenance</option>
                        <option>RBAC / ABAC / Four-Eyes PAM &amp; 13-Flow Matrix</option>
                        <option>EU Sovereign On-Premises &amp; 3DS OUTSCALE Blueprint</option>
                        <option>ANSSI 3-2-1-1-0 Atempo WORM Backup &amp; DORA Readiness</option>
                      </select>
                    </div>
                  </div>

                  {formError && <div className="text-xs text-red-400 font-medium">{formError}</div>}

                  <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                    <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-500">
                      <span>SecNumCloud 3.2 · NIST FIPS 203–205 · NIS2 &amp; DORA</span>
                      {user ? (
                        <span className="text-emerald-400">Cloud Sync Active ({user.email})</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void signInWithGoogle()}
                          className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                        >
                          Optional: Sign in with Google to sync
                        </button>
                      )}
                    </div>
                    <button
                      type="submit"
                      disabled={isSubmittingReview}
                      className="px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
                    >
                      {isSubmittingReview ? 'Submitting...' : 'Request Architecture Briefing'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          </div>
        </section>

        {/* Principal Architect Credentials & CV */}
        <PrincipalArchitectCvSection onLaunchApp={onLaunchApp} />
      </main>

      {/* Quiet Editorial Footer */}
      <footer className="border-t border-slate-800/80 bg-[#050811]">
        <div className="max-w-7xl mx-auto px-6 py-10 flex flex-col md:flex-row md:items-center justify-between gap-6 text-xs text-slate-400">
          <div className="flex items-center gap-3">
            <AegisCoreLogo size="sm" />
            <div>
              <div className="text-sm font-bold text-slate-100">AegisCore</div>
              <div>Sovereign European Cyber Defense Command Platform</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <button
              type="button"
              onClick={() => onLaunchApp('firewalls')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              Firewall Fleet &amp; Dry-Run
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('pqc_readiness')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              Open-Source HSM (NetHSM / CrypTech) &amp; PQC
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('vpn_pqc')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              OSS VPN &amp; PQC Tunnels
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('rbac_abac')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              RBAC / ABAC &amp; PAM
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('telemetry_matrix')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              13-Flow Matrix
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('architecture')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              TOGAF &amp; ArchiMate
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('anssi_backup')}
              className="hover:text-slate-100 transition-colors cursor-pointer"
            >
              ANSSI &amp; Atempo Backup
            </button>
            <button
              type="button"
              onClick={() => onLaunchApp('overview')}
              className="text-cyan-400 hover:text-cyan-300 font-semibold transition-colors cursor-pointer"
            >
              {t.nav.openConsole}
            </button>
          </div>

          <div className="flex items-center gap-3 text-slate-400">
            <span className="font-mono">© 2026 AegisCore® Systems · AegisCore XDR™</span>
          </div>
        </div>
        <TrademarkPatentFooterBar
          compact
          onOpenUsptoIpCenter={() => onLaunchApp('uspto_ip_office')}
        />
      </footer>
    </div>
  );
};
