import React, { useState, useEffect } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Shield,
  Terminal,
  Globe,
  Network,
  Cpu,
  Lock,
  Leaf,
  BookOpen,
  CreditCard,
  Building2,
  Languages,
  Menu,
  X,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import {
  REGULATORY_FRAMEWORKS,
  PQC_DATA_SECURITY_LAYERS,
  FOUR_DOMAIN_MICROSEGMENTATION,
  SUSTAINABLE_DATACENTER_METRICS,
  RegulatoryFrameworkSpec,
} from '../data/complianceAndSustainabilityData';
import {
  VISUAL_ASSETS,
  RESEARCH_PUBLICATIONS,
  CAPITALIZATION_STATUS,
  TARGET_MVP_BLUEPRINTS,
} from '../data/knowledgeAndEnterpriseData';
import { useI18n, SUPPORTED_LANGUAGES } from '../i18n/translations';
import { useFirebase } from '../context/FirebaseContext';
import { AegisCoreLogo } from './AegisCoreLogo';
import { ArchitectTechnicalBlueprints } from './ArchitectTechnicalBlueprints';

interface LandingPageProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({ onLaunchApp }) => {
  const { lang, setLang, t } = useI18n();
  const { user, signInWithGoogle, submitPartnerInquiry } = useFirebase();
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [fleetScale, setFleetScale] = useState('500 - 2,500 endpoints');
  const [primaryStack, setPrimaryStack] = useState('Enterprise IT, Datacenters & OT/ICS Hybrid');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitted, setIsSubmitted] = useState(false);
  const [persistedInquiryId, setPersistedInquiryId] = useState<string | null>(null);
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<string>('architecture');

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
      'architecture',
      'pqc-compliance',
      'sustainability',
      'research',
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
              { id: 'architecture', label: t.nav.architecture },
              { id: 'pqc-compliance', label: t.nav.pqcCompliance },
              { id: 'sustainability', label: t.nav.greenDc },
              { id: 'research', label: t.nav.research },
              { id: 'investors-billing', label: t.nav.investorsBilling },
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
              className="px-3.5 sm:px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5"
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
                { id: 'architecture', label: t.nav.architecture },
                { id: 'pqc-compliance', label: t.nav.pqcCompliance },
                { id: 'sustainability', label: t.nav.greenDc },
                { id: 'research', label: t.nav.research },
                { id: 'investors-billing', label: t.nav.investorsBilling },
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
              {t.hero.kicker}
            </p>
            <div className="flex items-center gap-1.5 text-xs font-mono">
              <Languages className="w-3.5 h-3.5 text-slate-500 mr-1" />
              {SUPPORTED_LANGUAGES.map((opt) => (
                <button
                  key={opt.code}
                  type="button"
                  onClick={() => setLang(opt.code)}
                  className={`px-2 py-0.5 rounded transition-colors ${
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
                  {t.hero.headline}
                </h1>

                <p className="text-base text-slate-300 leading-relaxed max-w-xl">
                  {t.hero.subheadline}
                </p>
              </div>

              <div className="space-y-6">
                <div className="flex flex-wrap items-center gap-5">
                  <button
                    type="button"
                    onClick={() => onLaunchApp('overview')}
                    className="px-6 py-3 text-sm font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-2"
                  >
                    <span>{t.hero.primaryCta}</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>

                  <button
                    type="button"
                    onClick={() => onLaunchApp('knowledge')}
                    className="text-sm font-medium text-slate-300 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 underline underline-offset-4 decoration-slate-700 hover:decoration-cyan-400"
                  >
                    <span>{t.hero.secondaryCta}</span>
                    <ArrowUpRight className="w-4 h-4" />
                  </button>
                </div>

                {/* Unboxed factual standards strip */}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-slate-400 pt-4 border-t border-slate-800/80 font-mono">
                  <span>NIST CSF 2.0</span>
                  <span aria-hidden="true">·</span>
                  <span>NIS2 (EU 2022/2555)</span>
                  <span aria-hidden="true">·</span>
                  <span>ANSSI SecNumCloud</span>
                  <span aria-hidden="true">·</span>
                  <span>PCI-DSS v4.0.1</span>
                  <span aria-hidden="true">·</span>
                  <span>DORA (EU 2022/2554)</span>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="relative w-full h-80 sm:h-96 lg:h-full min-h-[400px] rounded-xl overflow-hidden border border-slate-800 bg-slate-900">
                <img
                  src={VISUAL_ASSETS.mvpSocCommandCenter}
                  alt="Modern European sovereign cybersecurity operations center with global telemetry wall"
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
                      {t.hero.imageCaptionTitle}
                    </div>
                    <div className="text-slate-300 mt-0.5">
                      {t.hero.imageCaptionBody}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 4-Column Factual Standards & Live Telemetry Strip */}
          <div className="mt-14 grid grid-cols-2 lg:grid-cols-4 border-y border-slate-800 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
            <div className="py-6 lg:pr-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-100">
                FIPS 203–205
              </div>
              <div className="text-xs text-slate-400 mt-1.5">
                Standardized ML-KEM, ML-DSA &amp; SLH-DSA hybrid post-quantum data security
              </div>
            </div>

            <div className="py-6 lg:px-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-100">
                {kevSummary ? kevSummary.totalCount.toLocaleString() : 'Live'}
              </div>
              <div className="text-xs text-slate-400 mt-1.5">
                {kevSummary
                  ? `Authoritative CISA KEV CVEs synced (${kevSummary.sourceMode === 'live' ? 'Live cisa.gov feed' : `Catalog ${kevSummary.dateReleased}`})`
                  : 'Real-time CISA KEV & abuse.ch Feodo Tracker threat intelligence correlation'}
              </div>
            </div>

            <div className="py-6 lg:px-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-slate-100">
                5 Mandates
              </div>
              <div className="text-xs text-slate-400 mt-1.5">
                Continuous technical control enforcement for NIST, NIS2, ANSSI, PCI-DSS &amp; DORA
              </div>
            </div>

            <div className="py-6 lg:pl-8">
              <div className="text-2xl sm:text-3xl font-bold font-mono tabular-nums text-emerald-400">
                0.31 W/Gbps
              </div>
              <div className="text-xs text-slate-400 mt-1.5">
                Kernel-bypass eBPF XDP inspection paired with ISO/IEC 30134 PUE 1.14 datacenter targets
              </div>
            </div>
          </div>
        </section>

        {/* Section 2: 4-Domain Zero-Trust Microsegmentation (IT, Datacenters, DMZ, OT/ICS) */}
        <section id="architecture" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 mb-12">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-cyan-400">{t.sections.microsegKicker}</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                {t.sections.microsegTitle}
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Most security platforms isolate either cloud workloads or industrial field buses—leaving corporate Active Directory and datacenter East-West lateral paths exposed. AegisCore enforces deterministic segmentation across all four planes.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-4 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('architecture')}
                className="px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
              >
                <span>Open Interactive D3 System Architecture</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('topology')}
                className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <span>Inspect 4-Domain Topology</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Architectural Visual: 4-Domain Zero-Trust Isometric Cross-Section */}
          <div className="relative mb-8 rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[21/9]">
            <img
              src={VISUAL_ASSETS.fourDomainMicroseg}
              alt="Isometric four-domain zero-trust architecture linking datacenter spine, HSM vault, unidirectional optical diode, and industrial power substation"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.currentTarget as HTMLElement).style.display = 'none';
              }}
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-slate-950/20 to-transparent pointer-events-none" />
            <div className="absolute bottom-4 left-5 right-5 flex flex-wrap items-end justify-between gap-2 text-xs">
              <div className="font-semibold text-slate-100">
                Reference 4-Domain Blueprint: Datacenter Spine → FIPS 140-3 HSM Vault → Optical Diode → OT/ICS Substation
              </div>
              <span className="font-mono text-cyan-300">
                Zero East-West Implicit Trust
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {FOUR_DOMAIN_MICROSEGMENTATION.map((domain, idx) => (
              <article
                key={domain.id}
                className="p-7 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-5"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span className="font-mono text-cyan-400">
                      0{idx + 1}. {domain.id === 'OT_ICS' ? 'OT & ICS (Purdue L0–L3)' : domain.id === 'IDMZ' ? 'Industrial DMZ (L3.5)' : domain.id === 'DATACENTER' ? 'Datacenter Fabric' : 'Enterprise IT'}
                    </span>
                    <Network className="w-4 h-4 text-slate-500" />
                  </div>
                  <h3 className="text-lg font-bold text-slate-100">{domain.label}</h3>
                  <p className="text-sm text-slate-300 leading-relaxed">{domain.eastWestControl}</p>
                  <div className="text-xs font-mono text-slate-400 space-y-1 pt-1">
                    <div>
                      <span className="text-slate-500">Enforcement: </span>
                      <span className="text-slate-200">{domain.enforcementPlane}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">PQC Transport: </span>
                      <span className="text-emerald-400">{domain.pqcTunneling}</span>
                    </div>
                  </div>
                </div>

                <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                  <span>{domain.complianceTags.join(' · ')}</span>
                </div>
              </article>
            ))}
          </div>

          {/* Interactive 3-Plane PQC-ZTNA Technical Architecture Diagram & Specs directly inside #architecture */}
          <div id="blueprints" className="mt-12 space-y-6">
            <ArchitectTechnicalBlueprints
              onOpenSystemArchitecture={() => onLaunchApp('architecture')}
              onLaunchZtnaConsole={() => onLaunchApp('ztna')}
              onOpenResearchLibrary={() => onLaunchApp('knowledge')}
            />
            <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-slate-800/70">
              <p className="text-xs text-slate-400">
                Need live active-active failover simulation or nanosecond eBPF-to-SmartNIC hardware offload traces for an architecture board review?
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onLaunchApp('architecture')}
                  className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <span>Open Full D3 HA Clustering &amp; eBPF Offload Diagrams</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('billing')}
                  className="px-4 py-2 text-xs font-semibold text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <span>Open Investor Relations Pitch Deck</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* Section 3: Post-Quantum Cryptography (PQC) & 5-Framework Regulatory Compliance */}
        <section id="pqc-compliance" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-16">
          {/* PQC Data Security Architecture */}
          <div className="space-y-8">
            <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
              <div className="max-w-2xl space-y-3">
                <p className="text-xs font-medium text-cyan-400">{t.sections.pqcKicker}</p>
                <h2
                  className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                  style={{ textWrap: 'balance' }}
                >
                  {t.sections.pqcTitle}
                </h2>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Following NIST finalized PQC standards and ANSSI Phase 2 hybridization guidance, AegisCore pairs classical elliptic-curve and AES-256-GCM primitives with lattice and stateless hash-based algorithms so no single cryptographic break compromises regulated records.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onLaunchApp('lifecycle')}
                className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <span>Open PQC &amp; Lifecycle Console</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
              {PQC_DATA_SECURITY_LAYERS.map((layer) => (
                <div
                  key={layer.id}
                  className="p-5 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-emerald-400 font-semibold">{layer.nistStandard}</span>
                      <Lock className="w-3.5 h-3.5 text-slate-500" />
                    </div>
                    <h3 className="text-sm font-bold text-slate-100">{layer.domain}</h3>
                    <div className="text-xs font-mono text-cyan-300">{layer.algorithmSuite}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{layer.threatMitigated}</p>
                  </div>
                  <div className="pt-3 border-t border-slate-800 text-[11px] font-mono text-slate-400">
                    <div>Hybrid: {layer.hybridClassicalPair}</div>
                    <div className="text-slate-500 mt-0.5">{layer.keyRotationPolicy}</div>
                  </div>
                </div>
              ))}
            </div>

            {/* Visual Proof Strip: Sovereign HSM Custody & Orbital / Subsea Telemetry */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5 pt-2">
              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[16/9]">
                <img
                  src={VISUAL_ASSETS.pqcHsmHardware}
                  alt="Sovereign FIPS 140-3 Level 3 Hardware Security Module vault running hybrid ML-KEM and ML-DSA keys"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-4 right-4 text-xs">
                  <div className="font-semibold text-slate-100">Sovereign FIPS 140-3 HSM Root of Trust</div>
                  <div className="text-slate-300 mt-0.5">Hardware-backed ML-KEM-1024 envelope encryption &amp; SLH-DSA-256f audit seals.</div>
                </div>
              </div>

              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[16/9]">
                <img
                  src={VISUAL_ASSETS.leoGroundStation}
                  alt="European LEO satellite ground station radomes and parabolic telemetry antennas at blue-hour dusk"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-4 right-4 text-xs">
                  <div className="font-semibold text-slate-100">Orbital LEO/MEO &amp; Subsea Fiber Resilience</div>
                  <div className="text-slate-300 mt-0.5">Correlates RF jamming, inter-satellite SNR drops, and seismic cable degradation with XDR packet loss.</div>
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

        {/* Section 4: Sustainable Datacenter Engineering (ISO/IEC 30134 & EU EED 2023/1791) */}
        <section id="sustainability" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 mb-10">
            <div className="max-w-2xl space-y-3">
              <p className="text-xs font-medium text-emerald-400">{t.sections.greenDcKicker}</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                {t.sections.greenDcTitle}
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Conventional DPI firewalls waste megawatts inspecting malicious floods in userspace and force 4-year hardware refresh cycles. AegisCore combines eBPF XDP kernel-bypass filtering, carbon-aware SOC batch scheduling, and hardened LTS OS lifecycles for sustainable sovereign datacenters.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onLaunchApp('green_dc')}
              className="text-xs font-semibold text-emerald-400 hover:text-emerald-300 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Leaf className="w-3.5 h-3.5" />
              <span>Open D3 Green Data Center Dashboard</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Liquid-Cooled Sustainable Datacenter Showcase */}
          <div className="relative mb-8 rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[21/9]">
            <img
              src={VISUAL_ASSETS.greenDatacenterHall}
              alt="Direct-to-chip liquid-cooled sovereign European datacenter server hall"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.currentTarget as HTMLElement).style.display = 'none';
              }}
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/20 to-transparent pointer-events-none" />
            <div className="absolute bottom-4 left-5 right-5 flex flex-wrap items-end justify-between gap-2 text-xs">
              <div className="font-semibold text-slate-100">
                ISO/IEC 30134 Sustainable Datacenter Architecture · 45°C Direct-to-Chip Cooling &amp; Heat Reuse
              </div>
              <span className="font-mono text-emerald-400">
                Target Fleet PUE 1.14 · EU EED 2023/1791 Ready
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
            {SUSTAINABLE_DATACENTER_METRICS.map((metric) => (
              <div
                key={metric.id}
                className="p-5 rounded-xl border border-slate-800 bg-slate-900/40 flex flex-col justify-between space-y-3"
              >
                <div className="space-y-1.5">
                  <div className="text-[10px] font-mono text-slate-500">{metric.standardRef}</div>
                  <h3 className="text-xs font-bold text-slate-100">{metric.kpi}</h3>
                  <div className="text-xl font-bold font-mono tabular-nums text-emerald-400 pt-1">
                    {metric.aegisTarget}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">
                    vs {metric.industryAverage}
                  </div>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{metric.engineeringMechanism}</p>
                <div className="pt-3 border-t border-slate-800 text-[11px] font-mono text-cyan-300">
                  {metric.carbonImpact}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Section 5: Dedicated Kernel EDR & Live Forensics Deep-Dive */}
        <section id="edr-engine" className="max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
            <div className="lg:col-span-5 space-y-4">
              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[4/3]">
                <img
                  src={VISUAL_ASSETS.kernelSiliconNic}
                  alt="Bare enterprise server microprocessor silicon die next to a 100GbE dual-port fiber NIC"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-transparent to-transparent pointer-events-none" />
                <div className="absolute bottom-3 left-4 right-4 text-[11px] font-mono text-slate-200">
                  Kernel-Space eBPF XDP &amp; 100GbE Hardware Offload
                </div>
              </div>
              <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-900 aspect-[16/10]">
                <img
                  src={VISUAL_ASSETS.otSubstationRack}
                  alt="Ruggedized industrial DIN-rail firewall rack inside a European high-voltage substation control room"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/85 via-transparent to-transparent pointer-events-none" />
                <div className="absolute bottom-3 left-4 right-4 text-[11px] font-mono text-slate-200">
                  OT/ICS Substation DIN-Rail Isolation &amp; Optical Fiber Patching
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 space-y-8">
              <div className="space-y-3">
                <p className="text-xs font-medium text-cyan-400">{t.sections.edrKicker}</p>
                <h2
                  className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                  style={{ textWrap: 'balance' }}
                >
                  {t.sections.edrTitle}
                </h2>
                <p className="text-sm text-slate-300 leading-relaxed">
                  Sensors hook directly into Linux eBPF LSM, OpenBSD Capsicum, FreeBSD Audit(4), and Windows Sysmon to terminate fileless payloads, dump volatile RAM, and push sandbox-verified firewall blocks automatically.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-6 pt-2">
                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Process Lineage &amp; YARA Memory Hunting</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Inspect parent-child execution trees, detect anonymous <code className="font-mono text-slate-300">memfd_create</code> injections, sweep fleet memory with YARA rules, and isolate compromised hosts into VLAN 999.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">24-Month EoS Aging &amp; Automated Patch Alerts</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Track hardware End-of-Support horizons via D3 aging distributions, cross-check firmware against live CISA KEV CVEs, and dispatch ML-DSA-65 signed update alerts to enterprise admins.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Pre-Flight Firewall Rule Sandbox</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Validate OpenBSD PF, FreeBSD IPFW, Linux nftables, Palo Alto PAN-OS, and FortiGate changes in a virtual twin before rollout—eliminating unplanned outages on regulated networks.
                  </p>
                </div>

                <div className="space-y-1.5 border-t border-slate-800 pt-4">
                  <h3 className="text-sm font-semibold text-slate-100">Global Subsea Fiber &amp; LEO Satellite CTI</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Correlate regional XDR packet loss with transoceanic cable seismic risk, LEO/MEO constellation SNR degradation, and RF jamming zones across 3D globe and Google Maps views.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={() => onLaunchApp('edr')}
                  className="px-5 py-2.5 text-xs font-semibold text-slate-100 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2"
                >
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Open EDR Workbench</span>
                </button>
                <button
                  type="button"
                  onClick={() => onLaunchApp('cti_maps')}
                  className="px-5 py-2.5 text-xs font-semibold text-slate-300 hover:text-slate-100 bg-slate-950 hover:bg-slate-900 border border-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 inline-flex items-center gap-2"
                >
                  <Globe className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Inspect 3D Subsea &amp; Orbital CTI</span>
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
                We do not fabricate logos or imaginary deployments. Explore our live working MVP, test the server-authoritative SEPA Instant / SWIFT / PCI-DSS SAQ-A licensing simulator, and review our target 90-day pilot profiles for founding design partners.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onLaunchApp('billing')}
              className="px-4 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <CreditCard className="w-3.5 h-3.5" />
              <span>Open MVP Licensing &amp; Pitch Room</span>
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

        {/* Section 6: Technical Architecture Review Form */}
        <section id="contact" className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-start">
            <div className="lg:col-span-5 space-y-4">
              <p className="text-xs font-medium text-cyan-400">{t.sections.contactKicker}</p>
              <h2
                className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
                style={{ textWrap: 'balance' }}
              >
                {t.sections.contactTitle}
              </h2>
              <p className="text-sm text-slate-400 leading-relaxed">
                Our principal security architects work directly with CISO, SOC, and datacenter engineering teams to validate FIPS 203/204/205 migration, NIS2/DORA/ANSSI/PCI-DSS audit readiness, and ISO/IEC 30134 energy baselines.
              </p>
              <div className="pt-3">
                <button
                  type="button"
                  onClick={() => onLaunchApp('overview')}
                  className="text-sm font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <span>Skip ahead and launch the interactive SOC console</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-7">
              {isSubmitted ? (
                <div className="p-8 rounded-xl border border-emerald-800/80 bg-emerald-950/20 space-y-4">
                  <div className="flex items-center gap-2.5 text-emerald-400 font-semibold text-base">
                    <CheckCircle2 className="w-5 h-5" />
                    <span>Architecture Review Request Confirmed</span>
                  </div>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    We received the technical brief for <strong className="text-slate-100">{organization}</strong> ({fleetScale} · {primaryStack}). Engineering documentation has been queued for <span className="font-mono text-cyan-300">{email}</span>.
                  </p>
                  {persistedInquiryId ? (
                    <div className="text-xs font-mono text-emerald-300">
                      Persisted to Firestore Data Room · Record ID: <strong>{persistedInquiryId}</strong>
                    </div>
                  ) : (
                    <div className="text-xs font-mono text-slate-400">
                      Local preview confirmation — sign in with Google in the SOC Console to sync inquiries cross-device.
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-3 pt-2">
                    <button
                      type="button"
                      onClick={() => onLaunchApp('ztna')}
                      className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap"
                    >
                      Open PQC-ZTNA &amp; Compliance Console
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setIsSubmitted(false);
                        setPersistedInquiryId(null);
                        setEmail('');
                        setOrganization('');
                      }}
                      className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-slate-100"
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
                        Organization
                      </label>
                      <input
                        id="org-name"
                        type="text"
                        value={organization}
                        onChange={(e) => setOrganization(e.target.value)}
                        placeholder="European Financial Clearing SA"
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
                        placeholder="ciso@organization.eu"
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <label htmlFor="fleet-scale" className="text-xs font-medium text-slate-300 block">
                        Managed Endpoint, Datacenter &amp; Firewall Scale
                      </label>
                      <select
                        id="fleet-scale"
                        value={fleetScale}
                        onChange={(e) => setFleetScale(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>Under 500 endpoints</option>
                        <option>500 - 2,500 endpoints</option>
                        <option>2,500 - 15,000 endpoints</option>
                        <option>15,000+ global multi-tenant fleet</option>
                      </select>
                    </div>

                    <div className="space-y-1.5">
                      <label htmlFor="primary-stack" className="text-xs font-medium text-slate-300 block">
                        Primary Infrastructure Domain
                      </label>
                      <select
                        id="primary-stack"
                        value={primaryStack}
                        onChange={(e) => setPrimaryStack(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        <option>Enterprise IT, Datacenters &amp; OT/ICS Hybrid</option>
                        <option>Sovereign Datacenters &amp; PCI-DSS CDE (eBPF/K8s)</option>
                        <option>Financial Services (DORA / NIS2 / PQC Hybrid)</option>
                        <option>Industrial OT/ICS &amp; Critical Energy SCADA</option>
                      </select>
                    </div>
                  </div>

                  {formError && (
                    <div className="text-xs text-red-400 font-medium">{formError}</div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                    <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-500">
                      <span>NIST · NIS2 · ANSSI · PCI-DSS v4.0.1 · DORA</span>
                      {user ? (
                        <span className="text-emerald-400">Cloud Sync Active ({user.email})</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void signInWithGoogle()}
                          className="text-cyan-400 hover:text-cyan-300 underline"
                        >
                          Optional: Sign in with Google to save to Cloud
                        </button>
                      )}
                    </div>
                    <button
                      type="submit"
                      disabled={isSubmittingReview}
                      className="px-5 py-2.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                    >
                      {isSubmittingReview ? 'Saving Brief...' : 'Request Architecture Review'}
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
              <div>Pre-Seed Sovereign EDR/XDR, Post-Quantum Security &amp; 4-Domain Microsegmentation MVP</div>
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
