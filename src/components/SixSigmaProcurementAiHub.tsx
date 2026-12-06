import React, { useState, useMemo } from 'react';
import {
  Gauge,
  Briefcase,
  Target,
  Sparkles,
  Plus,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Loader2,
  ArrowRight,
  Download,
  FileText,
  Sliders,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { FounderCvQaPanel } from './FounderCvQaPanel';

interface SixSigmaProcurementAiHubProps {
  onNavigateTab?: (tab: AppNavTab) => void;
}

type HubTab = 'six_sigma' | 'procurement' | 'acquisition' | 'ai_advisor';

interface FmeaRow {
  id: string;
  processStep: string;
  failureMode: string;
  effect: string;
  severity: number;
  occurrence: number;
  detection: number;
  pokaYokeControl: string;
  owner: string;
}

interface DmaicProject {
  id: string;
  name: string;
  phase: 'DEFINE' | 'MEASURE' | 'ANALYZE' | 'IMPROVE' | 'CONTROL';
  baselineSigma: number;
  targetSigma: number;
  ctq: string;
  annualImpactEur: number;
  statusNote: string;
}

interface TenderChecklistItem {
  id: string;
  document: string;
  authority: string;
  mandatoryFor: string;
  ready: boolean;
}

interface AcquisitionDeal {
  id: string;
  account: string;
  sector: string;
  country: string;
  channel: string;
  stage: 'IDENTIFIED' | 'DISCOVERY' | 'CLEARANCE_CHECK' | 'RFP_SUBMITTED' | 'PILOT_POC' | 'WON';
  valueEur: number;
  probabilityPct: number;
  clearanceRequired: string;
  nextAction: string;
}

interface AiDmaicResult {
  projectTitle: string;
  charterSummary: string;
  ctqMetrics: { metric: string; baseline: string; targetSpec: string; measurementSystem: string }[];
  ishikawa6M: { category: string; rootCause: string; verificationTest: string }[];
  fmeaItems: {
    failureMode: string;
    effect: string;
    severity: number;
    occurrence: number;
    detection: number;
    mitigationPokaYoke: string;
  }[];
  spcControlPlan: string[];
  estimatedAnnualSavingsEur: string;
  model: string;
  generatedAtUtc: string;
}

interface AiProcurementResult {
  documentTitle: string;
  executiveAngle: string;
  goNoGoVerdict: string;
  bidReadinessScore: number;
  complianceAndValueMatrix: {
    requirementArea: string;
    aegisResponse: string;
    proofOrStandard: string;
  }[];
  outreachOrProposalDraft: string;
  meddpiccDiscoveryQuestions: string[];
  legalAndProcurementRedFlags: string[];
  recommendedNextSteps: string[];
  mode: string;
  model: string;
  generatedAtUtc: string;
}

interface AiExecutiveResult {
  title: string;
  executiveSummary: string;
  structuredSections: { heading: string; content: string }[];
  measurableKpis: string[];
  riskControls: string[];
  deliverableType: string;
  model: string;
  generatedAtUtc: string;
}

// Rational approximation for inverse standard normal CDF (Beasley-Springer-Moro)
function inverseNormalCdf(p: number): number {
  const clamped = Math.min(Math.max(p, 1e-12), 1 - 1e-12);
  const a1 = -39.69683028665376;
  const a2 = 220.9460984245205;
  const a3 = -275.9285104469687;
  const a4 = 138.357751867269;
  const a5 = -30.66479806614716;
  const a6 = 2.506628277459239;
  const b1 = -54.47609879822406;
  const b2 = 161.5858368580409;
  const b3 = -155.6989798598866;
  const b4 = 66.80131188771972;
  const b5 = -13.28068155288572;
  const c1 = -0.007784894002430293;
  const c2 = -0.3223964580411365;
  const c3 = -2.400758277161838;
  const c4 = -2.549732539343734;
  const c5 = 4.374664141464968;
  const c6 = 2.938163982698783;
  const d1 = 0.007784695709041462;
  const d2 = 0.3224671290700398;
  const d3 = 2.445134137142996;
  const d4 = 3.754408661907416;
  const pLow = 0.02425;
  const pHigh = 1 - pLow;

  if (clamped < pLow) {
    const q = Math.sqrt(-2 * Math.log(clamped));
    return (((((c1 * q + c2) * q + c3) * q + c4) * q + c5) * q + c6) /
      ((((d1 * q + d2) * q + d3) * q + d4) * q + 1);
  }
  if (clamped <= pHigh) {
    const q = clamped - 0.5;
    const r = q * q;
    return ((((((a1 * r + a2) * r + a3) * r + a4) * r + a5) * r + a6) * q) /
      (((((b1 * r + b2) * r + b3) * r + b4) * r + b5) * r + 1);
  }
  const q = Math.sqrt(-2 * Math.log(1 - clamped));
  return -(((((c1 * q + c2) * q + c3) * q + c4) * q + c5) * q + c6) /
    ((((d1 * q + d2) * q + d3) * q + d4) * q + 1);
}

const INITIAL_DMAIC_PROJECTS: DmaicProject[] = [
  {
    id: 'BB-01',
    name: 'SOC Tier-1 False Positive Alert Reduction',
    phase: 'IMPROVE',
    baselineSigma: 3.15,
    targetSigma: 4.6,
    ctq: 'False positive rate < 1.2% across OpenBSD PF, eBPF & PAN-OS correlation',
    annualImpactEur: 145000,
    statusNote: 'Unsupervised Isolation Forest + SOAR deduplication cut alert noise by 68%.',
  },
  {
    id: 'BB-02',
    name: 'ML-KEM-768 Transatlantic Re-Key Zero-Packet-Loss Control',
    phase: 'CONTROL',
    baselineSigma: 3.85,
    targetSigma: 5.2,
    ctq: 'Sub-180ms ephemeral handshake failover with zero dropped SWIFT/OT frames',
    annualImpactEur: 220000,
    statusNote: 'SPC I-MR chart active on GCF/SCF failover link; Cpk measured at 1.64.',
  },
  {
    id: 'BB-03',
    name: 'Firewall Policy Drift & Pre-Flight Sandbox Defect Elimination',
    phase: 'ANALYZE',
    baselineSigma: 3.4,
    targetSigma: 4.8,
    ctq: '0 unplanned production rule outages per 1,000 policy deployments',
    annualImpactEur: 180000,
    statusNote: 'Pareto analysis shows 74% of outages stem from manual CLI syntax edits.',
  },
  {
    id: 'BB-04',
    name: 'Public Tender (BOAMP/TED) Proposal Cycle-Time Compression',
    phase: 'MEASURE',
    baselineSigma: 2.9,
    targetSigma: 4.2,
    ctq: 'Complete DUME/DC1/DC2 + technical memoir in < 72h with zero administrative rejects',
    annualImpactEur: 310000,
    statusNote: 'AI RFP drafting + pre-verified administrative vault reduces prep hours by 60%.',
  },
];

const INITIAL_FMEA: FmeaRow[] = [
  {
    id: 'FMEA-01',
    processStep: 'Multi-OS Firewall Rollout',
    failureMode: 'Unvalidated pf.conf / nftables rule drops management plane',
    effect: 'Loss of remote SOC control & DORA availability SLA breach',
    severity: 9,
    occurrence: 4,
    detection: 3,
    pokaYokeControl: 'Mandatory Virtual Sandbox syntax twin + automatic 60s dead-man rollback',
    owner: 'Perimeter Engineering',
  },
  {
    id: 'FMEA-02',
    processStep: 'Public Tender Submission (BOAMP / TED)',
    failureMode: 'Expired URSSAF/DGFiP attestation or unsigned DUME XML',
    effect: 'Automatic administrative disqualification before technical scoring',
    severity: 8,
    occurrence: 5,
    detection: 4,
    pokaYokeControl: 'Automated 30-day renewal gate in Tender Readiness Vault before upload',
    owner: 'Procurement Lead',
  },
  {
    id: 'FMEA-03',
    processStep: 'OT/ICS Optical Diode Transfer',
    failureMode: 'Unsigned firmware binary bypasses CDR sanitization',
    effect: 'Compromised PLC / SCADA or maritime ECDIS controller',
    severity: 10,
    occurrence: 2,
    detection: 3,
    pokaYokeControl: 'Dual-signature ML-DSA-65 verification + ClamAV/YARA hard block',
    owner: 'OT/ICS Architect',
  },
  {
    id: 'FMEA-04',
    processStep: 'Classified Defence Onboarding',
    failureMode: 'Client emails restricted architecture specs prior to RFV/HPM confirmation',
    effect: 'Penal exposure under Art. 413-9 CP & immediate contract termination',
    severity: 10,
    occurrence: 4,
    detection: 5,
    pokaYokeControl: 'Unclassified intake gate + mandatory Security Officer RFV sign-off',
    owner: 'Officier de Sécurité',
  },
];

const PROCUREMENT_CHANNELS = [
  {
    name: 'BOAMP & PLACE (France)',
    scope: 'French Ministries, OIV, Regional Authorities, Public Hospitals',
    threshold: 'MAPA < €221k · Formal Tender ≥ €221k HT',
    billingRail: 'Chorus Pro (Factur-X EN 16931 / Mandat Administratif)',
    portal: 'boamp.fr / marches-publics.gouv.fr',
  },
  {
    name: 'TED — Tenders Electronic Daily (EU)',
    scope: 'European Institutions (CJEU, ECB, Commission, ENISA) & 27 Member States',
    threshold: 'Services ≥ €143k (Central Gov) / €221k (Local) / €443k (Utilities/Defence)',
    billingRail: 'PEPPOL BIS 3.0 / SEPA SCT Inst',
    portal: 'ted.europa.eu',
  },
  {
    name: 'UGAP / CAIH / RESAH (France Central Purchasing)',
    scope: 'Pre-qualified French public-sector software, SOC & cyber consulting catalogs',
    threshold: 'Framework lot qualification or Tier-1 prime subcontracting',
    billingRail: 'Chorus Pro / SEPA Direct',
    portal: 'ugap.fr / caih-sante.org',
  },
  {
    name: 'NATO NSPA & NCI Agency (eProcurement)',
    scope: 'Allied Defence C4ISR, PQC, SATCOM & Zero-Trust infrastructure',
    threshold: 'Requires national Declaration of Eligibility (France DGA/MinArm) + FSC',
    billingRail: 'EUR/USD SWIFT Wire / Institutional PO',
    portal: 'eportal.nspa.nato.int',
  },
  {
    name: 'European Defence Fund (EDF) & BPIFrance / France 2030',
    scope: 'Non-dilutive R&D co-funding for sovereign PQC, OT/ICS & cyber-resilience consortia',
    threshold: 'Consortium grants €1M–€15M (SME bonus up to +20% funding rate)',
    billingRail: 'Milestone Grant Tranches (SEPA)',
    portal: 'ec.europa.eu/info/funding-tenders',
  },
  {
    name: 'Enterprise Vendor Portals (SAP Ariba, Coupa, Jaggaer)',
    scope: 'CAC40 / DAX / FTSE Banks, Aerospace, Energy & Maritime Primes',
    threshold: 'Vendor Onboarding + ISO 27001/SOC2 Questionnaire + RC Pro €5M+',
    billingRail: 'SEPA B2B / SWIFT / Cession Dailly',
    portal: 'Enterprise Procurement Direct',
  },
];

const INITIAL_TENDER_CHECKLIST: TenderChecklistItem[] = [
  { id: 'doc-1', document: 'Extrait Kbis (< 3 months) & Certified SAS/SASU Statutes', authority: 'Infogreffe / RCS', mandatoryFor: 'BOAMP, TED, Ariba', ready: true },
  { id: 'doc-2', document: 'Attestation de Vigilance URSSAF (Social Compliance)', authority: 'URSSAF', mandatoryFor: 'All FR Public & Tier-1 Private', ready: true },
  { id: 'doc-3', document: 'Attestation de Régularité Fiscale (IS / TVA)', authority: 'DGFiP (impots.gouv.fr)', mandatoryFor: 'All FR Public Tenders', ready: true },
  { id: 'doc-4', document: 'DUME / ESPD XML + DC1 & DC2 Candidate Declarations', authority: 'EU / DAJ Bercy', mandatoryFor: 'BOAMP & TED EU', ready: false },
  { id: 'doc-5', document: 'Attestation RC Pro & RC Cyber (€2M–€10M Policy)', authority: 'Licensed EU Insurer', mandatoryFor: 'Enterprise, Banks, Defence', ready: false },
  { id: 'doc-6', document: 'Chorus Pro Account + Factur-X EN 16931 / PEPPOL ID', authority: 'AIFE / DGFiP', mandatoryFor: 'All B2G Invoicing', ready: false },
  { id: 'doc-7', document: 'Founder & Key Personnel CVs (ANSSI 2025, OpenBSD, CISSP, ISO 27001, Nozomi OT/ICS)', authority: 'Technical Memoir', mandatoryFor: 'Technical Scoring (60–70% weight)', ready: true },
  { id: 'doc-8', document: 'Facility Security Clearance (HPM / FSC) or Prime Sponsorship', authority: 'DRSD / DGSI / DGA', mandatoryFor: 'Classified Defence / NATO NSPA', ready: false },
];

const INITIAL_DEALS: AcquisitionDeal[] = [
  {
    id: 'ACQ-01',
    account: 'Target Tier-1 EU Clearing Bank (DORA Pilot)',
    sector: 'Banking & SWIFT (DORA)',
    country: 'FR / LU',
    channel: 'Direct CISO + SAP Ariba',
    stage: 'DISCOVERY',
    valueEur: 185000,
    probabilityPct: 35,
    clearanceRequired: 'Unclassified · NDA + DORA ICT Audit',
    nextAction: 'Send 90-day PQC-ZTNA & DORA TLPT Statement of Work',
  },
  {
    id: 'ACQ-02',
    account: 'Target European Maritime Fleet & Port Operator',
    sector: 'Maritime / SATCOM (IMO / NIS2)',
    country: 'FR / NL',
    channel: 'TED EU / Direct COO',
    stage: 'IDENTIFIED',
    valueEur: 140000,
    probabilityPct: 20,
    clearanceRequired: 'Unclassified · IMO MSC-FAL.1',
    nextAction: 'Deliver AIS/SATCOM Spoofing & OT Diode briefing',
  },
  {
    id: 'ACQ-03',
    account: 'Target Defence & Aerospace Tier-1 Subcontracting Lot',
    sector: 'Aerospace & Defence (LPM)',
    country: 'FR / BE',
    channel: 'BOAMP / Prime Consortium',
    stage: 'CLEARANCE_CHECK',
    valueEur: 260000,
    probabilityPct: 40,
    clearanceRequired: 'IGI 1300 Secret · Sponsor RFV Required',
    nextAction: 'Complete Sponsor-to-Sponsor RFV & Security Officer verification',
  },
  {
    id: 'ACQ-04',
    account: 'Target Regional Energy & Industrial OT/ICS Grid',
    sector: 'Energy / OT-ICS (ISA 62443)',
    country: 'DE / FR',
    channel: 'TED Utilities Tender',
    stage: 'RFP_SUBMITTED',
    valueEur: 210000,
    probabilityPct: 55,
    clearanceRequired: 'OIV / KRITIS Vetting',
    nextAction: 'Prepare technical defense oral & live virtual sandbox demo',
  },
];

const PLATFORM_AI_INVENTORY: {
  name: string;
  location: string;
  tab?: AppNavTab;
  capability: string;
}[] = [
  {
    name: '1. Predictive Behavioral & Kill-Chain AI',
    location: 'Predictive AI Console',
    tab: 'predictive',
    capability: 'Correlates multi-OS logs & anomalies into MITRE ATT&CK stages with projected exfiltration windows.',
  },
  {
    name: '2. Autonomous SOAR Playbook & Shift-Handover AI',
    location: 'AI SOAR Playbooks',
    tab: 'soar',
    capability: 'Generates custom multi-platform containment playbooks and multilingual CISO/SOC shift handovers.',
  },
  {
    name: '3. Multi-OS Firewall Rule Synthesizer',
    location: 'Top Bar Utility',
    tab: 'firewalls',
    capability: 'Translates natural-language security intent into OpenBSD PF, FreeBSD IPFW, Linux nftables & PAN-OS syntax.',
  },
  {
    name: '4. Dark Web & Credential Leak Search AI',
    location: 'Dark Web Threat Intel',
    tab: 'dark_web_intel',
    capability: 'Uses live Google Search grounding to identify exposed enterprise infrastructure, CVEs, and stealer mentions.',
  },
  {
    name: '5. Unsupervised ML Anomaly Trainer',
    location: 'Model Training',
    tab: 'training',
    capability: 'Isolation Forest, GMM, and DBSCAN zero-day baseline training with configurable sigma ceilings.',
  },
  {
    name: '6. Six Sigma Black Belt DMAIC Co-Pilot (New)',
    location: 'This Hub · Tab 1',
    capability: 'Synthesizes DMAIC charters, CTQ trees, Ishikawa 6M root causes, FMEA RPN tables, and SPC control plans.',
  },
  {
    name: '7. RFP / Tender & Acquisition Co-Pilot (New)',
    location: 'This Hub · Tabs 2–3',
    capability: 'Drafts BOAMP/TED technical responses, CISO outreach in 4 languages, MEDDPICC questions, and Go/No-Go risk audits.',
  },
  {
    name: '8. Executive Strategy & SOW Advisor (New)',
    location: 'This Hub · Tab 4',
    capability: 'Produces board-ready 90-day pilot SOWs, CFO ROI justifications, pricing rationales, and regulatory briefs.',
  },
];

export const SixSigmaProcurementAiHub: React.FC<SixSigmaProcurementAiHubProps> = ({
  onNavigateTab,
}) => {
  const [activeTab, setActiveTab] = useState<HubTab>('six_sigma');

  // --- Tab 1: Six Sigma Black Belt State ---
  const [units, setUnits] = useState<number>(12500);
  const [opportunitiesPerUnit, setOpportunitiesPerUnit] = useState<number>(4);
  const [defects, setDefects] = useState<number>(38);
  const [usl, setUsl] = useState<number>(250); // ms containment or re-key ceiling
  const [lsl, setLsl] = useState<number>(0);
  const [processMean, setProcessMean] = useState<number>(112);
  const [processStdDev, setProcessStdDev] = useState<number>(24);
  const [fmeaRows, setFmeaRows] = useState<FmeaRow[]>(INITIAL_FMEA);

  // AI DMAIC Co-Pilot state
  const [dmaicDomain, setDmaicDomain] = useState('SOC Alert Triage & Multi-OS Firewall Change Management');
  const [dmaicProblem, setDmaicProblem] = useState(
    'High false-positive escalation rate and occasional manual firewall rule syntax regressions during DORA emergency containment windows.'
  );
  const [dmaicTargetSigma, setDmaicTargetSigma] = useState('4.8');
  const [dmaicLang, setDmaicLang] = useState<'en' | 'fr' | 'de' | 'es'>('en');
  const [dmaicLoading, setDmaicLoading] = useState(false);
  const [dmaicError, setDmaicError] = useState<string | null>(null);
  const [dmaicResult, setDmaicResult] = useState<AiDmaicResult | null>(null);

  // --- Tab 2: Procurement & Tenders State ---
  const [checklist, setChecklist] = useState<TenderChecklistItem[]>(INITIAL_TENDER_CHECKLIST);
  const [rfpMode, setRfpMode] = useState<'RFP_RESPONSE' | 'BID_GO_NOGO' | 'CLIENT_OUTREACH'>('RFP_RESPONSE');
  const [rfpAccount, setRfpAccount] = useState('European Financial Clearing Infrastructure — DORA & PQC Lot 2');
  const [rfpSector, setRfpSector] = useState('Banking & Financial Clearing (DORA / SWIFT / SEPA)');
  const [rfpChannel, setRfpChannel] = useState('EU TED / BOAMP Public Tender');
  const [rfpLang, setRfpLang] = useState<'en' | 'fr' | 'de' | 'es'>('fr');
  const [rfpBrief, setRfpBrief] = useState(
    'Lot 2 seeks sovereign zero-trust microsegmentation across datacenter and SWIFT zones, hybrid NIST FIPS 203/204 PQC key rotation, and Red/Purple Team TLPT audit evidence with zero service downtime.'
  );
  const [rfpLoading, setRfpLoading] = useState(false);
  const [rfpError, setRfpError] = useState<string | null>(null);
  const [rfpResult, setRfpResult] = useState<AiProcurementResult | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // --- Tab 3: Client Acquisition CRM State ---
  const [deals, setDeals] = useState<AcquisitionDeal[]>(INITIAL_DEALS);
  const [newAccount, setNewAccount] = useState('');
  const [newSector, setNewSector] = useState('Banking & SWIFT (DORA)');
  const [newCountry, setNewCountry] = useState('FR');
  const [newChannel, setNewChannel] = useState('Direct CISO / Ariba');
  const [newValue, setNewValue] = useState('150000');
  const [newClearance, setNewClearance] = useState('Unclassified · NDA');

  // --- Tab 4: AI Executive Advisor State ---
  const [advisorType, setAdvisorType] = useState('90-Day Design Partner Pilot Statement of Work (SOW)');
  const [advisorLang, setAdvisorLang] = useState<'en' | 'fr' | 'de' | 'es'>('en');
  const [advisorPrompt, setAdvisorPrompt] = useState(
    'Draft a structured 90-day pilot SOW with milestone-based payment terms (30% kickoff, 40% sandbox/PQC validation, 30% DORA executive sign-off) for a European bank requiring zero SWIFT disruption.'
  );
  const [advisorLoading, setAdvisorLoading] = useState(false);
  const [advisorError, setAdvisorError] = useState<string | null>(null);
  const [advisorResult, setAdvisorResult] = useState<AiExecutiveResult | null>(null);

  // Live Six Sigma Math
  const sigmaMetrics = useMemo(() => {
    const safeUnits = Math.max(1, units);
    const safeOpps = Math.max(1, opportunitiesPerUnit);
    const totalOpportunities = safeUnits * safeOpps;
    const safeDefects = Math.max(0, Math.min(defects, totalOpportunities));
    const dpo = safeDefects / totalOpportunities;
    const dpmo = dpo * 1_000_000;
    const yieldPct = (1 - dpo) * 100;
    const zLongTerm = safeDefects === 0 ? 4.5 : inverseNormalCdf(1 - dpo);
    const sigmaLevel = Math.max(0, Math.min(6.0, zLongTerm + 1.5));

    const safeStd = Math.max(0.001, processStdDev);
    const cp = (usl - lsl) / (6 * safeStd);
    const cpu = (usl - processMean) / (3 * safeStd);
    const cpl = (processMean - lsl) / (3 * safeStd);
    const cpk = Math.min(cpu, cpl);
    const ucl = processMean + 3 * safeStd;
    const lcl = Math.max(0, processMean - 3 * safeStd);

    return {
      totalOpportunities,
      dpmo,
      yieldPct,
      sigmaLevel,
      cp,
      cpk,
      ucl,
      lcl,
    };
  }, [units, opportunitiesPerUnit, defects, usl, lsl, processMean, processStdDev]);

  const sortedFmea = useMemo(
    () =>
      [...fmeaRows].sort(
        (a, b) => b.severity * b.occurrence * b.detection - a.severity * a.occurrence * a.detection
      ),
    [fmeaRows]
  );

  const checklistReadinessPct = useMemo(() => {
    const done = checklist.filter((c) => c.ready).length;
    return Math.round((done / checklist.length) * 100);
  }, [checklist]);

  const pipelineTotals = useMemo(() => {
    const gross = deals.reduce((acc, d) => acc + d.valueEur, 0);
    const weighted = deals.reduce((acc, d) => acc + d.valueEur * (d.probabilityPct / 100), 0);
    return { gross, weighted };
  }, [deals]);

  const handleCopyText = (id: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleRunAiDmaic = async (e: React.FormEvent) => {
    e.preventDefault();
    setDmaicLoading(true);
    setDmaicError(null);
    try {
      const res = await fetch('/api/gemini/six-sigma-dmaic', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          processDomain: dmaicDomain,
          problemStatement: dmaicProblem,
          currentDpmo: Math.round(sigmaMetrics.dpmo),
          targetSigma: Number(dmaicTargetSigma) || 4.8,
          language: dmaicLang,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Request failed (${res.status})`);
      }
      setDmaicResult(data);
    } catch (err) {
      setDmaicError(err instanceof Error ? err.message : 'Unable to run Six Sigma AI Co-Pilot.');
    } finally {
      setDmaicLoading(false);
    }
  };

  const handleRunProcurementAi = async (
    overrideMode?: 'RFP_RESPONSE' | 'BID_GO_NOGO' | 'CLIENT_OUTREACH',
    overrideAccount?: string,
    overrideSector?: string,
    overrideChannel?: string,
    overrideBrief?: string
  ) => {
    const modeToUse = overrideMode || rfpMode;
    setRfpLoading(true);
    setRfpError(null);
    try {
      const res = await fetch('/api/gemini/procurement-copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: modeToUse,
          targetAccount: overrideAccount ?? rfpAccount,
          sector: overrideSector ?? rfpSector,
          procurementChannel: overrideChannel ?? rfpChannel,
          briefOrRequirements: overrideBrief ?? rfpBrief,
          language: rfpLang,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Request failed (${res.status})`);
      }
      setRfpResult(data);
    } catch (err) {
      setRfpError(err instanceof Error ? err.message : 'Unable to run Procurement AI Co-Pilot.');
    } finally {
      setRfpLoading(false);
    }
  };

  const handleRunAdvisorAi = async (e: React.FormEvent) => {
    e.preventDefault();
    setAdvisorLoading(true);
    setAdvisorError(null);
    try {
      const res = await fetch('/api/gemini/executive-advisor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          deliverableType: advisorType,
          promptInput: advisorPrompt,
          language: advisorLang,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Request failed (${res.status})`);
      }
      setAdvisorResult(data);
    } catch (err) {
      setAdvisorError(err instanceof Error ? err.message : 'Unable to run AI Executive Advisor.');
    } finally {
      setAdvisorLoading(false);
    }
  };

  const handleAddDeal = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAccount.trim()) return;
    const created: AcquisitionDeal = {
      id: `ACQ-${String(deals.length + 1).padStart(2, '0')}`,
      account: newAccount.trim(),
      sector: newSector,
      country: newCountry.trim() || 'EU',
      channel: newChannel,
      stage: 'IDENTIFIED',
      valueEur: Math.max(5000, Number(newValue) || 100000),
      probabilityPct: 20,
      clearanceRequired: newClearance.trim() || 'Unclassified · NDA',
      nextAction: 'Run AI Discovery Brief & validate procurement vehicle',
    };
    setDeals((prev) => [created, ...prev]);
    setNewAccount('');
  };

  const handleAdvanceDealStage = (dealId: string) => {
    const order: AcquisitionDeal['stage'][] = [
      'IDENTIFIED',
      'DISCOVERY',
      'CLEARANCE_CHECK',
      'RFP_SUBMITTED',
      'PILOT_POC',
      'WON',
    ];
    const probs: Record<AcquisitionDeal['stage'], number> = {
      IDENTIFIED: 20,
      DISCOVERY: 35,
      CLEARANCE_CHECK: 45,
      RFP_SUBMITTED: 60,
      PILOT_POC: 80,
      WON: 100,
    };
    setDeals((prev) =>
      prev.map((d) => {
        if (d.id !== dealId) return d;
        const nextIdx = (order.indexOf(d.stage) + 1) % order.length;
        const nextStage = order[nextIdx];
        return { ...d, stage: nextStage, probabilityPct: probs[nextStage] };
      })
    );
  };

  const handleExportMarkdown = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-5 border-b border-slate-800">
        <div className="space-y-1.5">
          <div className="text-xs font-mono text-cyan-400">
            Factual Operations Workbench · Six Sigma Black Belt · EU Procurement · Client Acquisition · Gemini AI
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            Six Sigma Black Belt, Procurement &amp; AI Client Acquisition Hub
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Statistical process control (DMAIC, DPMO, Cpk, FMEA) paired with European B2G/B2B procurement readiness (BOAMP, TED, UGAP, NATO NSPA), MEDDPICC acquisition tracking, and live server-side Gemini AI co-pilots.
          </p>
        </div>

        {/* Interactive Segmented Control */}
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg shrink-0">
          {[
            { id: 'six_sigma' as const, label: 'Six Sigma Black Belt', icon: Gauge },
            { id: 'procurement' as const, label: 'Public Procurement & RFPs', icon: Briefcase },
            { id: 'acquisition' as const, label: 'Client Acquisition CRM', icon: Target },
            { id: 'ai_advisor' as const, label: 'AI Executive Strategist', icon: Sparkles },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap transition-colors flex items-center gap-1.5 ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* ================================================================== */}
      {/* TAB 1: SIX SIGMA BLACK BELT (DMAIC, DPMO/CPK, FMEA, AI CO-PILOT)   */}
      {/* ================================================================== */}
      {activeTab === 'six_sigma' && (
        <div className="space-y-6">
          {/* Top KPI Summary Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-xl bg-slate-900/40 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
            <div className="p-5">
              <div className="text-xs text-slate-400">Calculated Process Sigma</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300 mt-1">
                {sigmaMetrics.sigmaLevel.toFixed(2)} σ
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                Yield {sigmaMetrics.yieldPct.toFixed(3)}% (1.5σ shift)
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-400">Defects Per Million (DPMO)</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                {Math.round(sigmaMetrics.dpmo).toLocaleString()}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                {sigmaMetrics.totalOpportunities.toLocaleString()} total opportunities
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-400">Process Capability (Cp / Cpk)</div>
              <div
                className={`text-2xl font-bold font-mono tabular-nums mt-1 ${
                  sigmaMetrics.cpk >= 1.33
                    ? 'text-emerald-400'
                    : sigmaMetrics.cpk >= 1.0
                    ? 'text-amber-300'
                    : 'text-rose-400'
                }`}
              >
                {sigmaMetrics.cp.toFixed(2)} / {sigmaMetrics.cpk.toFixed(2)}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                {sigmaMetrics.cpk >= 1.33 ? 'Capable (≥ 1.33 target)' : 'Needs variance centering'}
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-400">SPC Control Limits (LCL / UCL)</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                {sigmaMetrics.lcl.toFixed(0)} – {sigmaMetrics.ucl.toFixed(0)}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                μ ± 3σ window vs USL {usl}
              </div>
            </div>
          </div>

          {/* Interactive Six Sigma Calculator + DMAIC Portfolio */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Calculator */}
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-5">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <Sliders className="w-4 h-4 text-cyan-400" />
                  <h2 className="text-sm font-bold text-slate-100">
                    Live Black Belt DPMO &amp; Cpk Calculator
                  </h2>
                </div>
                <span className="text-[11px] font-mono text-slate-400">Real-Time SPC</span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">Units Processed</span>
                  <input
                    type="number"
                    min={1}
                    value={units}
                    onChange={(e) => setUnits(Number(e.target.value) || 1)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">Opps / Unit</span>
                  <input
                    type="number"
                    min={1}
                    value={opportunitiesPerUnit}
                    onChange={(e) => setOpportunitiesPerUnit(Number(e.target.value) || 1)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">Observed Defects</span>
                  <input
                    type="number"
                    min={0}
                    value={defects}
                    onChange={(e) => setDefects(Math.max(0, Number(e.target.value) || 0))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
              </div>

              <div className="pt-3 border-t border-slate-800 grid grid-cols-2 sm:grid-cols-4 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">LSL</span>
                  <input
                    type="number"
                    value={lsl}
                    onChange={(e) => setLsl(Number(e.target.value) || 0)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">USL (SLA)</span>
                  <input
                    type="number"
                    value={usl}
                    onChange={(e) => setUsl(Number(e.target.value) || 1)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">Mean (μ)</span>
                  <input
                    type="number"
                    value={processMean}
                    onChange={(e) => setProcessMean(Number(e.target.value) || 0)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-400 block">Std Dev (σ)</span>
                  <input
                    type="number"
                    min={0.1}
                    step="0.5"
                    value={processStdDev}
                    onChange={(e) => setProcessStdDev(Math.max(0.1, Number(e.target.value) || 0.1))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
              </div>

              <div className="text-xs text-slate-400 leading-relaxed pt-2 border-t border-slate-800">
                Preset scenarios:
                <div className="flex flex-wrap gap-2 mt-2">
                  <button
                    type="button"
                    onClick={() => {
                      setUnits(12500);
                      setOpportunitiesPerUnit(4);
                      setDefects(38);
                      setLsl(0);
                      setUsl(250);
                      setProcessMean(112);
                      setProcessStdDev(24);
                    }}
                    className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-slate-300 font-mono text-[11px]"
                  >
                    PQC Re-Key Latency
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setUnits(50000);
                      setOpportunitiesPerUnit(2);
                      setDefects(420);
                      setLsl(0);
                      setUsl(900);
                      setProcessMean(320);
                      setProcessStdDev(140);
                    }}
                    className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-slate-300 font-mono text-[11px]"
                  >
                    SOC Triage SLA (15m)
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setUnits(234);
                      setOpportunitiesPerUnit(10);
                      setDefects(1);
                      setLsl(0);
                      setUsl(100);
                      setProcessMean(18);
                      setProcessStdDev(8);
                    }}
                    className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-slate-300 font-mono text-[11px]"
                  >
                    Zero-Downtime Switch Rollout
                  </button>
                </div>
              </div>
            </div>

            {/* DMAIC Active Cyber-Ops Projects */}
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h2 className="text-sm font-bold text-slate-100">
                  Active Black Belt DMAIC Portfolio (Cybersecurity &amp; Bid Operations)
                </h2>
                <span className="text-xs font-mono text-emerald-400 tabular-nums">
                  €855,000 / yr Est. CoPQ Reduction
                </span>
              </div>

              <div className="divide-y divide-slate-800/80">
                {INITIAL_DMAIC_PROJECTS.map((proj) => (
                  <div key={proj.id} className="py-3.5 first:pt-0 last:pb-0 space-y-1.5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div className="text-sm font-semibold text-slate-100">
                        <span className="font-mono text-cyan-400 mr-2">{proj.id}</span>
                        {proj.name}
                      </div>
                      <div className="text-xs font-mono text-slate-300 tabular-nums">
                        {proj.phase} · {proj.baselineSigma.toFixed(2)}σ →{' '}
                        <span className="text-emerald-400">{proj.targetSigma.toFixed(2)}σ</span> · €
                        {proj.annualImpactEur.toLocaleString()}/yr
                      </div>
                    </div>
                    <div className="text-xs text-slate-300">CTQ: {proj.ctq}</div>
                    <div className="text-xs text-slate-400">{proj.statusNote}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* FMEA Matrix */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h2 className="text-sm font-bold text-slate-100">
                  FMEA (Failure Modes &amp; Effects Analysis) — Sorted by Risk Priority Number (RPN = S × O × D)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Adjust Severity, Occurrence, or Detection (1–10) to recalculate priority and poka-yoke controls.
                </p>
              </div>
              <span className="text-xs font-mono text-slate-400">RPN ≥ 120 = Mandatory Poka-Yoke</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-mono">
                    <th className="py-2.5 pr-4">Process Step</th>
                    <th className="py-2.5 pr-4">Failure Mode &amp; Effect</th>
                    <th className="py-2.5 px-2 text-center">S</th>
                    <th className="py-2.5 px-2 text-center">O</th>
                    <th className="py-2.5 px-2 text-center">D</th>
                    <th className="py-2.5 px-3 text-right">RPN</th>
                    <th className="py-2.5 pl-4">Poka-Yoke Control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {sortedFmea.map((row) => {
                    const rpn = row.severity * row.occurrence * row.detection;
                    return (
                      <tr key={row.id} className="align-top">
                        <td className="py-3 pr-4 font-medium text-slate-200 whitespace-nowrap">
                          {row.processStep}
                          <div className="text-[11px] text-slate-500 font-mono">{row.owner}</div>
                        </td>
                        <td className="py-3 pr-4">
                          <div className="text-slate-200 font-medium">{row.failureMode}</div>
                          <div className="text-slate-400 mt-0.5">{row.effect}</div>
                        </td>
                        {(['severity', 'occurrence', 'detection'] as const).map((field) => (
                          <td key={field} className="py-3 px-1.5 text-center">
                            <input
                              type="number"
                              min={1}
                              max={10}
                              value={row[field]}
                              onChange={(e) => {
                                const val = Math.min(10, Math.max(1, Number(e.target.value) || 1));
                                setFmeaRows((prev) =>
                                  prev.map((r) => (r.id === row.id ? { ...r, [field]: val } : r))
                                );
                              }}
                              aria-label={`${row.id} ${field}`}
                              className="w-12 text-center bg-slate-950 border border-slate-800 rounded py-1 font-mono tabular-nums text-slate-100"
                            />
                          </td>
                        ))}
                        <td className="py-3 px-3 text-right font-mono font-bold tabular-nums">
                          <span
                            className={
                              rpn >= 150
                                ? 'text-rose-400'
                                : rpn >= 100
                                ? 'text-amber-300'
                                : 'text-emerald-400'
                            }
                          >
                            {rpn}
                          </span>
                        </td>
                        <td className="py-3 pl-4 text-slate-300 max-w-xs">{row.pokaYokeControl}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Live AI Six Sigma Black Belt DMAIC Generator */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-bold text-slate-100">
                  AI Six Sigma Black Belt DMAIC &amp; Ishikawa 6M Co-Pilot
                </h2>
              </div>
              <span className="text-xs font-mono text-slate-400">Live Gemini Server-Side Synthesis</span>
            </div>

            <form onSubmit={handleRunAiDmaic} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 block">Process Domain</span>
                  <input
                    type="text"
                    value={dmaicDomain}
                    onChange={(e) => setDmaicDomain(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 block">Target Sigma Level</span>
                  <input
                    type="text"
                    value={dmaicTargetSigma}
                    onChange={(e) => setDmaicTargetSigma(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-slate-300 block">Output Language</span>
                  <select
                    value={dmaicLang}
                    onChange={(e) => setDmaicLang(e.target.value as 'en' | 'fr' | 'de' | 'es')}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="en">English</option>
                    <option value="fr">Français</option>
                    <option value="de">Deutsch</option>
                    <option value="es">Español</option>
                  </select>
                </label>
              </div>

              <label className="space-y-1 text-xs block">
                <span className="text-slate-300 block">Operational / Security Bottleneck Problem Statement</span>
                <textarea
                  rows={2}
                  value={dmaicProblem}
                  onChange={(e) => setDmaicProblem(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-xs font-mono text-slate-400">
                  Feeds current DPMO ({Math.round(sigmaMetrics.dpmo).toLocaleString()}) into DMAIC Charter
                </span>
                <button
                  type="submit"
                  disabled={dmaicLoading}
                  className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-2 disabled:opacity-50"
                >
                  {dmaicLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
                  <span>{dmaicLoading ? 'Generating DMAIC Package...' : 'Generate Black Belt DMAIC Charter'}</span>
                </button>
              </div>
            </form>

            {dmaicError && (
              <div className="p-3.5 rounded-lg border border-rose-800/80 bg-rose-950/30 text-xs text-rose-200 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{dmaicError}</span>
              </div>
            )}

            {dmaicResult && (
              <div className="pt-4 border-t border-slate-800 space-y-5">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <div>
                    <h3 className="text-base font-bold text-slate-100">{dmaicResult.projectTitle}</h3>
                    <p className="text-xs text-slate-300 mt-1 leading-relaxed">{dmaicResult.charterSummary}</p>
                  </div>
                  <div className="text-xs font-mono text-emerald-400 shrink-0">
                    Est. Savings: {dmaicResult.estimatedAnnualSavingsEur}
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5">
                    <div className="text-xs font-semibold text-cyan-300">CTQ Metrics &amp; Measurement System</div>
                    {dmaicResult.ctqMetrics.map((c, idx) => (
                      <div key={idx} className="text-xs border-t border-slate-800/70 pt-2 first:border-0 first:pt-0">
                        <div className="font-semibold text-slate-100">{c.metric}</div>
                        <div className="font-mono text-[11px] text-slate-400">
                          Baseline: {c.baseline} → Target: <span className="text-emerald-400">{c.targetSpec}</span>
                        </div>
                        <div className="text-slate-400 text-[11px]">MSA: {c.measurementSystem}</div>
                      </div>
                    ))}
                  </div>

                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5">
                    <div className="text-xs font-semibold text-cyan-300">Ishikawa 6M Root-Cause Hypothesis</div>
                    {dmaicResult.ishikawa6M.map((r, idx) => (
                      <div key={idx} className="text-xs border-t border-slate-800/70 pt-2 first:border-0 first:pt-0">
                        <span className="font-mono text-amber-300 mr-1.5">{r.category}:</span>
                        <span className="text-slate-200">{r.rootCause}</span>
                        <div className="text-[11px] text-slate-400">Verification: {r.verificationTest}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                  <div className="text-xs font-semibold text-emerald-300">SPC Control Plan &amp; Poka-Yoke Sustainment</div>
                  <ul className="space-y-1 text-xs text-slate-300 list-disc pl-4">
                    {dmaicResult.spcControlPlan.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ================================================================== */}
      {/* TAB 2: PUBLIC PROCUREMENT & RFP RESPONSE CO-PILOT                  */}
      {/* ================================================================== */}
      {activeTab === 'procurement' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Procurement Channels Directory */}
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h2 className="text-sm font-bold text-slate-100">
                  European Public &amp; Enterprise Procurement Channels
                </h2>
                <span className="text-xs font-mono text-slate-400">B2G · Defence · CAC40</span>
              </div>

              <div className="divide-y divide-slate-800/80">
                {PROCUREMENT_CHANNELS.map((ch) => (
                  <div key={ch.name} className="py-3.5 first:pt-0 last:pb-0 space-y-1">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-sm font-semibold text-slate-100">{ch.name}</span>
                      <span className="text-[11px] font-mono text-cyan-400">{ch.portal}</span>
                    </div>
                    <div className="text-xs text-slate-300">{ch.scope}</div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {ch.threshold} · Settlement: {ch.billingRail}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Mandatory Tender Dossier Checklist */}
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h2 className="text-sm font-bold text-slate-100">
                  Mandatory Bid Dossier Vault
                </h2>
                <span
                  className={`text-xs font-mono font-bold tabular-nums ${
                    checklistReadinessPct >= 75 ? 'text-emerald-400' : 'text-amber-300'
                  }`}
                >
                  {checklistReadinessPct}% Ready
                </span>
              </div>

              <div className="space-y-2.5">
                {checklist.map((item) => (
                  <label
                    key={item.id}
                    className="flex items-start gap-2.5 p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer hover:border-slate-700"
                  >
                    <input
                      type="checkbox"
                      checked={item.ready}
                      onChange={() =>
                        setChecklist((prev) =>
                          prev.map((c) => (c.id === item.id ? { ...c, ready: !c.ready } : c))
                        )
                      }
                      className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-400"
                    />
                    <div className="text-xs space-y-0.5">
                      <div className={item.ready ? 'text-slate-200 font-medium' : 'text-slate-300'}>
                        {item.document}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500">
                        {item.authority} · {item.mandatoryFor}
                      </div>
                    </div>
                  </label>
                ))}
              </div>

              {onNavigateTab && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('billing')}
                  className="w-full py-2 px-3 rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-500/50 text-xs font-medium text-cyan-300 flex items-center justify-between"
                >
                  <span>Open Clearance Verification &amp; Legal Word/Sheets Export</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>

          {/* Live AI RFP Technical Response & Bid Go/No-Go Drafter */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-bold text-slate-100">
                  AI Public Tender (Mémoire Technique) &amp; Bid Go/No-Go Co-Pilot
                </h2>
              </div>
              <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-[11px]">
                {[
                  { id: 'RFP_RESPONSE' as const, label: 'RFP Technical Memoir' },
                  { id: 'BID_GO_NOGO' as const, label: 'Go/No-Go Legal & Risk Audit' },
                  { id: 'CLIENT_OUTREACH' as const, label: 'CISO Acquisition Outreach' },
                ].map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => setRfpMode(m.id)}
                    className={`px-2.5 py-1 rounded transition-colors ${
                      rfpMode === m.id
                        ? 'bg-cyan-500/15 text-cyan-200 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-slate-300 block">Tender / Target Organization</span>
                <input
                  type="text"
                  value={rfpAccount}
                  onChange={(e) => setRfpAccount(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300 block">Regulated Sector</span>
                <input
                  type="text"
                  value={rfpSector}
                  onChange={(e) => setRfpSector(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300 block">Procurement Vehicle</span>
                <input
                  type="text"
                  value={rfpChannel}
                  onChange={(e) => setRfpChannel(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-300 block">Draft Language</span>
                <select
                  value={rfpLang}
                  onChange={(e) => setRfpLang(e.target.value as 'en' | 'fr' | 'de' | 'es')}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="fr">Français (BOAMP / CAC40)</option>
                  <option value="en">English (EU TED / NATO)</option>
                  <option value="de">Deutsch (DACH / KRITIS)</option>
                  <option value="es">Español (IBEX / ENS)</option>
                </select>
              </label>
            </div>

            <label className="space-y-1 text-xs block">
              <span className="text-slate-300 block">CCTP / RFP Scope, Lot Requirements, or Prospect Context</span>
              <textarea
                rows={3}
                value={rfpBrief}
                onChange={(e) => setRfpBrief(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </label>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs font-mono text-slate-400">
                Grounded strictly in Uday Moorjani’s verified 20-year CV &amp; factual AegisCore capabilities
              </span>
              <button
                type="button"
                disabled={rfpLoading}
                onClick={() => void handleRunProcurementAi()}
                className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-2 disabled:opacity-50"
              >
                {rfpLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
                <span>{rfpLoading ? 'Drafting Bid Artifact...' : 'Run Procurement & Acquisition AI'}</span>
              </button>
            </div>

            {rfpError && (
              <div className="p-3.5 rounded-lg border border-rose-800/80 bg-rose-950/30 text-xs text-rose-200 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{rfpError}</span>
              </div>
            )}

            {rfpResult && (
              <div className="pt-5 border-t border-slate-800 space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <h3 className="text-base font-bold text-slate-100">{rfpResult.documentTitle}</h3>
                    <p className="text-xs text-slate-300">{rfpResult.executiveAngle}</p>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-xs shrink-0">
                    <span className="text-emerald-400 font-semibold">
                      {rfpResult.goNoGoVerdict} · Readiness {rfpResult.bidReadinessScore}/100
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyText('rfp', rfpResult.outreachOrProposalDraft)}
                      className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-white inline-flex items-center gap-1"
                    >
                      {copiedId === 'rfp' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>Copy Draft</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        handleExportMarkdown(
                          `AegisCore-Procurement-${Date.now()}.md`,
                          `# ${rfpResult.documentTitle}\n\n**Verdict:** ${rfpResult.goNoGoVerdict} (${rfpResult.bidReadinessScore}/100)\n\n## Executive Angle\n${rfpResult.executiveAngle}\n\n## Draft\n${rfpResult.outreachOrProposalDraft}\n\n## Legal & Procurement Red Flags\n${rfpResult.legalAndProcurementRedFlags.map((x) => `- ${x}`).join('\n')}\n`
                        )
                      }
                      className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Export .md</span>
                    </button>
                  </div>
                </div>

                {/* Proposal / Outreach Text */}
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 whitespace-pre-wrap leading-relaxed">
                  {rfpResult.outreachOrProposalDraft}
                </div>

                {/* Compliance Matrix */}
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400 font-mono">
                        <th className="py-2 pr-4">Requirement Area</th>
                        <th className="py-2 pr-4">Factual Response</th>
                        <th className="py-2">Proof / Standard</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {rfpResult.complianceAndValueMatrix.map((row, idx) => (
                        <tr key={idx}>
                          <td className="py-2.5 pr-4 font-semibold text-slate-200">{row.requirementArea}</td>
                          <td className="py-2.5 pr-4 text-slate-300">{row.aegisResponse}</td>
                          <td className="py-2.5 font-mono text-cyan-300">{row.proofOrStandard}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-semibold text-cyan-300">MEDDPICC Discovery Questions</div>
                    <ul className="list-disc pl-4 space-y-1 text-xs text-slate-300">
                      {rfpResult.meddpiccDiscoveryQuestions.map((q, i) => (
                        <li key={i}>{q}</li>
                      ))}
                    </ul>
                  </div>
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-semibold text-amber-300">Legal &amp; Procurement Red Flags</div>
                    <ul className="list-disc pl-4 space-y-1 text-xs text-slate-300">
                      {rfpResult.legalAndProcurementRedFlags.map((flag, i) => (
                        <li key={i}>{flag}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* CV-Grounded CISO, Defence & Procurement Q&A Bank */}
          <FounderCvQaPanel
            compact
            onInjectIntoBrief={(qaText, topicTitle) => {
              setRfpAccount(topicTitle.slice(0, 95));
              setRfpBrief(qaText.slice(0, 1450));
            }}
          />
        </div>
      )}

      {/* ================================================================== */}
      {/* TAB 3: CLIENT ACQUISITION PIPELINE (MEDDPICC CRM)                  */}
      {/* ================================================================== */}
      {activeTab === 'acquisition' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-3 border border-slate-800 rounded-xl bg-slate-900/40 divide-y sm:divide-y-0 sm:divide-x divide-slate-800">
            <div className="p-5">
              <div className="text-xs text-slate-400">Active Target Pipeline (Gross)</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
                €{pipelineTotals.gross.toLocaleString()}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                {deals.length} tracked institutional &amp; enterprise opportunities
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-400">Probability-Weighted Forecast</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-1">
                €{Math.round(pipelineTotals.weighted).toLocaleString()}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                Stage-weighted MEDDPICC estimate
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-400">Clearance-Gated Deals</div>
              <div className="text-2xl font-bold font-mono tabular-nums text-amber-300 mt-1">
                {deals.filter((d) => /IGI|Secret|OIV|KRITIS|NATO/i.test(d.clearanceRequired)).length}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-1">
                Require RFV / Sponsor verification prior to technical exchange
              </div>
            </div>
          </div>

          {/* Add Opportunity Form */}
          <form
            onSubmit={handleAddDeal}
            className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 grid grid-cols-1 md:grid-cols-6 gap-3 items-end text-xs"
          >
            <label className="md:col-span-2 space-y-1">
              <span className="text-slate-300 block">Target Account / Tender Opportunity</span>
              <input
                type="text"
                value={newAccount}
                onChange={(e) => setNewAccount(e.target.value)}
                placeholder="e.g. Benelux Central Bank — PAM & PQC Audit"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-300 block">Sector</span>
              <select
                value={newSector}
                onChange={(e) => setNewSector(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100"
              >
                <option>Banking &amp; SWIFT (DORA)</option>
                <option>Aerospace &amp; Defence (LPM)</option>
                <option>Maritime / SATCOM (IMO / NIS2)</option>
                <option>Energy / OT-ICS (ISA 62443)</option>
                <option>EU / National Government</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-300 block">Est. Value (EUR)</span>
              <input
                type="number"
                min={5000}
                step={5000}
                value={newValue}
                onChange={(e) => setNewValue(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 font-mono tabular-nums text-slate-100"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-300 block">Clearance Gate</span>
              <input
                type="text"
                value={newClearance}
                onChange={(e) => setNewClearance(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-2 text-slate-100"
              />
            </label>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center justify-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Target</span>
            </button>
          </form>

          {/* Pipeline Table */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-mono">
                  <th className="py-2.5 pr-4">Account &amp; Sector</th>
                  <th className="py-2.5 pr-4">Channel &amp; Clearance</th>
                  <th className="py-2.5 pr-4">Stage</th>
                  <th className="py-2.5 pr-4 text-right">Value (EUR)</th>
                  <th className="py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {deals.map((deal) => (
                  <tr key={deal.id} className="align-top">
                    <td className="py-3.5 pr-4">
                      <div className="font-semibold text-slate-100">{deal.account}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        {deal.id} · {deal.sector} · {deal.country}
                      </div>
                      <div className="text-slate-400 mt-1">Next: {deal.nextAction}</div>
                    </td>
                    <td className="py-3.5 pr-4 font-mono text-[11px]">
                      <div className="text-slate-200">{deal.channel}</div>
                      <div className="text-amber-300 mt-0.5">{deal.clearanceRequired}</div>
                    </td>
                    <td className="py-3.5 pr-4 font-mono">
                      <div className="text-cyan-300 font-semibold">{deal.stage}</div>
                      <div className="text-[11px] text-slate-500 tabular-nums">{deal.probabilityPct}% prob.</div>
                    </td>
                    <td className="py-3.5 pr-4 text-right font-mono tabular-nums text-slate-100 font-semibold">
                      €{deal.valueEur.toLocaleString()}
                    </td>
                    <td className="py-3.5 text-right whitespace-nowrap space-x-2">
                      <button
                        type="button"
                        onClick={() => handleAdvanceDealStage(deal.id)}
                        className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 hover:border-slate-700 text-slate-200"
                      >
                        Advance Stage
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setRfpMode('CLIENT_OUTREACH');
                          setRfpAccount(deal.account);
                          setRfpSector(deal.sector);
                          setRfpChannel(deal.channel);
                          setRfpBrief(
                            `Prepare a CISO & Procurement acquisition outreach brief and MEDDPICC discovery script for ${deal.account} (${deal.sector}, ${deal.country}). Clearance posture: ${deal.clearanceRequired}. Next milestone: ${deal.nextAction}.`
                          );
                          setActiveTab('procurement');
                          void handleRunProcurementAi(
                            'CLIENT_OUTREACH',
                            deal.account,
                            deal.sector,
                            deal.channel,
                            `Prepare a CISO & Procurement acquisition outreach brief and MEDDPICC discovery script for ${deal.account} (${deal.sector}, ${deal.country}). Clearance posture: ${deal.clearanceRequired}. Next milestone: ${deal.nextAction}.`
                          );
                        }}
                        className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/40 text-cyan-200 hover:bg-cyan-500/25"
                      >
                        AI Outreach
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ================================================================== */}
      {/* TAB 4: AI CAPABILITIES MATRIX & EXECUTIVE STRATEGIST               */}
      {/* ================================================================== */}
      {activeTab === 'ai_advisor' && (
        <div className="space-y-6">
          {/* Complete Inventory of Where AI Helps Across the App */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <h2 className="text-sm font-bold text-slate-100">
                8 Active AI Engines Across AegisCore Operations, Compliance &amp; Commercial Growth
              </h2>
              <span className="text-xs font-mono text-cyan-400">Server-Side Gemini API + Unsupervised ML</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              {PLATFORM_AI_INVENTORY.map((eng) => (
                <div
                  key={eng.name}
                  className="p-4 rounded-lg bg-slate-950 border border-slate-800 flex flex-col justify-between space-y-3"
                >
                  <div className="space-y-1.5">
                    <div className="text-xs font-bold text-slate-100">{eng.name}</div>
                    <div className="text-[11px] font-mono text-cyan-400">{eng.location}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{eng.capability}</p>
                  </div>
                  {onNavigateTab && eng.tab && (
                    <button
                      type="button"
                      onClick={() => eng.tab && onNavigateTab(eng.tab)}
                      className="text-[11px] font-semibold text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 pt-2 border-t border-slate-800/80"
                    >
                      <span>Open Module</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Live AI Executive & Growth Strategist */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-emerald-400" />
                <h2 className="text-sm font-bold text-slate-100">
                  AI Executive Strategist — SOW, Board ROI, Project Finance &amp; Architecture Narratives
                </h2>
              </div>
              <span className="text-xs font-mono text-slate-400">Exportable to Markdown</span>
            </div>

            <form onSubmit={handleRunAdvisorAi} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                <label className="md:col-span-2 space-y-1">
                  <span className="text-slate-300 block">Deliverable Type</span>
                  <select
                    value={advisorType}
                    onChange={(e) => setAdvisorType(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100"
                  >
                    <option>90-Day Design Partner Pilot Statement of Work (SOW)</option>
                    <option>CFO &amp; Board ROI Justification (Six Sigma Cost of Poor Quality)</option>
                    <option>Non-Dilutive EU Grant / BPIFrance / EDF Consortium Narrative</option>
                    <option>Trade Finance / Milestone Billing Commercial Schedule</option>
                    <option>CISO Executive Briefing: PQC + LPM + DORA Roadmap</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-slate-300 block">Language</span>
                  <select
                    value={advisorLang}
                    onChange={(e) => setAdvisorLang(e.target.value as 'en' | 'fr' | 'de' | 'es')}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100"
                  >
                    <option value="en">English</option>
                    <option value="fr">Français</option>
                    <option value="de">Deutsch</option>
                    <option value="es">Español</option>
                  </select>
                </label>
              </div>

              <label className="space-y-1 text-xs block">
                <span className="text-slate-300 block">Strategic Objective &amp; Constraints</span>
                <textarea
                  rows={3}
                  value={advisorPrompt}
                  onChange={(e) => setAdvisorPrompt(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={advisorLoading}
                  className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors inline-flex items-center gap-2 disabled:opacity-50"
                >
                  {advisorLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FileText className="w-3.5 h-3.5" />}
                  <span>{advisorLoading ? 'Synthesizing Deliverable...' : 'Generate Executive Deliverable'}</span>
                </button>
              </div>
            </form>

            {advisorError && (
              <div className="p-3.5 rounded-lg border border-rose-800/80 bg-rose-950/30 text-xs text-rose-200 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{advisorError}</span>
              </div>
            )}

            {advisorResult && (
              <div className="pt-5 border-t border-slate-800 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-base font-bold text-slate-100">{advisorResult.title}</h3>
                    <p className="text-xs text-slate-300 mt-1">{advisorResult.executiveSummary}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      handleExportMarkdown(
                        `AegisCore-Executive-Brief-${Date.now()}.md`,
                        `# ${advisorResult.title}\n\n${advisorResult.executiveSummary}\n\n${advisorResult.structuredSections
                          .map((s) => `## ${s.heading}\n${s.content}`)
                          .join('\n\n')}\n\n## Measurable KPIs\n${advisorResult.measurableKpis
                          .map((k) => `- ${k}`)
                          .join('\n')}\n\n## Risk Controls\n${advisorResult.riskControls
                          .map((r) => `- ${r}`)
                          .join('\n')}\n`
                      )
                    }
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1.5 shrink-0"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download Brief (.md)</span>
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {advisorResult.structuredSections.map((sec, idx) => (
                    <div key={idx} className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5">
                      <div className="text-xs font-semibold text-cyan-300">{sec.heading}</div>
                      <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-wrap">{sec.content}</p>
                    </div>
                  ))}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Measurable KPIs &amp; Acceptance Criteria</span>
                    </div>
                    <ul className="list-disc pl-4 space-y-1 text-xs text-slate-300">
                      {advisorResult.measurableKpis.map((k, i) => (
                        <li key={i}>{k}</li>
                      ))}
                    </ul>
                  </div>
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                    <div className="text-xs font-semibold text-amber-300 flex items-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Governance &amp; Legal Risk Controls</span>
                    </div>
                    <ul className="list-disc pl-4 space-y-1 text-xs text-slate-300">
                      {advisorResult.riskControls.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
