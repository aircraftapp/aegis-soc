import React, { useState, useMemo } from 'react';
import {
  ShieldCheck,
  Scale,
  Gavel,
  FileSpreadsheet,
  FileText,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Lock,
  ExternalLink,
  Download,
  X,
} from 'lucide-react';
import {
  Document,
  Packer,
  Paragraph,
  TextRun,
  HeadingLevel,
  Table,
  TableRow,
  TableCell,
  WidthType,
  AlignmentType,
  BorderStyle,
} from 'docx';
import { useFirebase } from '../context/FirebaseContext';

export type ClearanceRegime =
  | 'FRANCE_IGI1300'
  | 'NATO_CM2002_49'
  | 'EU_2013_488'
  | 'UK_UKSV'
  | 'US_DCSA';

export interface ClearanceVerificationDossier {
  dossierId: string;
  verifiedAtUtc: string;
  regime: ClearanceRegime;
  clientOrganization: string;
  sponsoringAuthority: string;
  securityOfficerName: string;
  securityOfficerEmail: string;
  clearanceLevel: string;
  certificateOrRfvRef: string;
  validUntil: string;
  facilityClearanceHeld: boolean;
  needToKnowContractSigned: boolean;
  nsaVerificationChannel:
    | 'NSA_WRITTEN_ATTESTATION'
    | 'RFV_CONFIRMED_BY_SECURITY_OFFICER'
    | 'PENDING_NSA_CONFIRMATION';
  verificationStatus:
    | 'VERIFIED_NEED_TO_KNOW_GRANTED'
    | 'HOLD_PENDING_VERIFICATION'
    | 'EXPIRED_BLOCKED';
  blockingReasons: string[];
  sha256Digest: string;
}

interface LegalGapItem {
  id: string;
  tier: 'CRIMINAL_PENAL' | 'CLASSIFIED_EXPORT' | 'COURT_CONTRACT' | 'AI_PRIVACY_IP';
  title: string;
  statutes: string;
  judgePerspective: string;
  whatIsMissed: string;
  requiredAction: string;
}

const REGIME_OPTIONS: Record<
  ClearanceRegime,
  { label: string; authority: string; levels: string[] }
> = {
  FRANCE_IGI1300: {
    label: 'France — IGI 1300 (SGDSN / DRSD / DGSI)',
    authority: 'DRSD / DGSI / Officier de Sécurité (OS)',
    levels: ['Diffusion Restreinte (DR)', 'Secret', 'Très Secret'],
  },
  NATO_CM2002_49: {
    label: 'NATO — C-M(2002)49 Security Policy',
    authority: 'NATO Office of Security (NOS) / National Security Authority',
    levels: ['NATO RESTRICTED', 'NATO CONFIDENTIAL', 'NATO SECRET', 'COSMIC TOP SECRET'],
  },
  EU_2013_488: {
    label: 'European Union — Council Decision 2013/488/EU',
    authority: 'EU Council Security Office / National NSA',
    levels: [
      'RESTREINT UE / EU RESTRICTED',
      'CONFIDENTIEL UE / EU CONFIDENTIAL',
      'SECRET UE / EU SECRET',
      'TRÈS SECRET UE / EU TOP SECRET',
    ],
  },
  UK_UKSV: {
    label: 'United Kingdom — UK Security Vetting (UKSV)',
    authority: 'UKSV / MOD Defence Equipment & Support',
    levels: ['OFFICIAL-SENSITIVE', 'Security Check (SC)', 'Developed Vetting (DV)'],
  },
  US_DCSA: {
    label: 'United States — DCSA (NISPOM / DISS)',
    authority: 'Defense Counterintelligence and Security Agency (DCSA / FSO)',
    levels: ['CUI / Controlled Unclassified', 'Secret', 'Top Secret / SCI'],
  },
};

const INITIAL_CLEARANCE_DOSSIERS: ClearanceVerificationDossier[] = [
  {
    dossierId: 'CLR-FRA-2026-4102',
    verifiedAtUtc: '2026-11-25T10:15:00.000Z',
    regime: 'FRANCE_IGI1300',
    clientOrganization: 'Chantier Naval & Systèmes Maritimes (Modèle Pilote)',
    sponsoringAuthority: 'DGA / Officier de Sécurité Industriel (DRSD)',
    securityOfficerName: 'OS Référent Industriel',
    securityOfficerEmail: 'os-securite@client-pilote.fr',
    clearanceLevel: 'Diffusion Restreinte (DR)',
    certificateOrRfvRef: 'RFV-DRSD-2026-8841',
    validUntil: '2027-11-25',
    facilityClearanceHeld: true,
    needToKnowContractSigned: true,
    nsaVerificationChannel: 'RFV_CONFIRMED_BY_SECURITY_OFFICER',
    verificationStatus: 'VERIFIED_NEED_TO_KNOW_GRANTED',
    blockingReasons: [],
    sha256Digest: '5a1d9e4f8c20b7316e4a8f12c9d03b7e4a6c1d8f2b90e3a5c7d1f4b8e20a6c31',
  },
  {
    dossierId: 'CLR-EU_-2026-7319',
    verifiedAtUtc: '2026-11-26T16:40:00.000Z',
    regime: 'EU_2013_488',
    clientOrganization: 'Consortium Aéronautique & SATCOM EU (Modèle)',
    sponsoringAuthority: 'National Security Authority (NSA)',
    securityOfficerName: 'Facility Security Officer',
    securityOfficerEmail: 'fso@aero-consortium.eu',
    clearanceLevel: 'SECRET UE / EU SECRET',
    certificateOrRfvRef: '',
    validUntil: '2027-06-30',
    facilityClearanceHeld: false,
    needToKnowContractSigned: false,
    nsaVerificationChannel: 'PENDING_NSA_CONFIRMATION',
    verificationStatus: 'HOLD_PENDING_VERIFICATION',
    blockingReasons: [
      'Facility Security Clearance (HPM / FSC) is mandatory before handling Secret / Confidential classified material.',
      'Written Need-to-Know / Security Aspects Letter (SAL / Annexe de Sécurité) is not yet signed.',
      'Missing official Request for Visit (RFV) or NSA/DSA clearance dossier reference number.',
      'Awaiting direct Sponsor-to-Sponsor confirmation from the National Security Authority (DRSD/DGSI/NATO/EU) or Officier de Sécurité.',
    ],
    sha256Digest: 'b2e4c791d0f3a8564c1e9b27a5d80f3c6e1b4a9d2c70f5e8a3b6d1c4f902e7a4',
  },
];

const LAWYER_JUDGE_LEGAL_GAPS: LegalGapItem[] = [
  {
    id: 'gap-01-penal-roe',
    tier: 'CRIMINAL_PENAL',
    title: '1. Criminal Exposure on Red Team / Penetration Testing (Unauthorized Access)',
    statutes: 'French Code pénal Art. 323-1 to 323-8 (Loi Godfrain) · EU Directive 2013/40/EU · UK Computer Misuse Act',
    judgePerspective:
      'A criminal judge demands strict written authorization signed by a legal officer with corporate authority (Mandataire Social), exact IP/domain allowlists, test windows, and upstream cloud/ISP consent—not an informal email from an IT admin.',
    whatIsMissed:
      'No legally binding Rules of Engagement (RoE) contract template with signatory-authority verification, third-party cloud authorization clause, or emergency kill-switch escalation tree.',
    requiredAction:
      'Require countersigned RoE + Kbis/Power-of-Attorney check of the client signatory before any Red/Purple Team test begins.',
  },
  {
    id: 'gap-02-classified-secret',
    tier: 'CLASSIFIED_EXPORT',
    title: '2. Criminal Liability for Handling Classified Data Without HPM / FSC',
    statutes: 'French Code pénal Art. 413-9 to 413-12 (Secret de la Défense Nationale) · IGI 1300 · EU 2013/488/EU',
    judgePerspective:
      'Receiving or storing even a single Diffusion Restreinte or Secret document inside an unaccredited SaaS/browser or without Habilitation Personne Morale (HPM) and an accredited Officier de Sécurité is a felony (up to 7 years prison, €100k fine).',
    whatIsMissed:
      'The platform runs on standard web/cloud infrastructure without DR/Secret accreditation (homologation ANSSI/DRSD), no appointed Officier de Sécurité, and no HPM/FSC.',
    requiredAction:
      'Enforce a strict contractual ban on uploading classified material into the SaaS until sovereign air-gapped homologation + HPM/FSC are granted by DRSD/NSA.',
  },
  {
    id: 'gap-03-court-evidence',
    tier: 'COURT_CONTRACT',
    title: '3. Courtroom Admissibility of Digital Evidence (Self-Generated Hashes Are Weak)',
    statutes: 'French Code civil Art. 1366–1367 · eIDAS Reg. (EU) 910/2014 & eIDAS 2.0 · ISO/IEC 27037 · RFC 3227',
    judgePerspective:
      'A judge or opposing counsel will challenge SHA-256 hashes generated solely by your own server as "self-serving evidence" ("Nul ne peut se constituer de preuve à soi-même"). Court-admissible proof requires a third-party eIDAS Qualified Timestamp (TSA RFC 3161) or Commissaire de Justice (Huissier) constat.',
    whatIsMissed:
      'SHA-256 and ML-DSA-65 digests are currently self-signed by server.ts with no external eIDAS Qualified Trust Service Provider (QTSP) timestamp authority.',
    requiredAction:
      'Integrate an EU eIDAS Qualified Timestamping Authority (RFC 3161 QTSP) and preserve raw PCAP/RAM dumps in immutable WORM storage with custody logs.',
  },
  {
    id: 'gap-04-pqc-export',
    tier: 'CLASSIFIED_EXPORT',
    title: '4. Mandatory Cryptographic Export & Supply Declarations (ANSSI / Dual-Use)',
    statutes: 'French LCEN Art. 30–31 · Décret n° 2007-663 · EU Dual-Use Reg. 2021/821 (Cat. 5 Part 2)',
    judgePerspective:
      'Supplying, importing, or exporting Post-Quantum Cryptography (ML-KEM-768, ML-DSA-65) beyond open-source public domain exemptions without filing with ANSSI (Bureau des contrôles réglementaires) triggers customs seizures and criminal penalties.',
    whatIsMissed:
      'No ANSSI cryptographic declaration receipt number or EU Dual-Use license classification (ECCN 5D002 / 5A002) is recorded before cross-border export.',
    requiredAction:
      'File prior cryptographic declaration with ANSSI before commercial supply and embed Dual-Use End-User Undertaking (EUU) clauses in international orders.',
  },
  {
    id: 'gap-05-liability-cap-void',
    tier: 'COURT_CONTRACT',
    title: '5. Unenforceable "Zero-Liability" Clauses (Clause Réputée Non Écrite)',
    statutes: 'French Code civil Art. 1170 (Chronopost / Faurecia) · Art. 1231-3 (Dol / Faute Lourde) · Art. 1245',
    judgePerspective:
      'A French or EU judge will void an overly aggressive "we are not liable for anything" clause if it empties the essential obligation of the contract, or if it attempts to waive willful misconduct (dol), gross negligence (faute lourde), or bodily injury.',
    whatIsMissed:
      'Commercial T&Cs must clearly separate "best-efforts security monitoring" (obligation de moyens) from "guaranteed breach immunity" (obligation de résultat) and include an explicit safety-of-life / bodily-injury carve-out.',
    requiredAction:
      'Have a French/EU IT & commercial lawyer refine the T&Cs with obligation de moyens wording, tiered liability caps aligned with RC Pro insurance, and statutory carve-outs.',
  },
  {
    id: 'gap-06-product-liability-aero',
    tier: 'COURT_CONTRACT',
    title: '6. Strict Product Liability for Software/AI in Aviation & Maritime Safety',
    statutes: 'EU Product Liability Directive (EU) 2024/2853 · EASA Part-IS (Reg. 2023/203) · IMO MSC-FAL.1/Circ.3',
    judgePerspective:
      'The new EU Product Liability Directive explicitly classifies standalone software and AI as "products" subject to strict (no-fault) liability for physical damage or injury. Touching flight control or vessel ECDIS/AIS carries catastrophic tort risk.',
    whatIsMissed:
      'No formal contractual disclaimer restricting the Aero-Maritime overlay to passive, read-only telemetry with zero actuation over certified avionics or maritime navigation hardware.',
    requiredAction:
      'Contractually limit aero-maritime modules to passive observation/advisory telemetry and obtain DO-178C / EASA / maritime class society sign-off before any active integration.',
  },
  {
    id: 'gap-07-darkweb-recel',
    tier: 'CRIMINAL_PENAL',
    title: '7. Handling Stolen Data / Dark Web Credential Dumps (Recel & GDPR Breach)',
    statutes: 'French Code pénal Art. 321-1 (Recel) · GDPR Art. 6, Art. 14 & Art. 32',
    judgePerspective:
      'Downloading, storing, or redistributing raw stolen credential files from dark web forums can be prosecuted as handling stolen goods (recel) and unlawful processing of personal data without lawful basis.',
    whatIsMissed:
      'Need a formal written Dark Web OSINT Acceptable Use & Data Minimization Policy proving the platform only ingests public clearnet advisories and hashed/redacted indicators—never raw stolen PII.',
    requiredAction:
      'Document a Data Minimization SOP prohibiting storage of cleartext leaked passwords/PII and log lawful clearnet provenance for every threat intel alert.',
  },
  {
    id: 'gap-08-gdpr-dpa-schrems',
    tier: 'AI_PRIVACY_IP',
    title: '8. GDPR Art. 28 DPA, Sub-Processors & Schrems II Cross-Border Transfers',
    statutes: 'GDPR Art. 28, Art. 30, Art. 44–49 · Schrems II (CJEU C-311/18)',
    judgePerspective:
      'Sending EU client logs, IPs, or user emails to US-owned cloud or AI APIs without a signed Data Processing Agreement (DPA), disclosed sub-processor list, Transfer Impact Assessment (TIA), and zero-training guarantee violates GDPR (fines up to 4% global turnover).',
    whatIsMissed:
      'No signed Art. 28 DPA, Art. 30 Record of Processing Activities (Registre des Traitements), Cookie/Privacy Policy, or sovereign-only AI routing switch.',
    requiredAction:
      'Publish GDPR Privacy Policy + Sub-Processor Registry, execute Art. 28 DPA with every client, and offer EU-only / SecNumCloud deployment for defense & DORA clients.',
  },
  {
    id: 'gap-09-ai-act-cse',
    tier: 'AI_PRIVACY_IP',
    title: '9. EU AI Act Governance, Automated Decisions (GDPR Art. 22) & French CSE Consultation',
    statutes: 'EU AI Act (Reg. 2024/1689) · GDPR Art. 22 · French Code du travail Art. L.2312-38 (CSE)',
    judgePerspective:
      'Autonomous SOAR playbooks that isolate employee workstations or flag insider threats require human-in-the-loop oversight (GDPR Art. 22) and, in French companies with >= 50 employees, prior consultation of the Works Council (CSE) before employee monitoring.',
    whatIsMissed:
      'No AI Transparency Notice, Human Oversight SOP, or client-side CSE notification checklist included in onboarding documentation.',
    requiredAction:
      'Add an EU AI Act Transparency & Human-in-the-Loop Annex to client contracts confirming the client holds sole responsibility for employee CSE/GDPR notices.',
  },
  {
    id: 'gap-10-cra-24h',
    tier: 'CLASSIFIED_EXPORT',
    title: '10. EU Cyber Resilience Act (CRA) Vendor Vulnerability Duties',
    statutes: 'EU Cyber Resilience Act (Reg. 2024/2847) · NIS2',
    judgePerspective:
      'As an EU vendor of cybersecurity software, you face direct statutory duties: 24-hour reporting to ENISA/CSIRT of actively exploited vulnerabilities in your own software, mandatory SBOM maintenance, and documented security support windows.',
    whatIsMissed:
      'No formal Vulnerability Disclosure Policy (VDP / security.txt), Coordinated Vulnerability Disclosure (CVD) SLA, or CE-marking / CRA conformity dossier.',
    requiredAction:
      'Publish /.well-known/security.txt, establish a 24h ENISA/CERT-FR escalation workflow, and generate signed CycloneDX SBOMs on every release.',
  },
  {
    id: 'gap-11-insurance',
    tier: 'COURT_CONTRACT',
    title: '11. Mandatory RC Pro, RC Cyber & D&O Insurance Coverage',
    statutes: 'Enterprise Procurement Law · DORA Art. 28 (ICT Third-Party Risk)',
    judgePerspective:
      'Even with a liability cap, a single breach claim or defense-cost dispute can bankrupt an uninsured SAS/SASU. Regulated financial, defense, and public clients legally require an active insurance certificate (Attestation RC Pro & Cyber).',
    whatIsMissed:
      'No active RC Pro / RC Cyber policy number or insurer certificate is bound to the corporate entity yet.',
    requiredAction:
      'Bind RC Pro + RC Cyber (€2M–€5M minimum limit for B2B cyber/Red Team) immediately upon SAS/SASU Kbis issuance.',
  },
  {
    id: 'gap-12-ip-oss',
    tier: 'AI_PRIVACY_IP',
    title: '12. IP Chain of Title (Pre-Incorporation Code) & Open-Source Copyleft Isolation',
    statutes: 'French Code de la propriété intellectuelle Art. L.113-9 & L.131-3 · GPLv3 / LGPLv3 / AGPLv3',
    judgePerspective:
      'In litigation or investor due diligence, code written by a founder or freelancer BEFORE SAS/SASU incorporation does NOT automatically belong to the company without an explicit written IP Assignment (Cession de droits) or Apport en nature.',
    whatIsMissed:
      'No signed Founder IP Assignment Agreement to the SAS/SASU and no formal Open-Source License Compliance Audit separating GPLv3 ERP connectors via clean API boundaries.',
    requiredAction:
      'Execute formal Founder/Contractor IP Assignment upon incorporation and maintain an automated SPDX license inventory.',
  },
  {
    id: 'gap-13-sanctions-kyb',
    tier: 'CRIMINAL_PENAL',
    title: '13. Sanctions Screening, KYB/UBO & Anti-Money Laundering (Gel des Avoirs)',
    statutes: 'French Code monétaire et financier Art. L.562-1 (DG Trésor) · EU Sanctions Regs · US OFAC',
    judgePerspective:
      'Accepting SWIFT/SEPA payments or delivering offensive Red Team / PQC tools to a sanctioned entity or hidden Ultimate Beneficial Owner (UBO) carries strict criminal liability regardless of intent.',
    whatIsMissed:
      'No mandatory client KYB/UBO screening record against the EU Consolidated Sanctions List and French DG Trésor Asset Freeze Register before order approval.',
    requiredAction:
      'Integrate mandatory KYB/UBO & EU Sanctions screening sign-off before issuing any commercial invoice or license key.',
  },
  {
    id: 'gap-14-toubon-jurisdiction',
    tier: 'COURT_CONTRACT',
    title: '14. Loi Toubon (French Mandatory Language), Formal Invoices & Jurisdiction Clauses',
    statutes: 'Loi n° 94-665 (Loi Toubon) · Brussels I bis Reg. (EU) 1215/2012 Art. 25 · Art. L.441-9 C. com.',
    judgePerspective:
      'In France, public procurement documents, employee work tools, and statutory consumer/B2G terms must be available in French. Choice-of-court clauses (Tribunal de Commerce de Paris) must be conspicuously accepted in writing to bind foreign EU buyers.',
    whatIsMissed:
      'Several operational screens and T&Cs are English-only; jurisdiction acceptance must be logged with signer identity, IP, timestamp, and contract version hash.',
    requiredAction:
      'Provide French/English bilingual binding legal contracts, log clickwrap/DocuSign acceptance proofs, and enforce mandatory Art. L.441-9 invoice fields.',
  },
];

interface SecurityClearanceAndLegalExportPanelProps {
  supplierLegalForm: 'SASU' | 'SAS';
  supplierName: string;
  supplierSiren: string;
  supplierSiret: string;
  supplierRcs: string;
  supplierAddress: string;
}

export const SecurityClearanceAndLegalExportPanel: React.FC<
  SecurityClearanceAndLegalExportPanelProps
> = ({
  supplierLegalForm,
  supplierName,
  supplierSiren,
  supplierSiret,
  supplierRcs,
  supplierAddress,
}) => {
  const { user, googleSheetsAccessToken, connectGoogleSheets, isSigningIn } = useFirebase();

  const [viewMode, setViewMode] = useState<'clearance' | 'lawyer_judge'>('clearance');
  const [dossiers, setDossiers] = useState<ClearanceVerificationDossier[]>(INITIAL_CLEARANCE_DOSSIERS);
  const [gapStatuses, setGapStatuses] = useState<Record<string, 'OPEN' | 'IN_PROGRESS' | 'COUNSEL_VERIFIED'>>(() => {
    const init: Record<string, 'OPEN' | 'IN_PROGRESS' | 'COUNSEL_VERIFIED'> = {};
    LAWYER_JUDGE_LEGAL_GAPS.forEach((g) => {
      init[g.id] = 'OPEN';
    });
    return init;
  });
  const [tierFilter, setTierFilter] = useState<'ALL' | LegalGapItem['tier']>('ALL');

  // Clearance verification form state
  const [regime, setRegime] = useState<ClearanceRegime>('FRANCE_IGI1300');
  const [clientOrganization, setClientOrganization] = useState<string>('');
  const [sponsoringAuthority, setSponsoringAuthority] = useState<string>('');
  const [securityOfficerName, setSecurityOfficerName] = useState<string>('');
  const [securityOfficerEmail, setSecurityOfficerEmail] = useState<string>('');
  const [clearanceLevel, setClearanceLevel] = useState<string>(REGIME_OPTIONS.FRANCE_IGI1300.levels[0]);
  const [certificateOrRfvRef, setCertificateOrRfvRef] = useState<string>('');
  const [validUntil, setValidUntil] = useState<string>('2027-12-31');
  const [facilityClearanceHeld, setFacilityClearanceHeld] = useState<boolean>(false);
  const [needToKnowContractSigned, setNeedToKnowContractSigned] = useState<boolean>(false);
  const [nsaVerificationChannel, setNsaVerificationChannel] = useState<
    'NSA_WRITTEN_ATTESTATION' | 'RFV_CONFIRMED_BY_SECURITY_OFFICER' | 'PENDING_NSA_CONFIRMATION'
  >('PENDING_NSA_CONFIRMATION');
  const [isVerifying, setIsVerifying] = useState<boolean>(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  // Google Sheets & Word export state
  const [showSheetsConfirmModal, setShowSheetsConfirmModal] = useState<boolean>(false);
  const [isExportingSheets, setIsExportingSheets] = useState<boolean>(false);
  const [sheetsExportUrl, setSheetsExportUrl] = useState<string | null>(null);
  const [sheetsError, setSheetsError] = useState<string | null>(null);
  const [isExportingWord, setIsExportingWord] = useState<boolean>(false);

  const handleRegimeChange = (next: ClearanceRegime) => {
    setRegime(next);
    setClearanceLevel(REGIME_OPTIONS[next].levels[0]);
  };

  const handleVerifyClearance = async (e: React.FormEvent) => {
    e.preventDefault();
    setVerifyError(null);
    if (clientOrganization.trim().length < 2 || sponsoringAuthority.trim().length < 2) {
      setVerifyError('Provide both the Client Organization and the Sponsoring Authority / NSA.');
      return;
    }

    setIsVerifying(true);
    try {
      const res = await fetch('/api/governance/verify-clearance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          regime,
          clientOrganization,
          sponsoringAuthority,
          securityOfficerName,
          securityOfficerEmail,
          clearanceLevel,
          certificateOrRfvRef,
          validUntil,
          facilityClearanceHeld,
          needToKnowContractSigned,
          nsaVerificationChannel,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setVerifyError(data.error || 'Clearance verification failed.');
      } else if (data.dossier) {
        setDossiers((prev) => [data.dossier, ...prev]);
        setClientOrganization('');
        setSponsoringAuthority('');
        setSecurityOfficerName('');
        setSecurityOfficerEmail('');
        setCertificateOrRfvRef('');
      }
    } catch {
      setVerifyError('Network error reaching clearance verification endpoint.');
    } finally {
      setIsVerifying(false);
    }
  };

  const filteredGaps = useMemo(
    () =>
      tierFilter === 'ALL'
        ? LAWYER_JUDGE_LEGAL_GAPS
        : LAWYER_JUDGE_LEGAL_GAPS.filter((g) => g.tier === tierFilter),
    [tierFilter]
  );

  const verifiedClearanceCount = useMemo(
    () => dossiers.filter((d) => d.verificationStatus === 'VERIFIED_NEED_TO_KNOW_GRANTED').length,
    [dossiers]
  );

  const counselVerifiedGapsCount = useMemo(
    () => Object.values(gapStatuses).filter((s) => s === 'COUNSEL_VERIFIED').length,
    [gapStatuses]
  );

  // Explicit Confirmation -> Live Google Sheets API v4 Export
  const handleConfirmExportGoogleSheets = async () => {
    setSheetsError(null);
    setSheetsExportUrl(null);
    setIsExportingSheets(true);

    try {
      let token = googleSheetsAccessToken;
      if (!token) {
        token = await connectGoogleSheets();
      }
      if (!token) {
        setSheetsError('Google Sheets permission is required. Please sign in with Google to export.');
        setIsExportingSheets(false);
        return;
      }

      const dateTag = new Date().toISOString().slice(0, 10);
      const title = `AegisCore Legal Audit & Security Clearance Register (${dateTag})`;

      // 1. Create a 3-sheet workbook via Google Sheets API v4
      const createRes = await fetch('https://sheets.googleapis.com/v4/spreadsheets', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          properties: { title },
          sheets: [
            { properties: { title: 'Clearance_Verification' } },
            { properties: { title: 'Lawyer_Judge_Legal_Gaps' } },
            { properties: { title: 'Entity_Summary' } },
          ],
        }),
      });

      const created = await createRes.json();
      if (!createRes.ok || !created.spreadsheetId) {
        const apiErr = created?.error?.message || `Google Sheets API returned HTTP ${createRes.status}`;
        throw new Error(apiErr);
      }

      const spreadsheetId: string = created.spreadsheetId;
      const spreadsheetUrl: string =
        created.spreadsheetUrl || `https://docs.google.com/spreadsheets/d/${spreadsheetId}/edit`;

      // 2. Populate all 3 sheets with batchUpdate values
      const clearanceRows = [
        [
          'Dossier ID',
          'Verified UTC',
          'Regime',
          'Client Organization',
          'Sponsoring Authority',
          'Security Officer',
          'Clearance Level',
          'RFV / Cert Ref',
          'Valid Until',
          'HPM/FSC Held',
          'Need-to-Know Signed',
          'Verification Channel',
          'Adjudication Status',
          'Blocking Reasons',
          'SHA-256 Digest',
        ],
        ...dossiers.map((d) => [
          d.dossierId,
          d.verifiedAtUtc,
          d.regime,
          d.clientOrganization,
          d.sponsoringAuthority,
          `${d.securityOfficerName} (${d.securityOfficerEmail})`,
          d.clearanceLevel,
          d.certificateOrRfvRef || 'MISSING',
          d.validUntil,
          d.facilityClearanceHeld ? 'YES' : 'NO',
          d.needToKnowContractSigned ? 'YES' : 'NO',
          d.nsaVerificationChannel,
          d.verificationStatus,
          d.blockingReasons.join(' | ') || 'None',
          d.sha256Digest,
        ]),
      ];

      const legalGapRows = [
        [
          'Gap ID',
          'Risk Tier',
          'Legal Risk & Blind Spot',
          'Applicable Statutes / Regulations',
          'Judge & Opposing Counsel Perspective',
          'Current Gap Identified',
          'Required Remediation',
          'Review Status',
        ],
        ...LAWYER_JUDGE_LEGAL_GAPS.map((g) => [
          g.id,
          g.tier,
          g.title,
          g.statutes,
          g.judgePerspective,
          g.whatIsMissed,
          g.requiredAction,
          gapStatuses[g.id] || 'OPEN',
        ]),
      ];

      const entityRows = [
        ['Field', 'Recorded Value'],
        ['Exported At (UTC)', new Date().toISOString()],
        ['Legal Form', supplierLegalForm],
        ['Company Name', supplierName || 'NOT CONFIGURED'],
        ['SIREN', supplierSiren || 'NOT CONFIGURED'],
        ['SIRET', supplierSiret || 'NOT CONFIGURED'],
        ['RCS', supplierRcs || 'NOT CONFIGURED'],
        ['Registered Address', supplierAddress || 'NOT CONFIGURED'],
        ['Verified Clearance Dossiers', `${verifiedClearanceCount} / ${dossiers.length}`],
        ['Counsel-Verified Legal Gaps', `${counselVerifiedGapsCount} / ${LAWYER_JUDGE_LEGAL_GAPS.length}`],
      ];

      const updateRes = await fetch(
        `https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}/values:batchUpdate`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            valueInputOption: 'USER_ENTERED',
            data: [
              { range: 'Clearance_Verification!A1', values: clearanceRows },
              { range: 'Lawyer_Judge_Legal_Gaps!A1', values: legalGapRows },
              { range: 'Entity_Summary!A1', values: entityRows },
            ],
          }),
        }
      );

      if (!updateRes.ok) {
        const updErr = await updateRes.json().catch(() => ({}));
        throw new Error(updErr?.error?.message || `Failed to write spreadsheet rows (HTTP ${updateRes.status})`);
      }

      setSheetsExportUrl(spreadsheetUrl);
      setShowSheetsConfirmModal(false);
    } catch (err) {
      setSheetsError(
        err instanceof Error
          ? err.message
          : 'Unable to export to Google Sheets. Check Google Sign-In permissions or use the CSV download.'
      );
    } finally {
      setIsExportingSheets(false);
    }
  };

  // Offline CSV Export compatible with Google Sheets / Excel for air-gapped legal review
  const handleDownloadSheetsCsv = () => {
    const escapeCsv = (val: string) => `"${String(val).replace(/"/g, '""')}"`;
    const rows: string[][] = [
      ['SECTION', 'ID', 'TITLE / CLIENT', 'STATUTES / REGIME', 'STATUS', 'DETAILS / JUDGE REVIEW', 'REQUIRED ACTION / DIGEST'],
      ...dossiers.map((d) => [
        'SECURITY_CLEARANCE',
        d.dossierId,
        `${d.clientOrganization} (${d.clearanceLevel})`,
        `${d.regime} · ${d.sponsoringAuthority}`,
        d.verificationStatus,
        d.blockingReasons.join(' ; ') || 'All sponsor checks satisfied',
        `SHA-256: ${d.sha256Digest}`,
      ]),
      ...LAWYER_JUDGE_LEGAL_GAPS.map((g) => [
        'LEGAL_GAP_AUDIT',
        g.id,
        g.title,
        g.statutes,
        gapStatuses[g.id] || 'OPEN',
        `${g.judgePerspective} | Missed: ${g.whatIsMissed}`,
        g.requiredAction,
      ]),
    ];
    const csv = rows.map((r) => r.map(escapeCsv).join(',')).join('\n');
    const blob = new Blob([`\uFEFF${csv}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-Legal-Clearance-Audit-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Native Microsoft Word (.docx) Legal Memorandum & Clearance Dossier Export
  const handleExportWordDocx = async () => {
    setIsExportingWord(true);
    try {
      const dateStr = new Date().toISOString().slice(0, 10);
      const cellBorder = {
        top: { style: BorderStyle.SINGLE, size: 1, color: 'CBD5E1' },
        bottom: { style: BorderStyle.SINGLE, size: 1, color: 'CBD5E1' },
        left: { style: BorderStyle.SINGLE, size: 1, color: 'CBD5E1' },
        right: { style: BorderStyle.SINGLE, size: 1, color: 'CBD5E1' },
      };

      const makeCell = (text: string, bold = false) =>
        new TableCell({
          borders: cellBorder,
          children: [
            new Paragraph({
              children: [new TextRun({ text, bold, size: 18 })],
            }),
          ],
        });

      const clearanceTable = new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
          new TableRow({
            children: [
              makeCell('Dossier ID', true),
              makeCell('Client & Regime', true),
              makeCell('Clearance Level & RFV', true),
              makeCell('Status & Blocking Items', true),
              makeCell('SHA-256 Digest', true),
            ],
          }),
          ...dossiers.map(
            (d) =>
              new TableRow({
                children: [
                  makeCell(`${d.dossierId}\n${d.verifiedAtUtc.slice(0, 10)}`),
                  makeCell(`${d.clientOrganization}\n${d.regime}\nSponsor: ${d.sponsoringAuthority}`),
                  makeCell(
                    `${d.clearanceLevel}\nRFV: ${d.certificateOrRfvRef || 'MISSING'}\nValid Until: ${d.validUntil}\nHPM/FSC: ${d.facilityClearanceHeld ? 'Yes' : 'No'}`
                  ),
                  makeCell(
                    `${d.verificationStatus}\n${d.blockingReasons.length > 0 ? d.blockingReasons.join('; ') : 'Verified — Need-to-Know granted'}`
                  ),
                  makeCell(d.sha256Digest.slice(0, 28) + '...'),
                ],
              })
          ),
        ],
      });

      const legalGapTable = new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
          new TableRow({
            children: [
              makeCell('Risk & Statutes', true),
              makeCell('Judge & Counsel Scrutiny', true),
              makeCell('What Is Currently Missed', true),
              makeCell('Required Remediation & Status', true),
            ],
          }),
          ...LAWYER_JUDGE_LEGAL_GAPS.map(
            (g) =>
              new TableRow({
                children: [
                  makeCell(`${g.title}\n[${g.tier}]\n${g.statutes}`),
                  makeCell(g.judgePerspective),
                  makeCell(g.whatIsMissed),
                  makeCell(`${g.requiredAction}\nStatus: ${gapStatuses[g.id] || 'OPEN'}`),
                ],
              })
          ),
        ],
      });

      const doc = new Document({
        sections: [
          {
            children: [
              new Paragraph({
                heading: HeadingLevel.TITLE,
                alignment: AlignmentType.LEFT,
                children: [
                  new TextRun({
                    text: 'LEGAL COUNSEL MEMORANDUM, SECURITY CLEARANCE REGISTER & JUDICIAL RISK AUDIT',
                    bold: true,
                    size: 28,
                  }),
                ],
              }),
              new Paragraph({
                spacing: { after: 200 },
                children: [
                  new TextRun({
                    text: `Prepared: ${dateStr} | Entity: ${supplierName || `[UNREGISTERED ${supplierLegalForm}]`} | SIREN: ${supplierSiren || 'MISSING'} | SIRET: ${supplierSiret || 'MISSING'} | RCS: ${supplierRcs || 'MISSING'}`,
                    size: 19,
                    color: '475569',
                  }),
                ],
              }),
              new Paragraph({
                spacing: { after: 200 },
                children: [
                  new TextRun({
                    text: 'LEGAL NOTICE: This memorandum is structured for review by qualified corporate, defense-contract, and litigation counsel. Private SaaS software cannot query classified government clearance registries (DRSD, DGSI, NATO NOS, DCSA DISS); clearance status must be confirmed Sponsor-to-Sponsor via National Security Authorities or accredited Security Officers (Officier de Sécurité / FSO).',
                    italics: true,
                    size: 18,
                  }),
                ],
              }),
              new Paragraph({
                heading: HeadingLevel.HEADING_1,
                spacing: { before: 200, after: 120 },
                children: [
                  new TextRun({
                    text: 'Section 1 — Client Security Clearance Verification Register',
                    bold: true,
                    size: 24,
                  }),
                ],
              }),
              clearanceTable,
              new Paragraph({
                heading: HeadingLevel.HEADING_1,
                spacing: { before: 300, after: 120 },
                children: [
                  new TextRun({
                    text: 'Section 2 — Lawyer & Judge Review: 14 Legal Blind Spots & Mandatory Fixes',
                    bold: true,
                    size: 24,
                  }),
                ],
              }),
              legalGapTable,
              new Paragraph({
                heading: HeadingLevel.HEADING_1,
                spacing: { before: 300, after: 120 },
                children: [
                  new TextRun({
                    text: 'Section 3 — Legal Counsel & Officier de Sécurité Sign-Off',
                    bold: true,
                    size: 24,
                  }),
                ],
              }),
              new Paragraph({
                spacing: { after: 120 },
                children: [
                  new TextRun({
                    text: `Entity Address: ${supplierAddress || 'To be completed upon Kbis issuance'}`,
                    size: 19,
                  }),
                ],
              }),
              new Paragraph({
                children: [
                  new TextRun({
                    text: 'Avocat / External Legal Counsel Signature & Bar No.: ____________________________   Date: ______________',
                    size: 19,
                  }),
                ],
              }),
              new Paragraph({
                spacing: { before: 140 },
                children: [
                  new TextRun({
                    text: 'Officier de Sécurité (OS) / Facility Security Officer (FSO): _____________________   Date: ______________',
                    size: 19,
                  }),
                ],
              }),
            ],
          },
        ],
      });

      const blob = await Packer.toBlob(doc);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `AegisCore-Legal-Clearance-and-Judicial-Audit-${dateStr}.docx`;
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsExportingWord(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Action & Export Header */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="text-xs font-mono text-cyan-400">
            IGI 1300 (DRSD/DGSI) · NATO · EU 2013/488/EU · Lawyer &amp; Judge Audit · Google Sheets &amp; Microsoft Word (.docx)
          </div>
          <h3 className="text-base font-bold text-slate-100">
            Client Security Clearance Verification &amp; Lawyer / Judge Legal Gap Review
          </h3>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Verify sponsor-confirmed security clearances before handling sensitive defense/aero/maritime engagements, review all 14 legal blind spots from a lawyer and judge perspective, and export directly to Google Sheets or native Microsoft Word (.docx) for counsel.
          </p>
        </div>

        {/* Google Sheets + Word Export Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {!googleSheetsAccessToken ? (
            <button
              type="button"
              disabled={isSigningIn}
              onClick={() => void connectGoogleSheets()}
              className="inline-flex items-center gap-2.5 px-3.5 py-2 rounded-lg bg-white hover:bg-slate-100 text-slate-900 border border-slate-300 text-xs font-medium shadow-xs transition-colors whitespace-nowrap disabled:opacity-50"
            >
              <svg className="w-4 h-4 shrink-0" viewBox="0 0 48 48" aria-hidden="true">
                <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
                <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
                <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
                <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
              </svg>
              <span>{isSigningIn ? 'Connecting...' : 'Sign in with Google for Sheets'}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setSheetsError(null);
                setShowSheetsConfirmModal(true);
              }}
              className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" />
              <span>Export to Google Sheets</span>
            </button>
          )}

          <button
            type="button"
            disabled={isExportingWord}
            onClick={() => void handleExportWordDocx()}
            className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors disabled:opacity-50"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>{isExportingWord ? 'Building .docx...' : 'Export Word (.docx)'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadSheetsCsv}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>CSV (Offline)</span>
          </button>
        </div>
      </div>

      {/* Live Google Sheets Export Success / Error Banner */}
      {sheetsExportUrl && (
        <div className="p-3.5 rounded-lg bg-emerald-950/30 border border-emerald-800/70 flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="text-emerald-300 inline-flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>
              Exported 3 legal worksheets (Clearance Register, 14 Legal Gaps, Entity Summary) to Google Sheets.
            </span>
          </span>
          <a
            href={sheetsExportUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="text-cyan-300 hover:text-cyan-200 font-semibold inline-flex items-center gap-1 underline"
          >
            <span>Open Google Sheet</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      )}
      {sheetsError && (
        <div className="p-3.5 rounded-lg bg-rose-950/30 border border-rose-800/70 text-xs text-rose-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{sheetsError}</span>
        </div>
      )}

      {/* Segmented Switch: Security Clearance vs Lawyer & Judge Legal Audit */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
          <button
            type="button"
            onClick={() => setViewMode('clearance')}
            className={`px-3.5 py-1.5 rounded-md font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
              viewMode === 'clearance'
                ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Client Clearance Verification ({verifiedClearanceCount}/{dossiers.length} Verified)</span>
          </button>
          <button
            type="button"
            onClick={() => setViewMode('lawyer_judge')}
            className={`px-3.5 py-1.5 rounded-md font-medium inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
              viewMode === 'lawyer_judge'
                ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Gavel className="w-3.5 h-3.5" />
            <span>
              Lawyer &amp; Judge Audit: What You Missed ({counselVerifiedGapsCount}/{LAWYER_JUDGE_LEGAL_GAPS.length} Cleared)
            </span>
          </button>
        </div>

        {user && googleSheetsAccessToken && (
          <div className="text-[11px] font-mono text-emerald-400">
            Google Sheets ready · {user.email}
          </div>
        )}
      </div>

      {/* VIEW 1: CLIENT SECURITY CLEARANCE VERIFICATION */}
      {viewMode === 'clearance' && (
        <div className="space-y-6">
          <div className="p-4 rounded-lg bg-slate-950 border border-amber-800/60 space-y-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
              <Lock className="w-4 h-4 shrink-0" />
              <span>Mandatory Legal Boundary — Sponsor-to-Sponsor Verification Only</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              No private SaaS application can directly query classified national vetting databases (DRSD, DGSI, NATO NOS, EU Council Security Office, UKSV, DCSA DISS). This workflow enforces the legally required <strong>Sponsor-to-Sponsor Request for Visit (RFV)</strong> and <strong>Facility Security Clearance (HPM / FSC)</strong> gate, sealing every verification step with a SHA-256 audit hash before granting need-to-know access. Never upload classified documents into an unaccredited browser.
            </p>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            {/* Intake Form */}
            <form
              onSubmit={handleVerifyClearance}
              className="xl:col-span-5 space-y-3.5 border border-slate-800 rounded-lg p-5 bg-slate-950/50 text-xs"
            >
              <div className="border-b border-slate-800 pb-3">
                <h4 className="text-sm font-bold text-slate-100">
                  Log &amp; Verify Client Security Clearance
                </h4>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Automatically adjudicates Need-to-Know eligibility vs mandatory Hold/Block rules.
                </p>
              </div>

              <div className="space-y-1">
                <label className="text-slate-300 font-medium block">Clearance Regime / Authority</label>
                <select
                  value={regime}
                  onChange={(e) => handleRegimeChange(e.target.value as ClearanceRegime)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                >
                  {(Object.keys(REGIME_OPTIONS) as ClearanceRegime[]).map((key) => (
                    <option key={key} value={key}>
                      {REGIME_OPTIONS[key].label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Client / Contractor Entity</label>
                  <input
                    type="text"
                    value={clientOrganization}
                    onChange={(e) => setClientOrganization(e.target.value)}
                    placeholder="Ex. Airbus Defence / Naval Group"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Sponsoring Authority (NSA/DSA)</label>
                  <input
                    type="text"
                    value={sponsoringAuthority}
                    onChange={(e) => setSponsoringAuthority(e.target.value)}
                    placeholder={REGIME_OPTIONS[regime].authority}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Clearance Level</label>
                  <select
                    value={clearanceLevel}
                    onChange={(e) => setClearanceLevel(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  >
                    {REGIME_OPTIONS[regime].levels.map((lvl) => (
                      <option key={lvl} value={lvl}>
                        {lvl}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">RFV / Clearance Reference No.</label>
                  <input
                    type="text"
                    value={certificateOrRfvRef}
                    onChange={(e) => setCertificateOrRfvRef(e.target.value)}
                    placeholder="RFV-DRSD-2026-XXXX"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Officier de Sécurité / FSO Name</label>
                  <input
                    type="text"
                    value={securityOfficerName}
                    onChange={(e) => setSecurityOfficerName(e.target.value)}
                    placeholder="Full Name / Role"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">FSO / OS Official Email</label>
                  <input
                    type="email"
                    value={securityOfficerEmail}
                    onChange={(e) => setSecurityOfficerEmail(e.target.value)}
                    placeholder="os@authority.gouv.fr"
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Valid Until Date</label>
                  <input
                    type="date"
                    value={validUntil}
                    onChange={(e) => setValidUntil(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 font-mono text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-300 font-medium block">Verification Channel</label>
                  <select
                    value={nsaVerificationChannel}
                    onChange={(e) =>
                      setNsaVerificationChannel(
                        e.target.value as ClearanceVerificationDossier['nsaVerificationChannel']
                      )
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-100"
                  >
                    <option value="PENDING_NSA_CONFIRMATION">Pending NSA / OS Confirmation</option>
                    <option value="RFV_CONFIRMED_BY_SECURITY_OFFICER">RFV Confirmed by Security Officer</option>
                    <option value="NSA_WRITTEN_ATTESTATION">Written Attestation from NSA/DRSD</option>
                  </select>
                </div>
              </div>

              <div className="space-y-2 pt-1">
                <label className="flex items-start gap-2 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={facilityClearanceHeld}
                    onChange={(e) => setFacilityClearanceHeld(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900"
                  />
                  <span>Facility Security Clearance (HPM / FSC) verified for both contracting parties</span>
                </label>
                <label className="flex items-start gap-2 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={needToKnowContractSigned}
                    onChange={(e) => setNeedToKnowContractSigned(e.target.checked)}
                    className="mt-0.5 rounded border-slate-700 bg-slate-900"
                  />
                  <span>Security Aspects Letter (SAL / Annexe de Sécurité) &amp; Need-to-Know signed</span>
                </label>
              </div>

              {verifyError && <div className="text-rose-400">{verifyError}</div>}

              <button
                type="submit"
                disabled={isVerifying}
                className="w-full px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold transition-colors disabled:opacity-50"
              >
                {isVerifying ? 'Adjudicating & Sealing...' : 'Run Clearance Gate & Seal Audit Dossier'}
              </button>
            </form>

            {/* Verification Register */}
            <div className="xl:col-span-7 space-y-3">
              <div className="text-xs font-bold text-slate-200">
                Verified &amp; Held Security Clearance Dossiers ({dossiers.length})
              </div>
              <div className="space-y-3">
                {dossiers.map((d) => {
                  const isApproved = d.verificationStatus === 'VERIFIED_NEED_TO_KNOW_GRANTED';
                  const isExpired = d.verificationStatus === 'EXPIRED_BLOCKED';
                  return (
                    <div
                      key={d.dossierId}
                      className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <div className="font-bold text-slate-100">{d.clientOrganization}</div>
                          <div className="text-[11px] font-mono text-slate-400">
                            {d.dossierId} · {d.regime} · {d.clearanceLevel} · Valid until {d.validUntil}
                          </div>
                        </div>
                        <div
                          className={`font-mono text-[11px] font-semibold inline-flex items-center gap-1 ${
                            isApproved
                              ? 'text-emerald-400'
                              : isExpired
                              ? 'text-rose-400'
                              : 'text-amber-300'
                          }`}
                        >
                          {isApproved ? (
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          ) : isExpired ? (
                            <XCircle className="w-3.5 h-3.5" />
                          ) : (
                            <AlertTriangle className="w-3.5 h-3.5" />
                          )}
                          <span>{d.verificationStatus.replace(/_/g, ' ')}</span>
                        </div>
                      </div>

                      <div className="text-[11px] text-slate-300">
                        Sponsor: <span className="text-slate-100">{d.sponsoringAuthority}</span> · RFV:{' '}
                        <span className="font-mono text-cyan-300">{d.certificateOrRfvRef || 'MISSING'}</span> · HPM/FSC:{' '}
                        <span className="font-mono">{d.facilityClearanceHeld ? 'YES' : 'NO'}</span>
                      </div>

                      {d.blockingReasons.length > 0 && (
                        <ul className="space-y-1 text-[11px] text-amber-200 pt-1 border-t border-slate-800/80">
                          {d.blockingReasons.map((reason, idx) => (
                            <li key={idx}>• {reason}</li>
                          ))}
                        </ul>
                      )}

                      <div className="text-[10px] font-mono text-slate-500 pt-1 border-t border-slate-800/80 break-all">
                        SHA-256 Verification Trail: {d.sha256Digest}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 2: LAWYER & JUDGE AUDIT ("WHAT DID I MISS LEGALLY?") */}
      {viewMode === 'lawyer_judge' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {(
                [
                  { id: 'ALL', label: `All 14 Risks (${LAWYER_JUDGE_LEGAL_GAPS.length})` },
                  { id: 'CRIMINAL_PENAL', label: 'Criminal / Penal' },
                  { id: 'CLASSIFIED_EXPORT', label: 'Classified & Export' },
                  { id: 'COURT_CONTRACT', label: 'Court & Contract' },
                  { id: 'AI_PRIVACY_IP', label: 'AI, GDPR & IP' },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setTierFilter(f.id)}
                  className={`px-3 py-1.5 rounded-md font-medium whitespace-nowrap transition-colors ${
                    tierFilter === f.id
                      ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40 font-semibold'
                      : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <div className="text-[11px] font-mono text-slate-400">
              Export to Google Sheets or Word (.docx) above to send directly to external counsel.
            </div>
          </div>

          <div className="space-y-3">
            {filteredGaps.map((gap) => {
              const status = gapStatuses[gap.id] || 'OPEN';
              return (
                <div
                  key={gap.id}
                  className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 space-y-2.5 text-xs"
                >
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                    <div>
                      <div className="font-bold text-slate-100">{gap.title}</div>
                      <div className="text-[11px] font-mono text-cyan-300 mt-0.5">{gap.statutes}</div>
                    </div>
                    <select
                      aria-label={`Status for ${gap.title}`}
                      value={status}
                      onChange={(e) =>
                        setGapStatuses((prev) => ({
                          ...prev,
                          [gap.id]: e.target.value as 'OPEN' | 'IN_PROGRESS' | 'COUNSEL_VERIFIED',
                        }))
                      }
                      className={`px-2.5 py-1 rounded-md bg-slate-900 border font-mono text-[11px] shrink-0 ${
                        status === 'COUNSEL_VERIFIED'
                          ? 'border-emerald-700 text-emerald-300'
                          : status === 'IN_PROGRESS'
                          ? 'border-amber-700 text-amber-300'
                          : 'border-rose-800 text-rose-300'
                      }`}
                    >
                      <option value="OPEN">OPEN — UNMITIGATED</option>
                      <option value="IN_PROGRESS">IN PROGRESS WITH COUNSEL</option>
                      <option value="COUNSEL_VERIFIED">COUNSEL VERIFIED</option>
                    </select>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 pt-1">
                    <div className="space-y-1">
                      <div className="text-[11px] font-semibold text-amber-300 flex items-center gap-1">
                        <Gavel className="w-3.5 h-3.5 shrink-0" />
                        <span>How a Judge Will Scrutinize This</span>
                      </div>
                      <p className="text-slate-300 leading-relaxed">{gap.judgePerspective}</p>
                    </div>

                    <div className="space-y-1">
                      <div className="text-[11px] font-semibold text-rose-300 flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        <span>What Is Missed Today</span>
                      </div>
                      <p className="text-slate-300 leading-relaxed">{gap.whatIsMissed}</p>
                    </div>

                    <div className="space-y-1">
                      <div className="text-[11px] font-semibold text-emerald-400 flex items-center gap-1">
                        <Scale className="w-3.5 h-3.5 shrink-0" />
                        <span>Mandatory Legal Remediation</span>
                      </div>
                      <p className="text-slate-300 leading-relaxed">{gap.requiredAction}</p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* MANDATORY CONFIRMATION DIALOG BEFORE CREATING / WRITING TO GOOGLE SHEETS */}
      {showSheetsConfirmModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="sheets-export-confirm-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4"
        >
          <div className="w-full max-w-md rounded-xl bg-slate-900 border border-slate-700 p-6 space-y-4 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div className="space-y-1">
                <h4 id="sheets-export-confirm-title" className="text-sm font-bold text-slate-100">
                  Confirm Export to Google Sheets
                </h4>
                <p className="text-xs text-slate-400">
                  This will create a new spreadsheet in your Google account ({user?.email || 'signed-in Google account'}).
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowSheetsConfirmModal(false)}
                className="p-1 rounded-md text-slate-400 hover:text-white"
                aria-label="Cancel"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 text-xs text-slate-300">
              <div className="font-semibold text-slate-100">Worksheets to be created and populated:</div>
              <div className="font-mono text-[11px] text-slate-400">
                1. Clearance_Verification ({dossiers.length} dossier rows)
              </div>
              <div className="font-mono text-[11px] text-slate-400">
                2. Lawyer_Judge_Legal_Gaps ({LAWYER_JUDGE_LEGAL_GAPS.length} legal risk rows)
              </div>
              <div className="font-mono text-[11px] text-slate-400">
                3. Entity_Summary (SAS/SASU &amp; audit totals)
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowSheetsConfirmModal(false)}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={isExportingSheets}
                onClick={() => void handleConfirmExportGoogleSheets()}
                className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold disabled:opacity-50"
              >
                {isExportingSheets ? 'Creating Spreadsheet...' : 'Confirm & Export to Google Sheets'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
