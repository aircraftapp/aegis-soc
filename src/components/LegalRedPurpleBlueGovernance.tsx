import React, { useState } from 'react';
import {
  Scale,
  ShieldCheck,
  Swords,
  GitCompare,
  Shield,
  Users,
  FileCheck2,
  AlertTriangle,
  CheckCircle2,
  Download,
  Lock,
} from 'lucide-react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { RFC_IEEE_ISO_STANDARDS, STANDARDS_BODY_LABELS } from '../data/standardsComplianceMatrix';
import { RfcIeeeIsoStandardsMatrixPanel } from './RfcIeeeIsoStandardsMatrixPanel';

type JurisdictionId = 'EU_DORA_TIBER' | 'FR_LOI_GODFRAIN' | 'US_CFAA_NIST' | 'UK_CMA_CBEST';

interface LegalFrameworkDetail {
  id: JurisdictionId;
  shortLabel: string;
  jurisdiction: string;
  statuteTitle: string;
  criminalThreshold: string;
  mandatoryAuthorization: string;
  oversightBody: string;
  purpleTeamMandate: string;
  keyClauses: { clause: string; obligation: string }[];
}

const LEGAL_FRAMEWORKS: LegalFrameworkDetail[] = [
  {
    id: 'EU_DORA_TIBER',
    shortLabel: 'EU DORA / TIBER-EU',
    jurisdiction: 'European Union (Financial & Critical ICT)',
    statuteTitle: 'Regulation (EU) 2022/2554 (DORA Art. 26–27) & ECB TIBER-EU RTS',
    criminalThreshold:
      'Live-production testing without TLPT Authority sign-off breaches regulatory safe harbor and exposes testers to national cybercrime statutes.',
    mandatoryAuthorization:
      'Formal Red Team Test Plan (RTTP), Threat Intelligence report approval, and regulatory safe-harbor attestation coordinated with the national TLPT Authority (ECB / ACPR / AMF / BaFin).',
    oversightBody: 'European Central Bank (ECB), National Competent Authorities (ACPR, AMF, BaFin)',
    purpleTeamMandate:
      'Mandatory during the Closure Phase under DORA RTS & updated TIBER-EU: Red and Blue teams jointly replay TTPs to close SIEM/EDR telemetry gaps before final regulatory attestation.',
    keyClauses: [
      {
        clause: '3-Year Cadence (Art. 26)',
        obligation: 'Designated financial entities & critical ICT providers must execute live Threat-Led Penetration Testing (TLPT) at least once every 3 years.',
      },
      {
        clause: 'Three Formal Phases',
        obligation: 'Preparation (scoping CIFs & RTTP) → Testing (covert Red Team against blind SOC) → Closure (mandatory Purple Team replay & remediation attestation).',
      },
      {
        clause: 'Control Team (White Team)',
        obligation: 'Internal governance cell holding emergency kill-switch authority to halt live attacks if operational stability or business continuity is threatened.',
      },
      {
        clause: 'Evidence Chain of Custody',
        obligation: 'Red Team must log all C2 channels, implants, and credentials for secure handover during closure without exposing vulnerabilities.',
      },
    ],
  },
  {
    id: 'FR_LOI_GODFRAIN',
    shortLabel: 'France Code Pénal / PASSI',
    jurisdiction: 'France (OIV / OSE & Enterprise STAD)',
    statuteTitle: 'Code pénal Art. 323-1 to 323-8 (Loi Godfrain) & ANSSI PASSI Qualification',
    criminalThreshold:
      'Unauthorized access to an automated data system (STAD): 3 yrs prison + €100k fine (Art. 323-1); 5 yrs + €150k if data/system altered; 7 yrs + €300k for State personal-data systems.',
    mandatoryAuthorization:
      'Written Mandate (Mandat d’audit) signed by the legal owner of the STAD explicitly listing target CIDRs, test windows, and motif légitime (Art. 323-3-1 tool-possession defense).',
    oversightBody: 'ANSSI (Agence nationale de la sécurité des systèmes d’information) & Judicial Authorities',
    purpleTeamMandate:
      'ANSSI PASSI-qualified audits separate covert intrusion testing from collaborative SOC tuning; SOC must preserve forensic traceability (Chaîne de traçabilité) if a real intrusion occurs.',
    keyClauses: [
      {
        clause: 'Art. 323-1 (Intrusion)',
        obligation: 'Any unconsented access or remaining inside a STAD is a felony; exceeding written contract scope immediately revokes legal immunity.',
      },
      {
        clause: 'Art. 323-3-1 (Offensive Tools)',
        obligation: 'Possessing exploit kits or C2 frameworks is criminalized unless justified by a documented professional legitimate motive (motif légitime).',
      },
      {
        clause: 'ANSSI PASSI Qualification',
        obligation: 'Required for regulated OIV/OSE audits to certify strict methodology, ethical boundaries, and operational safety.',
      },
      {
        clause: 'SOC Deconfliction Mandate',
        obligation: 'Prevents Blue Team from filing criminal complaints or triggering external CERT/police escalation during authorized Red Team simulations.',
      },
    ],
  },
  {
    id: 'US_CFAA_NIST',
    shortLabel: 'US CFAA / NIST 800-115',
    jurisdiction: 'United States (Federal & Commercial)',
    statuteTitle: 'Computer Fraud and Abuse Act (18 U.S.C. § 1030) & NIST SP 800-115',
    criminalThreshold:
      'Federal felony liability for accessing a protected computer "without authorization" or "exceeding authorized access" (Van Buren v. United States scope boundaries).',
    mandatoryAuthorization:
      'Written Scope of Work (SOW), signed Rules of Engagement (RoE), and "Get-Out-of-Jail" authorization letter signed by an officer holding legal authority over target assets.',
    oversightBody: 'US DOJ / CISA / Federal Sector Risk Management Agencies (SRMAs)',
    purpleTeamMandate:
      'NIST SP 800-115 formalizes safe technical testing, post-exercise detection validation, and White Team deconfliction loops between Red Team operators and Blue Team SOC analysts.',
    keyClauses: [
      {
        clause: '18 U.S.C. § 1030(a)(2)',
        obligation: 'Verbal consent or permission from a non-officer employee is legally invalid; explicit written owner authorization is mandatory.',
      },
      {
        clause: 'NIST SP 800-115 Safety',
        obligation: 'Mandates pre-approved tactic boundaries (phishing, DoS limits, off-hours windows) and real-time operational safety guardrails.',
      },
      {
        clause: 'Third-Party Cloud Consent',
        obligation: 'Shared multi-tenant infrastructure and third-party SaaS endpoints remain strictly out-of-bounds without explicit provider authorization.',
      },
      {
        clause: 'White Team Escalation',
        obligation: 'Verifies whether SOC alerts correspond to authorized Red Team C2 timestamps before halting incident containment.',
      },
    ],
  },
  {
    id: 'UK_CMA_CBEST',
    shortLabel: 'UK CMA 1990 / CBEST',
    jurisdiction: 'United Kingdom (Financial & Critical National Infrastructure)',
    statuteTitle: 'Computer Misuse Act 1990 (Sections 1–3) & Bank of England CBEST / NCSC CHECK',
    criminalThreshold:
      'Criminalizes unauthorized access (s.1), access with intent to commit further offenses (s.2), and unauthorized acts impairing system operation (s.3).',
    mandatoryAuthorization:
      'Explicit written owner consent, CREST/CHECK certified testing team credentials, and Bank of England / FCA CBEST scoping charter for systemic institutions.',
    oversightBody: 'NCSC, Bank of England (PRA), Financial Conduct Authority (FCA)',
    purpleTeamMandate:
      'CBEST mandates structured post-test threat-actor replay sessions so Blue Team SOC engineers harden telemetry and response playbooks directly against observed TTPs.',
    keyClauses: [
      {
        clause: 'CMA Sections 1–3 Consent',
        obligation: 'Lawfulness rests entirely on documented consent from the legal system controller prior to any active reconnaissance or exploitation.',
      },
      {
        clause: 'Section 3A (Tooling)',
        obligation: 'Supplying or obtaining offensive cyber tooling requires documented legitimate testing authority.',
      },
      {
        clause: 'CBEST Threat Intelligence',
        obligation: 'Scenarios must derive from accredited Threat Intelligence providers modeling realistic sector adversaries.',
      },
      {
        clause: 'Board-Level Attestation',
        obligation: 'Remediation plans and residual risk acceptance must be signed off by executive risk committees.',
      },
    ],
  },
];

const COMMAND_SOC_TEAMS = [
  {
    team: 'Red Team',
    role: 'Authorized Adversary Emulation',
    color: 'text-rose-400',
    icon: Swords,
    visibility: 'Knows scope & RoE; operates covertly against production CIFs',
    legalMandate:
      'Strictly bound by signed Rules of Engagement (RoE), written Mandate, and CIDR/business-unit exclusions. Logs every command, C2 beacon, and credential for clean teardown.',
  },
  {
    team: 'Blue Team (SOC)',
    role: 'Continuous Detection, Containment & Forensics',
    color: 'text-sky-400',
    icon: Shield,
    visibility: 'Initially blind during covert TLPT exercises to measure real MTTD/MTTC',
    legalMandate:
      'Monitors live SIEM/EDR/NDR telemetry, executes containment playbooks, and maintains court-admissible Chain of Custody (SHA-256 / Ed25519) for real criminal referrals.',
  },
  {
    team: 'Purple Team',
    role: 'Joint Detection Engineering & Gap Closure',
    color: 'text-purple-400',
    icon: GitCompare,
    visibility: 'Full shared visibility across Red TTPs and Blue SIEM/EDR rules',
    legalMandate:
      'Mandated under DORA RTS & TIBER-EU closure phase. Replays offensive techniques side-by-side with SOC analysts to verify Sigma/Suricata/eBPF rule coverage.',
  },
  {
    team: 'Control / White Team',
    role: 'Legal Governance, Deconfliction & Kill-Switch',
    color: 'text-amber-400',
    icon: Users,
    visibility: 'Full oversight of both Red Team schedule and Blue Team SOC escalations',
    legalMandate:
      'Holds legal safe-harbor letters, liaises with regulators (ANSSI/ECB/ACPR), deconflicts real incidents from exercises, and exercises instant Stop-Test kill-switch authority.',
  },
];

interface RoeGateItem {
  id: string;
  label: string;
  citation: string;
  verified: boolean;
}

const INITIAL_ROE_GATES: RoeGateItem[] = [
  {
    id: 'roe-mandate',
    label: 'Written Owner Authorization & Signed Mandate on File',
    citation: 'Code pénal Art. 323-1 · CFAA 18 U.S.C. § 1030 · CMA s.1',
    verified: true,
  },
  {
    id: 'roe-scope',
    label: 'In-Bounds CIDRs & Out-of-Bounds Life-Critical / Third-Party Exclusions Locked',
    citation: 'DORA Art. 26 RTTP · NIST SP 800-115 § 3.2',
    verified: true,
  },
  {
    id: 'roe-killswitch',
    label: 'Control (White) Team 24/7 Encrypted Deconfliction & Emergency Kill-Switch Verified',
    citation: 'TIBER-EU Control Team Mandate',
    verified: true,
  },
  {
    id: 'roe-safeharbor',
    label: 'Regulatory / Law-Enforcement Safe-Harbor ("Get-Out-of-Jail") Letter Counter-Signed',
    citation: 'DORA TLPT Authority · ANSSI PASSI',
    verified: true,
  },
  {
    id: 'roe-custody',
    label: 'Forensic Logging & Evidence Chain-of-Custody (SHA-256) Armed for Closure & Purple Replay',
    citation: 'DORA RTS Closure Phase · ISO/IEC 27037',
    verified: true,
  },
];

export const LegalRedPurpleBlueGovernance: React.FC = () => {
  const [selectedJurisdiction, setSelectedJurisdiction] =
    useState<JurisdictionId>('EU_DORA_TIBER');
  const [roeGates, setRoeGates] = useState<RoeGateItem[]>(INITIAL_ROE_GATES);
  const [exportMessage, setExportMessage] = useState<string | null>(null);

  const activeLaw =
    LEGAL_FRAMEWORKS.find((f) => f.id === selectedJurisdiction) || LEGAL_FRAMEWORKS[0];
  const verifiedGatesCount = roeGates.filter((g) => g.verified).length;
  const allGatesVerified = verifiedGatesCount === roeGates.length;

  const toggleGate = (id: string) => {
    setRoeGates((prev) =>
      prev.map((g) => (g.id === id ? { ...g, verified: !g.verified } : g))
    );
  };

  const handleExportRoeCharterPdf = () => {
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const charterId = `AEGIS-ROE-${activeLaw.id}-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`;

    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, 210, 28, 'F');
    doc.setTextColor(248, 250, 252);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.text('AegisCore Command SOC — Legal Rules of Engagement (RoE) Charter', 14, 12);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(148, 163, 184);
    doc.text(`Jurisdiction: ${activeLaw.statuteTitle}`, 14, 19);
    doc.text(`Charter ID: ${charterId}  |  Issued: ${nowUtc}`, 14, 24);

    autoTable(doc, {
      startY: 34,
      head: [['Legal Governance Field', 'Binding Requirement']],
      body: [
        ['Applicable Statutory Regime', activeLaw.statuteTitle],
        ['Jurisdiction', activeLaw.jurisdiction],
        ['Oversight Authority', activeLaw.oversightBody],
        ['Statutory Risk Threshold', activeLaw.criminalThreshold],
        ['Mandatory Authorization', activeLaw.mandatoryAuthorization],
        ['Purple Team Closure Mandate', activeLaw.purpleTeamMandate],
      ],
      theme: 'grid',
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 8.5 },
      bodyStyles: { fontSize: 8, textColor: [30, 41, 59] },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 50 } },
      margin: { left: 14, right: 14 },
    });

    const y2 =
      ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 110) + 8;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(15, 23, 42);
    doc.text('Four-Team Command SOC Separation Doctrine', 14, y2);

    autoTable(doc, {
      startY: y2 + 3,
      head: [['Team', 'Operational Role', 'Visibility & Legal Mandate']],
      body: COMMAND_SOC_TEAMS.map((t) => [t.team, t.role, `${t.visibility}. ${t.legalMandate}`]),
      theme: 'striped',
      headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252], fontSize: 8 },
      bodyStyles: { fontSize: 7.5, textColor: [30, 41, 59] },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 32 }, 1: { cellWidth: 42 } },
      margin: { left: 14, right: 14 },
    });

    const y3 =
      ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 185) + 8;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(15, 23, 42);
    doc.text(`Pre-Flight Legal Authorization Checklist (${verifiedGatesCount}/${roeGates.length} Verified)`, 14, y3);

    autoTable(doc, {
      startY: y3 + 3,
      head: [['Status', 'Legal Gate Requirement', 'Statutory Reference']],
      body: roeGates.map((g) => [g.verified ? 'VERIFIED' : 'PENDING', g.label, g.citation]),
      theme: 'grid',
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 8 },
      bodyStyles: { fontSize: 7.5, textColor: [30, 41, 59] },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 22, halign: 'center' } },
      margin: { left: 14, right: 14 },
    });

    const y4 =
      ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 235) + 8;
    const keyStandards = RFC_IEEE_ISO_STANDARDS.filter((s) =>
      [
        'rfc-6811-8481',
        'rfc-8446',
        'rfc-3161',
        'rfc-8032',
        'ieee-802-1ae',
        'ieee-1588',
        'ieee-1686',
        'iso-27001',
        'iso-27035',
        'iso-27037',
        'iso-19790',
        'iso-62443',
      ].includes(s.id)
    );
    if (y4 > 250) doc.addPage();
    const startStdY = y4 > 250 ? 20 : y4;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(15, 23, 42);
    doc.text('Normative IETF RFC, IEEE & ISO/IEC Legal Controls Mapped to RoE', 14, startStdY);
    autoTable(doc, {
      startY: startStdY + 3,
      head: [['Standard', 'Body', 'Control Scope', 'Legal / Regulatory Basis']],
      body: keyStandards.map((s) => [
        s.code,
        STANDARDS_BODY_LABELS[s.body],
        s.title,
        s.legalBasis,
      ]),
      theme: 'grid',
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.5 },
      bodyStyles: { fontSize: 7, textColor: [30, 41, 59] },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 30 }, 1: { cellWidth: 20 } },
      margin: { left: 14, right: 14 },
    });

    doc.save(`aegiscore-legal-roe-charter-${activeLaw.id.toLowerCase()}.pdf`);
    setExportMessage(`Exported Legal RoE Charter PDF with RFC/IEEE/ISO Matrix (${activeLaw.shortLabel})`);
    window.setTimeout(() => setExportMessage(null), 4000);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <Scale className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span className="text-amber-400 font-semibold">
              Legal Red · Purple · Blue Team Command SOC Governance
            </span>
            <span aria-hidden="true">·</span>
            <span>DORA TLPT / TIBER-EU · Loi Godfrain · CFAA · CMA 1990</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Statutory Authorization, Four-Team Separation &amp; Rules of Engagement (RoE)
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Offensive adversary emulation mirrors criminal intrusion statutes unless backed by explicit written owner mandates, scope boundaries, Control (White) Team kill-switch deconfliction, and mandatory Purple Team closure verification.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportRoeCharterPdf}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5 text-amber-400" />
          Export Legal RoE Charter PDF
        </button>
      </div>

      {exportMessage && (
        <div className="flex items-center gap-2 text-xs text-emerald-400 font-medium">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{exportMessage}</span>
        </div>
      )}

      {/* Jurisdiction Selector Tabs */}
      <div className="space-y-4">
        <div
          role="tablist"
          aria-label="Legal jurisdictions for Red, Purple, and Blue Team SOC operations"
          className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg w-fit"
        >
          {LEGAL_FRAMEWORKS.map((fw) => (
            <button
              key={fw.id}
              role="tab"
              aria-selected={selectedJurisdiction === fw.id}
              type="button"
              onClick={() => setSelectedJurisdiction(fw.id)}
              className={`px-3 py-1.5 rounded-md text-xs font-mono transition-colors whitespace-nowrap cursor-pointer ${
                selectedJurisdiction === fw.id
                  ? 'bg-slate-800 text-amber-300 font-semibold border border-amber-500/40'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {fw.shortLabel}
            </button>
          ))}
        </div>

        {/* Active Legal Framework Briefing Card */}
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <div className="text-[11px] font-mono text-slate-400">{activeLaw.jurisdiction}</div>
              <h3 className="text-sm font-bold text-slate-100 mt-0.5">{activeLaw.statuteTitle}</h3>
            </div>
            <div className="text-[11px] font-mono text-cyan-300">
              Oversight: {activeLaw.oversightBody}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
              <div className="text-[11px] font-mono text-rose-400 font-semibold flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                Statutory Criminal Threshold
              </div>
              <p className="text-slate-300 leading-relaxed">{activeLaw.criminalThreshold}</p>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
              <div className="text-[11px] font-mono text-emerald-400 font-semibold flex items-center gap-1.5">
                <FileCheck2 className="w-3.5 h-3.5 shrink-0" />
                Mandatory Legal Safe Harbor
              </div>
              <p className="text-slate-300 leading-relaxed">{activeLaw.mandatoryAuthorization}</p>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1">
              <div className="text-[11px] font-mono text-purple-400 font-semibold flex items-center gap-1.5">
                <GitCompare className="w-3.5 h-3.5 shrink-0" />
                Purple &amp; Blue Team Mandate
              </div>
              <p className="text-slate-300 leading-relaxed">{activeLaw.purpleTeamMandate}</p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            {activeLaw.keyClauses.map((item) => (
              <div
                key={item.clause}
                className="flex flex-col gap-0.5 text-xs bg-slate-900/60 border border-slate-800/80 rounded-lg px-3 py-2.5"
              >
                <span className="font-mono font-semibold text-cyan-300">{item.clause}</span>
                <span className="text-slate-300 leading-relaxed">{item.obligation}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Four-Team Command SOC Separation Matrix */}
      <div className="space-y-2.5">
        <div className="text-xs font-semibold text-slate-200">
          Command SOC Four-Team Legal &amp; Operational Separation Doctrine
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {COMMAND_SOC_TEAMS.map((t) => {
            const IconComp = t.icon;
            return (
              <div
                key={t.team}
                className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2 flex flex-col justify-between"
              >
                <div className="space-y-1.5">
                  <div className={`flex items-center justify-between text-xs font-bold ${t.color}`}>
                    <span>{t.team}</span>
                    <IconComp className="w-4 h-4 shrink-0" />
                  </div>
                  <div className="text-[11px] font-semibold text-slate-200">{t.role}</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{t.legalMandate}</p>
                </div>
                <div className="pt-2 border-t border-slate-800 text-[11px] font-mono text-slate-500">
                  Visibility: <span className="text-slate-300">{t.visibility}</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Interactive Pre-Flight Rules of Engagement (RoE) Authorization Gate */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
            <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>Pre-Flight Rules of Engagement (RoE) Legal Gate</span>
          </div>
          <span
            className={`text-xs font-mono font-semibold tabular-nums ${
              allGatesVerified ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {allGatesVerified
              ? `AUTHORIZED FOR LIVE EXERCISE (${verifiedGatesCount}/${roeGates.length} Gates)`
              : `HOLD — ${roeGates.length - verifiedGatesCount} Legal Gate(s) Pending`}
          </span>
        </div>

        <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-lg">
          {roeGates.map((gate) => (
            <button
              key={gate.id}
              type="button"
              onClick={() => toggleGate(gate.id)}
              className="w-full px-3.5 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-900/70 transition-colors cursor-pointer"
            >
              <div className="flex items-start gap-2.5 min-w-0">
                {gate.verified ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-200">{gate.label}</div>
                  <div className="text-[11px] font-mono text-slate-500 mt-0.5">{gate.citation}</div>
                </div>
              </div>
              <span
                className={`text-[11px] font-mono font-semibold shrink-0 ${
                  gate.verified ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {gate.verified ? 'Verified' : 'Pending'}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* Normative IETF RFC, IEEE & ISO/IEC Governance Traceability */}
      <RfcIeeeIsoStandardsMatrixPanel
        compact
        title="Normative RFC, IEEE & ISO/IEC Controls Governing Red / Purple / Blue Operations"
        subtitle="Authoritative legal traceability mapping IETF routing/crypto RFCs, IEEE OT/time/link standards, and ISO/IEC 27001/27035/27037/62443 requirements to authorized adversary emulation and SOC defense."
      />
    </section>
  );
};
