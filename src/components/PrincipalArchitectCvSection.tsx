import React, { useEffect, useState } from 'react';
import {
  Award,
  CheckCircle2,
  Cpu,
  Download,
  ExternalLink,
  Eye,
  FileText,
  Landmark,
  Lock,
  Network,
  Shield,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { useI18n } from '../i18n/translations';

interface PrincipalArchitectCvSectionProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
}

type DomainFilter = 'all' | 'vimana_rd' | 'banking' | 'defence_eu' | 'ot_aerospace';

const CV_PDF_PATH = '/assets/aistudio/CV-Uday-MOORJANI-PAM-Architect-EN_V3_35bdf099.pdf';

interface ArchitectMilestone {
  id: string;
  domain: Exclude<DomainFilter, 'all'>;
  period: string;
  organization: string;
  role: string;
  location: string;
  highlights: string[];
  stack: string[];
  launchTab: AppNavTab;
  launchLabel: string;
}

const ARCHITECT_MILESTONES: ArchitectMilestone[] = [
  {
    id: 'vimana-rd',
    domain: 'vimana_rd',
    period: 'Sept 2023 → Present',
    organization: 'VIMANA SYSTEMS Ltd',
    role: 'Principal Cybersecurity Expert — IAM/PAM Strategy & Sovereign R&D',
    location: 'France · EU',
    highlights: [
      'Built Post-Quantum HSM-as-a-Service for transactional contract signing in project finance',
      'Built Unified IT/OT Security Operations Center & bidirectional OT↔IT Protocol Rupture Gateway',
      'Built Post-Quantum Enterprise Messenger for secure messaging & file sharing among clearance personnel',
      'Defined NIS2 / ISO 27001 / NIST IAM/PAM roadmaps for European central bank & critical infrastructure operators',
    ],
    stack: ['OpenBSD PF', 'FreeBSD', 'Post-Quantum HSM', 'ISA 62443', 'OpenCTI', 'CyberArk', 'NSX-T'],
    launchTab: 'threat_intel',
    launchLabel: 'Open D3 ASN→BSD Map',
  },
  {
    id: 'hexagone',
    domain: 'vimana_rd',
    period: 'May 2025 → Oct 2025',
    organization: 'ÉCOLE HEXAGONE (via Vimana Systems)',
    role: 'IAM/PAM & Zero Trust Security Architecture Instructor',
    location: 'Versailles, FR',
    highlights: [
      'Bachelor & Master cybersecurity/DevSecOps instruction covering PAM, ZTNA, Vault & CI/CD secrets security',
      'Hands-on sovereign firewall & observability labs using OPNsense, Kubernetes, Terraform, Grafana & Prometheus',
    ],
    stack: ['Zero Trust', 'OPNsense', 'ZTNA', 'Vault', 'Kubernetes', 'Terraform', 'GitLab CE'],
    launchTab: 'soar',
    launchLabel: 'Open Tri-Team IAM/PAM Lab',
  },
  {
    id: 'tdf-defence',
    domain: 'defence_eu',
    period: 'Jan 2023 → Jul 2023',
    organization: 'TDF — Télédiffusion de France (OIV)',
    role: 'Cybersecurity Consultant — National Defence Identity & Access Security',
    location: 'Romainville, FR',
    highlights: [
      'Identity and privileged access security for classified Defence telecom infrastructure under LPM regulations',
      'Privileged access risk analysis (EBIOS-RM), CERT coordination & ANSSI compliance for critical systems',
    ],
    stack: ['LPM / ANSSI', 'EBIOS-RM', 'Stormshield', 'OT Security', 'TheHive', 'OpenStack'],
    launchTab: 'nis2_recyf',
    launchLabel: 'Open LPM & NIS2 Hub',
  },
  {
    id: 'cjeu-lux',
    domain: 'defence_eu',
    period: 'Oct 2021 → Jan 2022',
    organization: 'Court of Justice of the European Union',
    role: 'Security Architect — Multi-DC Identity & Privileged Access',
    location: 'Luxembourg',
    highlights: [
      'Multi-datacenter identity architecture with granular privileged access controls & VXLAN/GENEVE micro-segmentation',
      'Identity-aware security integration across VMware NSX-T, Palo Alto, Check Point, F5 WAF & BGP fabrics',
    ],
    stack: ['VMware NSX-T', 'VXLAN/GENEVE', 'BGP', 'Palo Alto', 'Check Point', 'F5 WAF'],
    launchTab: 'routing_protocols',
    launchLabel: 'Open BGP & ECMP Hub',
  },
  {
    id: 'bnp-bp2i',
    domain: 'banking',
    period: 'Dec 2017 → Mar 2019',
    organization: 'BNP PARIBAS BP2I',
    role: 'IAM/PAM Project Manager & Banking SOC Technical Lead (40+ Engineers)',
    location: 'Paris, FR',
    highlights: [
      'Coordinated privileged access for 234 critical banking network device upgrades with zero SWIFT downtime',
      'Led 40+ engineer Banking SOC monitoring 5,000+ security devices, PKI lifecycle & privileged incident response',
    ],
    stack: ['SWIFT / SIIV', 'Cisco Nexus', 'VMware NSX-T', 'Fortinet', 'Palo Alto', 'F5 BIG-IP'],
    launchTab: 'overview',
    launchLabel: 'Open Sovereign SOC',
  },
  {
    id: 'loomis-xtreme',
    domain: 'banking',
    period: 'Mar 2019 → Sept 2021',
    organization: 'LOOMIS SASU & XTREME SAS',
    role: 'Interim PAM Security Manager & Military Open-Source PAM Architect',
    location: 'France (National)',
    highlights: [
      'Designed open-source PAM architecture as CyberArk alternative for military & defence requirements',
      'Deployed FreeIPA & Keycloak privileged access controls protecting SWIFT & SEPA banking flows',
    ],
    stack: ['FreeIPA', 'Keycloak', 'CyberArk', 'SWIFT GPI', 'SEPA', 'FreeBSD', 'MITRE ATT&CK'],
    launchTab: 'ztna',
    launchLabel: 'Open ZTNA & PAM Access',
  },
  {
    id: 'air-liquide-airbus',
    domain: 'ot_aerospace',
    period: 'Mar 2022 → Dec 2022',
    organization: 'AIR LIQUIDE & AIRBUS (via Capgemini)',
    role: 'Enterprise OT/ICS Identity Architect & Aerospace IAM/PAM Manager',
    location: 'Paris & Toulouse, FR',
    highlights: [
      'Architected ISO 62443 / ISA 62443 IT/OT identity segmentation and SCADA/ModBus privileged access controls',
      'End-to-end ownership of aerospace IAM/PAM, MFA, SSO & PKI certificate lifecycle across IT & industrial zones',
    ],
    stack: ['ISA 62443', 'Nozomi Networks', 'OT/ICS/SCADA', 'ModBus', 'PKI / MFA', 'Palo Alto'],
    launchTab: 'architecture',
    launchLabel: 'Open HLD/LLD Architecture',
  },
  {
    id: 'vinci-global',
    domain: 'ot_aerospace',
    period: 'Nov 2016 → May 2017',
    organization: 'VINCI CONSTRUCTION SI',
    role: 'Enterprise IAM/PAM Transformation Consultant',
    location: 'Paris · 5 Continents',
    highlights: [
      'Architected global IAM/PAM governance for 185,000 users across 5 continents with FreeIPA, Keycloak & BGP/NSX',
    ],
    stack: ['185k Users', 'FreeIPA', 'Keycloak', 'Cisco Nexus 7000', 'F5 BIG-IP', 'Azure'],
    launchTab: 'overview',
    launchLabel: 'Open Graphics Studio',
  },
];

const CERTIFICATIONS = [
  { year: '2025', title: 'ANSSI Regulations', loc: 'Paris' },
  { year: '2025', title: 'OpenBSD Advanced Implementation', loc: 'Luxembourg' },
  { year: '2024', title: 'CISSP — (ISC)²', loc: 'La Défense' },
  { year: '2024', title: 'ISO 27001 Lead Implementer', loc: 'La Défense' },
  { year: '2022', title: 'Nozomi Certified OT/ICS/SCADA Engineer', loc: 'La Défense' },
  { year: '2017', title: 'Check Point R72/R80 Admin & Troubleshooting', loc: 'La Défense' },
];

export const PrincipalArchitectCvSection: React.FC<PrincipalArchitectCvSectionProps> = ({
  onLaunchApp,
}) => {
  const { lang } = useI18n();
  const [domainFilter, setDomainFilter] = useState<DomainFilter>('all');
  const [isCvModalOpen, setIsCvModalOpen] = useState<boolean>(false);

  useEffect(() => {
    if (!isCvModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsCvModalOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isCvModalOpen]);

  const visibleMilestones =
    domainFilter === 'all'
      ? ARCHITECT_MILESTONES
      : ARCHITECT_MILESTONES.filter((m) => m.domain === domainFilter);

  return (
    <section
      id="principal-architect"
      className="py-16 sm:py-20 border-t border-slate-800/80 bg-slate-950"
    >
      <div className="max-w-7xl mx-auto px-4 sm:px-6 space-y-10">
        {/* Top Principal Architect Banner */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-3 max-w-3xl">
            <div className="inline-flex flex-wrap items-center gap-2 text-[11px] font-mono uppercase tracking-wider text-cyan-400">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>
                {lang === 'fr'
                  ? 'Architecte Principal & Fondateur · VIMANA SYSTEMS Ltd'
                  : 'Principal Architect & Founder · VIMANA SYSTEMS Ltd'}
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-emerald-400">CISSP · ISO 27001 · OpenBSD 2025 · ANSSI 2025</span>
            </div>

            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
              Uday Moorjani —{' '}
              <span className="text-cyan-400">
                {lang === 'fr'
                  ? 'Architecte PAM / IAM & Infrastructures Souveraines'
                  : 'Privileged Access Management & Sovereign Security Architect'}
              </span>
            </h2>

            <p className="text-sm text-slate-300 leading-relaxed">
              {lang === 'fr'
                ? 'Plus de 20 ans d’expertise en cybersécurité critique (Banque Centrale, SWIFT/SEPA, Défense LPM/ANSSI, Cour de Justice de l’UE, Aéronautique & OT/ICS ISA 62443). Concepteur de ZeroTrustBSD, de passerelles de rupture protocolaire IT/OT, de HSM-as-a-Service Post-Quantique et de messageries souveraines PQC.'
                : '20+ years of critical infrastructure cybersecurity leadership across Central Banking, SWIFT/SEPA, National Defence (LPM/ANSSI), EU Judicial Institutions, Aerospace, and OT/ICS (ISA 62443). Architect of ZeroTrustBSD, Post-Quantum HSM-as-a-Service, bidirectional IT/OT Protocol Rupture Gateways, and PQC Enterprise Messaging.'}
            </p>

            {/* Key Quantitative Track Record */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
              {[
                { val: '20+ yrs', label: lang === 'fr' ? 'PAM / IAM & Cyber' : 'PAM / IAM & Cyber' },
                { val: '185,000', label: lang === 'fr' ? 'Identités / 5 Continents' : 'Users / 5 Continents' },
                { val: '234 / 0ms', label: lang === 'fr' ? 'Upgrade SWIFT Zéro Coupure' : 'Zero-Downtime SWIFT' },
                { val: '5,000+', label: lang === 'fr' ? 'Équipements SOC Supervisés' : 'SOC Devices Led (40+ Eng)' },
              ].map((kpi) => (
                <div
                  key={kpi.label}
                  className="bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5"
                >
                  <div className="text-base sm:text-lg font-mono font-bold text-slate-100 tabular-nums">
                    {kpi.val}
                  </div>
                  <div className="text-[11px] text-slate-400">{kpi.label}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Direct CV Preview & Download Actions */}
          <div className="flex flex-col sm:flex-row lg:flex-col gap-2.5 shrink-0 lg:w-64">
            <button
              type="button"
              onClick={() => setIsCvModalOpen(true)}
              className="w-full px-4 py-2.5 rounded-xl bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
            >
              <Eye className="w-4 h-4 shrink-0" />
              <span>{lang === 'fr' ? 'Consulter le CV Architecte (PDF)' : 'Preview Executive CV (PDF)'}</span>
            </button>

            <a
              href={CV_PDF_PATH}
              download="CV-Uday-MOORJANI-PAM-Architect-EN_V3.pdf"
              className="w-full px-4 py-2.5 rounded-xl bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-100 font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors"
            >
              <Download className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{lang === 'fr' ? 'Télécharger le CV PDF' : 'Download Full CV PDF'}</span>
            </a>

            <button
              type="button"
              onClick={() => onLaunchApp('threat_intel')}
              className="w-full px-4 py-2.5 rounded-xl bg-emerald-950/50 hover:bg-emerald-900/60 border border-emerald-700/70 text-emerald-200 font-mono text-[11px] font-semibold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
            >
              <Network className="w-3.5 h-3.5 shrink-0" />
              <span>{lang === 'fr' ? 'Ouvrir Carte D3 ASN→BSD' : 'Launch D3 ASN→BSD Map'}</span>
            </button>

            <div className="text-[11px] font-mono text-slate-500 text-center pt-1">
              FR (Native) · EN (Native) · EU Mobility
            </div>
          </div>
        </div>

        {/* Verified Certifications Strip */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-2.5">
          {CERTIFICATIONS.map((cert) => (
            <div
              key={`${cert.year}-${cert.title}`}
              className="bg-slate-900/80 border border-slate-800 rounded-xl p-3 flex flex-col justify-between gap-1.5"
            >
              <div className="flex items-center justify-between text-[10.5px] font-mono">
                <span className="text-emerald-400 font-bold">{cert.year}</span>
                <Award className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              </div>
              <div className="text-xs font-semibold text-slate-100 leading-snug">{cert.title}</div>
              <div className="text-[10.5px] font-mono text-slate-500">{cert.loc}</div>
            </div>
          ))}
        </div>

        {/* Interactive Sector & Sovereign Blueprint Filter */}
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <h3 className="text-sm font-bold uppercase tracking-wider font-mono text-slate-300 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>
                {lang === 'fr'
                  ? 'Références Critiques & Piliers R&D Vimana Systems'
                  : 'Critical Infrastructure Track Record & Vimana Systems R&D Pillars'}
              </span>
            </h3>

            <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-xl bg-slate-900 border border-slate-800 text-[11px] font-mono">
              {(
                [
                  { id: 'all', label: lang === 'fr' ? 'Tout (8)' : 'All (8)' },
                  { id: 'vimana_rd', label: 'Vimana R&D / PQC' },
                  { id: 'banking', label: lang === 'fr' ? 'Banque & SWIFT' : 'Banking & SWIFT' },
                  { id: 'defence_eu', label: lang === 'fr' ? 'Défense & UE' : 'Defence & EU' },
                  { id: 'ot_aerospace', label: 'OT/ICS & Aerospace' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setDomainFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                    domainFilter === tab.id
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {visibleMilestones.map((item) => (
              <div
                key={item.id}
                className="bg-slate-900 border border-slate-800 rounded-2xl p-5 flex flex-col justify-between gap-4 hover:border-slate-700 transition-colors"
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-cyan-400 font-bold inline-flex items-center gap-1.5">
                      {item.domain === 'banking' ? (
                        <Landmark className="w-3.5 h-3.5" />
                      ) : item.domain === 'defence_eu' ? (
                        <Shield className="w-3.5 h-3.5" />
                      ) : item.domain === 'ot_aerospace' ? (
                        <Cpu className="w-3.5 h-3.5" />
                      ) : (
                        <Lock className="w-3.5 h-3.5" />
                      )}
                      <span>{item.organization}</span>
                    </span>
                    <span className="text-slate-500">
                      {item.period} · {item.location}
                    </span>
                  </div>

                  <div className="text-sm font-bold text-slate-100">{item.role}</div>

                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {item.highlights.map((h) => (
                      <li key={h} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                        <span>{h}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    {item.stack.map((tech) => (
                      <span
                        key={tech}
                        className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300"
                      >
                        {tech}
                      </span>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => onLaunchApp(item.launchTab)}
                    className="text-[11px] font-mono font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                  >
                    <span>{item.launchLabel}</span>
                    <ExternalLink className="w-3 h-3" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Interactive Embedded Executive CV PDF Modal */}
      {isCvModalOpen && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/85 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Uday Moorjani Executive PAM Architect CV PDF Viewer"
        >
          <div className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-5xl h-[86vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-4 bg-slate-950">
              <div className="flex items-center gap-2.5 min-w-0">
                <FileText className="w-4 h-4 text-cyan-400 shrink-0" />
                <div className="truncate">
                  <div className="text-xs font-bold text-slate-100 truncate">
                    Uday Moorjani — Privileged Access Management Architect (VIMANA SYSTEMS Ltd)
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    CISSP · ISO 27001 Lead Implementer · OpenBSD 2025 · ANSSI 2025
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <a
                  href={CV_PDF_PATH}
                  download="CV-Uday-MOORJANI-PAM-Architect-EN_V3.pdf"
                  className="px-3 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-mono text-[11px] font-bold inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download PDF</span>
                </a>
                <button
                  type="button"
                  onClick={() => setIsCvModalOpen(false)}
                  className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
                  aria-label="Close CV Preview"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 bg-slate-950">
              <iframe
                src={CV_PDF_PATH}
                title="Uday Moorjani PAM Architect CV"
                className="w-full h-full border-0"
              />
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
