import React, { useState, useMemo } from 'react';
import {
  BookOpen,
  FileText,
  GraduationCap,
  Search,
  Download,
  Copy,
  Check,
  ExternalLink,
  X,
  Bookmark,
  ArrowRight,
  ShieldCheck,
  Cpu,
  Layers,
  Scale,
} from 'lucide-react';
import {
  RESEARCH_PUBLICATIONS,
  GLOSSARY_TERMS,
  ACADEMIC_AND_STANDARD_SOURCES,
  ResearchPublication,
  GlossaryTerm,
  ComplianceFrameworkTag,
  AcademicSource,
} from '../data/knowledgeAndEnterpriseData';
import { AppNavTab } from './TopNav';
import { useI18n } from '../i18n/translations';
import { VxlanGeneveMultiTenancyGuide } from './VxlanGeneveMultiTenancyGuide';
import { InteractiveSecurityBestPracticesGuide } from './InteractiveSecurityBestPracticesGuide';
import { LegacyNextGenWarrantyIntegrationGuide } from './LegacyNextGenWarrantyIntegrationGuide';

interface KnowledgeHubViewProps {
  initialSection?:
    | 'best_practices'
    | 'academic_whitepapers'
    | 'vxlan_geneve'
    | 'warranty_integration'
    | 'glossary'
    | 'blog';
  onNavigateTab?: (tab: AppNavTab) => void;
}

const FRAMEWORK_FILTERS: ('ALL' | ComplianceFrameworkTag)[] = [
  'ALL',
  'NIS2',
  'DORA',
  'ANSSI',
  'NIST',
  'PCI-DSS',
  'EU EED',
  'India CERT-In / DPDPA',
];

const REGULATORY_GUIDELINE_CARDS = [
  {
    id: 'guide-dora-rts',
    code: 'DORA (EU 2022/2554)',
    title: 'DORA Technical Implementation Guidelines & ESA RTS/ITS',
    identifier: 'CELEX 32022R2554 · 32024R1774 · 32024R1772',
    summary:
      'Operationalizes ICT risk management (Art. 5–16), 4-hour major incident notification (Art. 17–19), TLPT resilience testing (Art. 26), and SLH-DSA-sealed weekly evidence lockers.',
    targetTab: 'health' as AppNavTab,
    targetLabel: 'Open DORA Evidence Locker',
    externalUrl: 'https://eur-lex.europa.eu/eli/reg/2022/2554/oj',
  },
  {
    id: 'guide-nis2-enisa',
    code: 'NIS2 (EU 2022/2555)',
    title: 'ENISA NIS2 Art. 21 Technical Guidelines & 24h/72h CSIRT Workflow',
    identifier: 'CELEX 32022L2555 · DOI 10.2824/415316',
    summary:
      'Maps all 10 statutory cybersecurity measures—including encryption policies, supply-chain hardening, and Purdue OT/IT microsegmentation—to verifiable runtime controls.',
    targetTab: 'topology' as AppNavTab,
    targetLabel: 'Inspect 4-Domain Microsegmentation',
    externalUrl: 'https://www.enisa.europa.eu/publications',
  },
  {
    id: 'guide-anssi-pqc',
    code: 'ANSSI Phase 2 & NIST PQC',
    title: 'Post-Quantum Hybridization & FIPS 203–205 Migration Playbook',
    identifier: 'DOI 10.6028/NIST.FIPS.203–205 · ANSSI-PQC-2023',
    summary:
      'Specifies HKDF-SHA384 hybrid pairing (X25519 + ML-KEM-768), RFC 9370 IKEv2 AKE, PKCS#11 v3.0 HSM custody, and WireGuard out-of-band ML-KEM-1024 key rotation.',
    targetTab: 'architecture' as AppNavTab,
    targetLabel: 'Open D3 System Architecture',
    externalUrl: 'https://csrc.nist.gov/projects/post-quantum-cryptography',
  },
];

function buildBibtexEntry(src: AcademicSource): string {
  const entryType = src.type === 'Book (ISBN)' ? 'book' : 'techreport';
  const idField = src.identifierKind === 'ISBN-13' ? 'isbn' : 'note';
  return `@${entryType}{${src.bibtexKey},
  author = {${src.authorsOrBody}},
  title = {${src.title}},
  publisher = {${src.publisher}},
  year = {${src.year}},
  ${idField} = {${src.isbnOrIdentifier}},
  url = {${src.referenceUrl}}
}`;
}

export const KnowledgeHubView: React.FC<KnowledgeHubViewProps> = ({
  initialSection = 'best_practices',
  onNavigateTab,
}) => {
  const { t } = useI18n();
  const [activeTab, setActiveTab] = useState<
    | 'best_practices'
    | 'academic_whitepapers'
    | 'vxlan_geneve'
    | 'warranty_integration'
    | 'glossary'
    | 'blog'
  >(initialSection);
  const [selectedPublication, setSelectedPublication] = useState<ResearchPublication | null>(null);

  // Automated Compliance Glossary state
  const [glossarySearch, setGlossarySearch] = useState('');
  const [glossaryCategory, setGlossaryCategory] = useState<string>('all');
  const [glossaryFramework, setGlossaryFramework] = useState<'ALL' | ComplianceFrameworkTag>('ALL');

  // Academic Resources & Whitepapers filter state
  const [academicSearch, setAcademicSearch] = useState('');
  const [academicDomain, setAcademicDomain] = useState<string>('all');
  const [academicType, setAcademicType] = useState<'all' | 'Book (ISBN)' | 'Standard / Regulation'>('all');

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const whitepapers = useMemo(
    () => RESEARCH_PUBLICATIONS.filter((p) => p.kind === 'whitepaper'),
    []
  );
  const flagshipZtnaPaper = useMemo(
    () => whitepapers.find((p) => p.id === 'wp-quantumgate-ztna-v3') || whitepapers[0],
    [whitepapers]
  );
  const otherWhitepapers = useMemo(
    () => whitepapers.filter((p) => p.id !== flagshipZtnaPaper?.id),
    [whitepapers, flagshipZtnaPaper]
  );
  const blogArticles = useMemo(
    () => RESEARCH_PUBLICATIONS.filter((p) => p.kind === 'blog'),
    []
  );

  // Dynamically filtered Automated Compliance Glossary entries
  const filteredGlossary = useMemo(() => {
    const q = glossarySearch.trim().toLowerCase();
    return GLOSSARY_TERMS.filter((item: GlossaryTerm) => {
      const catOk = glossaryCategory === 'all' || item.category === glossaryCategory;
      const fwOk =
        glossaryFramework === 'ALL' || item.frameworks.includes(glossaryFramework);
      const queryOk =
        !q ||
        item.term.toLowerCase().includes(q) ||
        item.expansion.toLowerCase().includes(q) ||
        item.definition.toLowerCase().includes(q) ||
        item.standardRef.toLowerCase().includes(q) ||
        item.platformComponent.toLowerCase().includes(q) ||
        item.technicalImplementation.toLowerCase().includes(q);
      return catOk && fwOk && queryOk;
    });
  }, [glossarySearch, glossaryCategory, glossaryFramework]);

  // Dynamic framework coverage counts
  const frameworkCounts = useMemo(() => {
    const counts: Record<string, number> = { ALL: GLOSSARY_TERMS.length };
    FRAMEWORK_FILTERS.forEach((fw) => {
      if (fw !== 'ALL') {
        counts[fw] = GLOSSARY_TERMS.filter((g) => g.frameworks.includes(fw)).length;
      }
    });
    return counts;
  }, []);

  // Filtered Academic Resources (ISBN-13 / DOI / RFC / CELEX)
  const filteredAcademicSources = useMemo(() => {
    const q = academicSearch.trim().toLowerCase();
    return ACADEMIC_AND_STANDARD_SOURCES.filter((src) => {
      const domainOk = academicDomain === 'all' || src.domainTag === academicDomain;
      const typeOk = academicType === 'all' || src.type === academicType;
      const queryOk =
        !q ||
        src.title.toLowerCase().includes(q) ||
        src.authorsOrBody.toLowerCase().includes(q) ||
        src.isbnOrIdentifier.toLowerCase().includes(q) ||
        src.relevance.toLowerCase().includes(q);
      return domainOk && typeOk && queryOk;
    });
  }, [academicSearch, academicDomain, academicType]);

  const handleDownloadBrief = (pub: ResearchPublication) => {
    const mdLines = [
      `# ${pub.title}`,
      `> ${pub.subtitle}`,
      '',
      `**Authors:** ${pub.authors}`,
      `**Published:** ${pub.publishedDate} | **Category:** ${pub.category}`,
      '',
      `## Abstract`,
      pub.abstract,
      '',
      `## Key Engineering Findings`,
      ...pub.keyTakeaways.map((k) => `- ${k}`),
      '',
      ...pub.sections.flatMap((s) => [`## ${s.heading}`, s.body, '']),
      `## References & Academic Citations`,
      ...pub.citations.map((c, idx) => `${idx + 1}. ${c}`),
    ].join('\n');

    const blob = new Blob([mdLines], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${pub.id}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportGlossaryMapping = () => {
    const payload = {
      artifact: 'AegisCore Automated Compliance Glossary & Architecture Mapping',
      exportedAt: new Date().toISOString(),
      activeFrameworkFilter: glossaryFramework,
      totalMappedTerms: filteredGlossary.length,
      mappings: filteredGlossary.map((g) => ({
        term: g.term,
        expansion: g.expansion,
        frameworks: g.frameworks,
        standardRef: g.standardRef,
        platformComponent: g.platformComponent,
        technicalImplementation: g.technicalImplementation,
        verificationArtifact: g.verificationArtifact,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-Compliance-Glossary-Mapping-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportNotice(`Exported ${filteredGlossary.length} compliance-to-architecture mappings (.json).`);
    setTimeout(() => setExportNotice(null), 4000);
  };

  const handleExportBibtexAll = () => {
    const content = filteredAcademicSources.map(buildBibtexEntry).join('\n\n');
    const blob = new Blob([content], { type: 'application/x-bibtex;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-Academic-References-${new Date().toISOString().slice(0, 10)}.bib`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportNotice(`Downloaded ${filteredAcademicSources.length} verified ISBN/DOI entries (.bib).`);
    setTimeout(() => setExportNotice(null), 4000);
  };

  const handleCopyCitation = (id: string, citationText: string) => {
    navigator.clipboard.writeText(citationText);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Header & Section Tabs */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <BookOpen className="w-5 h-5 text-cyan-400" />
            <span>{t.knowledge.title}</span>
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            AI role-based compliance checklists with signed PDF export, QuantumGate ZTNA v3.0 white papers, DORA/NIS2 guidelines, VXLAN/GENEVE maps, and verified ISBN/DOI bibliography.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs">
          <button
            type="button"
            onClick={() => setActiveTab('best_practices')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'best_practices'
                ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Interactive Best Practices (AI)
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('academic_whitepapers')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'academic_whitepapers'
                ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Academic Resources &amp; Whitepapers ({whitepapers.length + ACADEMIC_AND_STANDARD_SOURCES.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('vxlan_geneve')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'vxlan_geneve'
                ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            VXLAN &amp; GENEVE Multi-Tenancy (4 Maps)
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('warranty_integration')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'warranty_integration'
                ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Legacy &amp; Next-Gen Warranty Guide
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('glossary')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'glossary'
                ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Automated Compliance Glossary ({GLOSSARY_TERMS.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('blog')}
            className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'blog'
                ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.knowledge.tabBlog} ({blogArticles.length})
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* TAB 0: INTERACTIVE SECURITY BEST PRACTICES & AI CHECKLIST GENERATOR */}
      {activeTab === 'best_practices' && (
        <InteractiveSecurityBestPracticesGuide onNavigateTab={onNavigateTab} />
      )}

      {/* TAB 0B: LEGACY (UNDER OEM WARRANTY) & NEXT-GEN INTEGRATION GUIDE */}
      {activeTab === 'warranty_integration' && (
        <LegacyNextGenWarrantyIntegrationGuide onNavigateTab={onNavigateTab} />
      )}

      {/* TAB 1: ACADEMIC RESOURCES & WHITEPAPERS */}
      {activeTab === 'academic_whitepapers' && (
        <div className="space-y-8">
          {/* 1A. Flagship ZTNA White Paper Spotlight */}
          {flagshipZtnaPaper && (
            <section
              aria-label="Flagship QuantumGate ZTNA White Paper"
              className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-12"
            >
              <div className="lg:col-span-5 relative bg-slate-950 min-h-[240px] border-b lg:border-b-0 lg:border-r border-slate-800">
                <img
                  src={flagshipZtnaPaper.image}
                  alt={flagshipZtnaPaper.imageAlt}
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                  onError={(e) => {
                    (e.currentTarget as HTMLElement).style.display = 'none';
                  }}
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/25 to-transparent" />
                <div className="absolute bottom-4 left-4 right-4 font-mono text-[11px] text-slate-200">
                  Flagship Architecture Specification · 3-Plane PQC-ZTNA (v3.0)
                </div>
              </div>

              <div className="lg:col-span-7 p-6 flex flex-col justify-between space-y-4">
                <div className="space-y-2.5">
                  <div className="text-[11px] font-mono text-slate-400">
                    <span className="text-cyan-400 font-semibold">Primary Technical White Paper</span>
                    <span className="mx-1.5">·</span>
                    <span>{flagshipZtnaPaper.publishedDate}</span>
                    <span className="mx-1.5">·</span>
                    <span>{flagshipZtnaPaper.readTime}</span>
                  </div>
                  <h2 className="text-lg font-bold text-slate-100 leading-snug">
                    {flagshipZtnaPaper.title}
                  </h2>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {flagshipZtnaPaper.abstract}
                  </p>
                  <ul className="space-y-1 text-xs text-slate-400 pt-1">
                    {flagshipZtnaPaper.keyTakeaways.slice(0, 3).map((point, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <span className="text-cyan-400 font-mono shrink-0">0{idx + 1}.</span>
                        <span>{point}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setSelectedPublication(flagshipZtnaPaper)}
                      className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      <FileText className="w-3.5 h-3.5" />
                      <span>Read Full ZTNA Specification</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadBrief(flagshipZtnaPaper)}
                      className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Download .MD</span>
                    </button>
                  </div>
                  {onNavigateTab && (
                    <button
                      type="button"
                      onClick={() => onNavigateTab('architecture')}
                      className="text-xs font-mono font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <Layers className="w-3.5 h-3.5" />
                      <span>Inspect D3 Architecture</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            </section>
          )}

          {/* 1B. DORA, NIS2 & ANSSI Technical Implementation Guidelines */}
          <section aria-label="DORA and NIS2 Technical Guidelines" className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Scale className="w-4 h-4 text-emerald-400" />
                <span>DORA, NIS2 &amp; ANSSI Technical Implementation Guidelines</span>
              </h2>
              <button
                type="button"
                onClick={() => setActiveTab('glossary')}
                className="text-xs font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
              >
                <span>Open Automated Compliance Glossary</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {REGULATORY_GUIDELINE_CARDS.map((guide) => (
                <div
                  key={guide.id}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-2">
                    <div className="text-[11px] font-mono text-emerald-400 font-semibold">
                      {guide.code}
                    </div>
                    <h3 className="text-sm font-bold text-slate-100 leading-snug">{guide.title}</h3>
                    <div className="text-[11px] font-mono text-slate-500">{guide.identifier}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{guide.summary}</p>
                  </div>

                  <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2 text-xs font-mono">
                    {onNavigateTab ? (
                      <button
                        type="button"
                        onClick={() => onNavigateTab(guide.targetTab)}
                        className="text-cyan-400 hover:text-cyan-300 font-semibold inline-flex items-center gap-1"
                      >
                        <span>{guide.targetLabel}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    ) : (
                      <span className="text-slate-500">{guide.code}</span>
                    )}
                    <a
                      href={guide.externalUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-slate-400 hover:text-slate-200 inline-flex items-center gap-1 shrink-0"
                    >
                      <span>Official Text</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* 1C. Additional Peer-Reviewed Engineering White Papers */}
          <section aria-label="Technical White Papers" className="space-y-3">
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <FileText className="w-4 h-4 text-cyan-400" />
              <span>Specialized Cryptography, Microsegmentation &amp; Green DC White Papers ({otherWhitepapers.length})</span>
            </h2>
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
              {otherWhitepapers.map((pub) => (
                <article
                  key={pub.id}
                  className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col justify-between"
                >
                  <div>
                    <div className="relative aspect-[16/10] bg-slate-950 overflow-hidden border-b border-slate-800">
                      <img
                        src={pub.image}
                        alt={pub.imageAlt}
                        referrerPolicy="no-referrer"
                        className="w-full h-full object-cover"
                        onError={(e) => {
                          (e.currentTarget as HTMLElement).style.display = 'none';
                        }}
                      />
                      <div className="absolute inset-0 bg-gradient-to-t from-slate-950/75 via-transparent to-transparent" />
                    </div>
                    <div className="p-5 space-y-2.5">
                      <div className="text-[11px] font-mono text-slate-400">
                        <span className="text-cyan-400">{pub.category}</span>
                        <span className="mx-1.5">·</span>
                        <span>{pub.publishedDate}</span>
                        <span className="mx-1.5">·</span>
                        <span>{pub.readTime}</span>
                      </div>
                      <h3 className="text-sm font-bold text-slate-100 leading-snug">{pub.title}</h3>
                      <p className="text-xs text-slate-400 leading-relaxed line-clamp-4">{pub.abstract}</p>
                    </div>
                  </div>
                  <div className="px-5 py-3.5 border-t border-slate-800 flex items-center justify-between gap-2 text-xs">
                    <button
                      type="button"
                      onClick={() => setSelectedPublication(pub)}
                      className="font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5"
                    >
                      <FileText className="w-3.5 h-3.5" />
                      <span>{t.knowledge.readArticle}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadBrief(pub)}
                      className="font-mono text-slate-400 hover:text-slate-200 inline-flex items-center gap-1"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>.MD</span>
                    </button>
                  </div>
                </article>
              ))}
            </div>
          </section>

          {/* 1D. Industry-Standard Academic Research Links with ISBN-13 / DOI / RFC Metadata */}
          <section
            aria-label="Academic Bibliography and Primary Standards"
            className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
          >
            <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <GraduationCap className="w-4 h-4 text-cyan-400" />
                  <h2 className="text-sm font-bold text-slate-100">
                    Academic Research Library &amp; Primary Standards (Verified ISBN-13 / DOI / RFC)
                  </h2>
                </div>
                <p className="text-xs text-slate-400">
                  Every cryptographic primitive, kernel hook, regulatory control, and datacenter metric traces directly to a verified primary source.
                </p>
              </div>

              <button
                type="button"
                onClick={handleExportBibtexAll}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono font-semibold text-cyan-300 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download BibTeX (.bib)</span>
              </button>
            </div>

            {/* Filter & Search Bar */}
            <div className="px-5 py-3 border-b border-slate-800 bg-slate-950/60 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                {(['all', 'ZTNA & PQC', 'DORA & NIS2 Guidelines', 'Kernel & OT/ICS', 'Green Datacenter'] as const).map(
                  (dom) => (
                    <button
                      key={dom}
                      type="button"
                      onClick={() => setAcademicDomain(dom)}
                      className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap ${
                        academicDomain === dom
                          ? 'bg-cyan-950 text-cyan-300 font-bold border-cyan-800'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {dom === 'all' ? 'All Research Domains' : dom}
                    </button>
                  )
                )}
                <span className="hidden sm:inline-block w-px h-4 bg-slate-800 mx-1" />
                {(['all', 'Book (ISBN)', 'Standard / Regulation'] as const).map((typ) => (
                  <button
                    key={typ}
                    type="button"
                    onClick={() => setAcademicType(typ)}
                    className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap ${
                      academicType === typ
                        ? 'bg-emerald-950 text-emerald-300 font-bold border-emerald-800'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {typ === 'all' ? 'All Types' : typ}
                  </button>
                ))}
              </div>

              <div className="relative min-w-[230px]">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={academicSearch}
                  onChange={(e) => setAcademicSearch(e.target.value)}
                  placeholder="Search ISBN, DOI, RFC, author..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
                />
              </div>
            </div>

            <div className="divide-y divide-slate-800/80">
              {filteredAcademicSources.length === 0 ? (
                <div className="p-8 text-center text-xs font-mono text-slate-500">
                  No academic sources match the active filter.
                </div>
              ) : (
                filteredAcademicSources.map((src) => {
                  const apaCitation = `${src.authorsOrBody} (${src.year}). ${src.title}. ${src.publisher}. ${src.isbnOrIdentifier}.`;
                  const bibtexCitation = buildBibtexEntry(src);
                  return (
                    <div
                      key={src.id}
                      className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-slate-850/40 transition-colors"
                    >
                      <div className="space-y-1.5 max-w-3xl">
                        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-1.5">
                          <span
                            className={
                              src.type === 'Book (ISBN)'
                                ? 'text-emerald-400 font-semibold'
                                : 'text-cyan-400 font-semibold'
                            }
                          >
                            {src.identifierKind}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="text-slate-100 font-bold tabular-nums">
                            {src.isbnOrIdentifier}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="text-slate-400">{src.domainTag}</span>
                          <span aria-hidden="true">·</span>
                          <span className="tabular-nums">{src.year}</span>
                        </div>
                        <h3 className="text-sm font-bold text-slate-100">{src.title}</h3>
                        <div className="text-xs text-slate-300">
                          {src.authorsOrBody} — <span className="text-slate-400">{src.publisher}</span>
                        </div>
                        <p className="text-xs text-slate-400 leading-relaxed">{src.relevance}</p>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
                        <button
                          type="button"
                          onClick={() => handleCopyCitation(`apa-${src.id}`, apaCitation)}
                          className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                        >
                          {copiedId === `apa-${src.id}` ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                              <span>APA Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5 text-cyan-400" />
                              <span>APA</span>
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleCopyCitation(`bib-${src.id}`, bibtexCitation)}
                          className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
                        >
                          {copiedId === `bib-${src.id}` ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                              <span>BibTeX Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5 text-emerald-400" />
                              <span>BibTeX</span>
                            </>
                          )}
                        </button>
                        <a
                          href={src.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-400 inline-flex items-center gap-1 transition-colors whitespace-nowrap"
                        >
                          <span>Source</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </section>
        </div>
      )}

      {/* TAB 1.5: VXLAN & GENEVE MULTI-TENANCY READER GUIDE & COMPLEXITY TOPOLOGY MAPS */}
      {activeTab === 'vxlan_geneve' && <VxlanGeneveMultiTenancyGuide />}

      {/* TAB 2: AUTOMATED COMPLIANCE GLOSSARY (DYNAMIC REGULATORY -> ARCHITECTURE MAPPING) */}
      {activeTab === 'glossary' && (
        <div className="space-y-5">
          {/* Dynamic Regulatory Mapping Header & Controls */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-cyan-400" />
                  <h2 className="text-sm font-bold text-slate-100">
                    Automated Compliance Glossary &amp; Platform Architecture Mapper
                  </h2>
                </div>
                <p className="text-xs text-slate-400">
                  Dynamically links statutory terminology (NIS2, DORA, ANSSI, NIST FIPS 203–205, PCI-DSS, EU EED, CERT-In) to exact QuantumGate / AegisCore architectural components, kernel hooks, and audit artifacts.
                </p>
              </div>

              <button
                type="button"
                onClick={handleExportGlossaryMapping}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Mapping Matrix (.json)</span>
              </button>
            </div>

            {/* Framework Filter Strip */}
            <div className="space-y-2">
              <div className="text-[11px] font-mono text-slate-400">
                Filter by Statutory Framework (live architectural traceability count)
              </div>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
                {FRAMEWORK_FILTERS.map((fw) => (
                  <button
                    key={fw}
                    type="button"
                    onClick={() => setGlossaryFramework(fw)}
                    className={`px-3 py-1.5 rounded-lg border transition-colors whitespace-nowrap tabular-nums ${
                      glossaryFramework === fw
                        ? 'bg-cyan-950 text-cyan-300 font-bold border-cyan-700'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {fw === 'ALL' ? 'All Mandates' : fw} ({frameworkCounts[fw] || 0})
                  </button>
                ))}
              </div>
            </div>

            {/* Domain Category + Search Bar */}
            <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                {['all', 'Compliance & Law', 'Cryptography (PQC)', 'Network & Kernel', 'Green Datacenter', 'SOC KPIs'].map(
                  (cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setGlossaryCategory(cat)}
                      className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap ${
                        glossaryCategory === cat
                          ? 'bg-emerald-950 text-emerald-300 font-bold border-emerald-800'
                          : 'text-slate-400 hover:text-slate-200 bg-slate-950 border-slate-800'
                      }`}
                    >
                      {cat === 'all' ? 'All Technical Domains' : cat}
                    </button>
                  )
                )}
              </div>

              <div className="relative min-w-[260px]">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={glossarySearch}
                  onChange={(e) => setGlossarySearch(e.target.value)}
                  placeholder="Search NIS2, DORA, ANSSI, qg-pep, eBPF..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
                />
              </div>
            </div>
          </div>

          {/* Mapped Compliance Term Cards */}
          {filteredGlossary.length === 0 ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center space-y-2">
              <div className="text-sm font-semibold text-slate-200">No matching regulatory terms</div>
              <p className="text-xs text-slate-400">
                Try clearing the search query or switching to All Mandates.
              </p>
              <button
                type="button"
                onClick={() => {
                  setGlossarySearch('');
                  setGlossaryCategory('all');
                  setGlossaryFramework('ALL');
                }}
                className="mt-2 px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-300"
              >
                Reset Filters
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {filteredGlossary.map((entry) => (
                <div
                  key={entry.term}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4"
                >
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h3 className="text-base font-bold text-slate-100 font-mono">{entry.term}</h3>
                      <span className="text-[11px] font-mono text-cyan-400">
                        {entry.frameworks.join(' · ')}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-slate-200">
                      {entry.expansion}
                      <span className="text-slate-500 font-mono ml-2">({entry.category})</span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{entry.definition}</p>

                    {/* Automated Platform Architectural Mapping */}
                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2 text-xs">
                      <div className="flex items-center gap-1.5 text-[11px] font-mono text-emerald-400 font-semibold">
                        <Cpu className="w-3.5 h-3.5 shrink-0" />
                        <span>Platform Mapping: {entry.platformComponent}</span>
                      </div>
                      <p className="text-slate-300 leading-relaxed text-[11.5px]">
                        {entry.technicalImplementation}
                      </p>
                      <div className="pt-1.5 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
                        Audit Artifact: <span className="text-cyan-300">{entry.verificationArtifact}</span>
                      </div>
                    </div>
                  </div>

                  <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-slate-500">Ref: {entry.standardRef}</span>
                    {onNavigateTab && (
                      <button
                        type="button"
                        onClick={() => onNavigateTab(entry.targetTab)}
                        className="text-cyan-400 hover:text-cyan-300 font-semibold inline-flex items-center gap-1 whitespace-nowrap"
                      >
                        <span>Inspect {entry.targetTabLabel}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: ENGINEERING BLOG */}
      {activeTab === 'blog' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {blogArticles.map((pub) => (
            <article
              key={pub.id}
              className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col justify-between"
            >
              <div>
                <div className="relative aspect-[16/10] bg-slate-950 overflow-hidden border-b border-slate-800">
                  <img
                    src={pub.image}
                    alt={pub.imageAlt}
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover"
                    onError={(e) => {
                      (e.currentTarget as HTMLElement).style.display = 'none';
                    }}
                  />
                  <div className="absolute inset-0 bg-gradient-to-t from-slate-950/75 via-transparent to-transparent" />
                </div>

                <div className="p-5 space-y-3">
                  <div className="text-[11px] font-mono text-slate-400">
                    <span className="text-cyan-400">{pub.category}</span>
                    <span className="mx-1.5">·</span>
                    <span>{pub.publishedDate}</span>
                    <span className="mx-1.5">·</span>
                    <span>{pub.readTime}</span>
                  </div>

                  <h2 className="text-base font-bold text-slate-100 leading-snug">{pub.title}</h2>
                  <p className="text-xs text-slate-400 leading-relaxed">{pub.abstract}</p>
                </div>
              </div>

              <div className="px-5 py-4 border-t border-slate-800 flex items-center justify-between gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setSelectedPublication(pub)}
                  className="font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>{t.knowledge.readArticle}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleDownloadBrief(pub)}
                  className="font-mono text-slate-400 hover:text-slate-200 inline-flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{t.knowledge.downloadPaper}</span>
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Full Publication Reader Modal */}
      {selectedPublication && (
        <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-3xl max-h-[90vh] flex flex-col overflow-hidden shadow-2xl">
            <div className="px-6 py-4 border-b border-slate-800 flex items-start justify-between gap-4 bg-slate-950">
              <div className="space-y-1">
                <div className="text-xs font-mono text-cyan-400">
                  {selectedPublication.kind === 'whitepaper' ? 'Technical White Paper' : 'Engineering Blog'} ·{' '}
                  {selectedPublication.category} · {selectedPublication.publishedDate}
                </div>
                <h2 className="text-lg font-bold text-slate-100 leading-snug">
                  {selectedPublication.title}
                </h2>
                <div className="text-xs text-slate-400">{selectedPublication.authors}</div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedPublication(null)}
                className="p-1.5 text-slate-400 hover:text-slate-100"
                aria-label="Close publication reader"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-6 text-sm text-slate-300 leading-relaxed">
              <div className="rounded-lg overflow-hidden border border-slate-800 aspect-[16/8] bg-slate-950">
                <img
                  src={selectedPublication.image}
                  alt={selectedPublication.imageAlt}
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
              </div>

              <div className="space-y-2">
                <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400">Executive Abstract</h3>
                <p>{selectedPublication.abstract}</p>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-2">
                <div className="text-xs font-mono font-bold text-emerald-400 flex items-center gap-1.5">
                  <Bookmark className="w-3.5 h-3.5" />
                  <span>Key Technical Takeaways</span>
                </div>
                <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-5">
                  {selectedPublication.keyTakeaways.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              {selectedPublication.sections.map((sec) => (
                <div key={sec.heading} className="space-y-2">
                  <h3 className="text-base font-bold text-slate-100">{sec.heading}</h3>
                  <p className="text-sm text-slate-300">{sec.body}</p>
                </div>
              ))}

              <div className="pt-4 border-t border-slate-800 space-y-2">
                <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400">
                  Primary References &amp; ISBN / DOI Citations
                </h3>
                <ol className="list-decimal pl-5 space-y-1 text-xs font-mono text-slate-400">
                  {selectedPublication.citations.map((cit, idx) => (
                    <li key={idx}>{cit}</li>
                  ))}
                </ol>
              </div>
            </div>

            <div className="px-6 py-3.5 border-t border-slate-800 bg-slate-950 flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => handleDownloadBrief(selectedPublication)}
                className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{t.knowledge.downloadPaper}</span>
              </button>
              <button
                type="button"
                onClick={() => setSelectedPublication(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
