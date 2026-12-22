import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldCheck,
  Search,
  Copy,
  Check,
  Download,
  ChevronDown,
  ChevronUp,
  Award,
  Landmark,
  FileText,
  Sparkles,
} from 'lucide-react';
import {
  FOUNDER_PROFILE,
  FOUNDER_CERTIFICATIONS,
  FOUNDER_EDUCATION,
  FOUNDER_DILIGENCE_QA,
  DiligenceQaCategory,
  FounderDiligenceQA,
} from '../data/founderProfileData';
import { useI18n } from '../i18n/translations';

interface FounderCvQaPanelProps {
  /** Optional callback to populate an RFP or Executive Advisor brief with a verified Q&A */
  onInjectIntoBrief?: (qaText: string, topicTitle: string) => void;
  /** Compact heading variant when embedded inside a larger hub */
  compact?: boolean;
}

const CATEGORY_OPTIONS: {
  id: 'ALL' | DiligenceQaCategory;
  labelEn: string;
  labelFr: string;
}[] = [
  { id: 'ALL', labelEn: 'All Questions', labelFr: 'Toutes les questions' },
  { id: 'CLEARANCE_DEFENCE', labelEn: 'Clearance & Defence', labelFr: 'Habilitation & Défense' },
  { id: 'CISO_GOVERNANCE', labelEn: 'CISO & Board', labelFr: 'RSSI & Gouvernance' },
  { id: 'SOC_THREAT_INTEL', labelEn: 'SOC & Threat Intel', labelFr: 'SOC & Threat Intel' },
  { id: 'OT_ICS_SCADA', labelEn: 'OT/ICS & SCADA', labelFr: 'OT/ICS & SCADA' },
  { id: 'PQC_SOVEREIGN', labelEn: 'PQC & Sovereign', labelFr: 'PQC & Souveraineté' },
  { id: 'IAM_PAM_CLOUD', labelEn: 'IAM/PAM & Cloud', labelFr: 'IAM/PAM & Cloud' },
  { id: 'CREDENTIALS_TRANSPARENCY', labelEn: 'Certs & Candour', labelFr: 'Certifs & Transparence' },
];

export const FounderCvQaPanel: React.FC<FounderCvQaPanelProps> = ({
  onInjectIntoBrief,
  compact = false,
}) => {
  const { lang } = useI18n();
  const [qaLang, setQaLang] = useState<'en' | 'fr'>(lang === 'fr' ? 'fr' : 'en');
  useEffect(() => {
    setQaLang(lang === 'fr' ? 'fr' : 'en');
  }, [lang]);
  const [category, setCategory] = useState<'ALL' | DiligenceQaCategory>('ALL');
  const [search, setSearch] = useState<string>('');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({
    'qa-clearance-defence': true,
    'qa-ciso-board': true,
    'qa-soc-transformation': true,
  });
  const [showCertsDrawer, setShowCertsDrawer] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const isFr = qaLang === 'fr';

  const filteredQa = useMemo(() => {
    const q = search.trim().toLowerCase();
    return FOUNDER_DILIGENCE_QA.filter((item) => {
      const catOk = category === 'ALL' || item.category === category;
      if (!catOk) return false;
      if (!q) return true;
      return (
        item.questionEn.toLowerCase().includes(q) ||
        item.questionFr.toLowerCase().includes(q) ||
        item.answerEn.toLowerCase().includes(q) ||
        item.answerFr.toLowerCase().includes(q) ||
        item.audience.toLowerCase().includes(q) ||
        item.verifiedProofPoints.some((p) => p.toLowerCase().includes(q))
      );
    });
  }, [category, search]);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleExpandAll = (expand: boolean) => {
    const next: Record<string, boolean> = {};
    filteredQa.forEach((item) => {
      next[item.id] = expand;
    });
    setExpandedIds(next);
  };

  const formatQaBlock = (item: FounderDiligenceQA) => {
    const q = isFr ? item.questionFr : item.questionEn;
    const a = isFr ? item.answerFr : item.answerEn;
    const proofs = item.verifiedProofPoints.map((p) => `- ${p}`).join('\n');
    return `Q: ${q}\n\nA: ${a}\n\nVerified CV Proof Points:\n${proofs}`;
  };

  const handleCopyItem = (item: FounderDiligenceQA) => {
    navigator.clipboard.writeText(formatQaBlock(item));
    setCopiedId(item.id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExportAllMarkdown = () => {
    const dateTag = new Date().toISOString().slice(0, 10);
    const lines = [
      `# ${FOUNDER_PROFILE.fullName} — Verified CV Due-Diligence & RFP Q&A Pack (${dateTag})`,
      ``,
      `**Role:** ${isFr ? FOUNDER_PROFILE.headlineFr : FOUNDER_PROFILE.headlineEn}`,
      `**Contact:** ${FOUNDER_PROFILE.email} | ${FOUNDER_PROFILE.phone} | ${FOUNDER_PROFILE.location}`,
      `**Clearance:** ${isFr ? FOUNDER_PROFILE.clearanceAndDefence.clearanceLevelFr : FOUNDER_PROFILE.clearanceAndDefence.clearanceLevel}`,
      ``,
      `## Executive Summary`,
      isFr ? FOUNDER_PROFILE.summaryFr : FOUNDER_PROFILE.summaryEn,
      ``,
      `## Verified Questions & Answers (${filteredQa.length})`,
      ...filteredQa.flatMap((item, idx) => [
        ``,
        `### ${idx + 1}. ${isFr ? item.questionFr : item.questionEn}`,
        `*Audience:* ${item.audience}`,
        ``,
        isFr ? item.answerFr : item.answerEn,
        ``,
        ...item.verifiedProofPoints.map((p) => `- ${p}`),
      ]),
      ``,
      `## Verified Certifications`,
      ...FOUNDER_CERTIFICATIONS.map(
        (c) => `- **${c.year}** — ${c.title} (${c.locationOrBody})${c.statusNote ? ` [${c.statusNote}]` : ''}`
      ),
      ``,
      `## Education`,
      ...FOUNDER_EDUCATION.map(
        (e) => `- **${e.year}** — ${isFr ? e.degreeFr : e.degreeEn} (${e.detail})`
      ),
    ].join('\n');

    const blob = new Blob([lines], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Uday-Moorjani-CV-Diligence-QA-${qaLang.toUpperCase()}-${dateTag}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Founder CV Due-Diligence Q&A Bank"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Top Header Strip */}
      <div className="px-6 py-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-[11px] font-mono text-cyan-400">
            {FOUNDER_PROFILE.fullName} · {FOUNDER_PROFILE.company} · {FOUNDER_PROFILE.yearsExperience}
          </div>
          <h2 className={`${compact ? 'text-base' : 'text-lg'} font-bold text-slate-100 flex items-center gap-2`}>
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              {isFr
                ? 'Banque Q&R Due Diligence, Appels d’Offres & Gouvernance (Synchronisée CV)'
                : 'CV-Grounded Due Diligence, CISO & Procurement Q&A Bank'}
            </span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            {isFr
              ? 'Chaque réponse, habilitation, périmètre budgétaire et certification est strictement aligné sur les 5 CV vérifiés d’Uday Moorjani (CISO/vCISO, Architecte PAM, Consultant Senior Réseaux/SOC, Architecte OT/IT).'
              : 'Every answer, clearance statement, budget authority figure, and certification is strictly synchronized with Uday Moorjani’s 5 verified resumes (CISO/vCISO, PAM Architect, Senior Network/SOC, OT/IT Architect).'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setQaLang('en')}
              className={`px-2.5 py-1 rounded transition-colors ${
                qaLang === 'en' ? 'bg-cyan-500/20 text-cyan-300 font-semibold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              EN
            </button>
            <button
              type="button"
              onClick={() => setQaLang('fr')}
              className={`px-2.5 py-1 rounded transition-colors ${
                qaLang === 'fr' ? 'bg-cyan-500/20 text-cyan-300 font-semibold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              FR
            </button>
          </div>

          <button
            type="button"
            onClick={() => setShowCertsDrawer((v) => !v)}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 transition-colors"
          >
            <Award className="w-3.5 h-3.5 text-amber-400" />
            <span>{showCertsDrawer ? (isFr ? 'Masquer Certifs' : 'Hide Certs & Clearance') : (isFr ? 'Certifs & Habilitation' : 'Certs & Clearance')}</span>
          </button>

          <button
            type="button"
            onClick={handleExportAllMarkdown}
            className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold inline-flex items-center gap-1.5 transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isFr ? 'Exporter Q&R (.md)' : 'Export Q&A (.md)'}</span>
          </button>
        </div>
      </div>

      {/* Verified KPI Proof Strip (Zero-pill hairline grid) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border-b border-slate-800 bg-slate-950/60 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        {FOUNDER_PROFILE.keyProofMetrics.map((m) => (
          <div key={m.value} className="p-4 space-y-1">
            <div className="text-xl font-bold font-mono tabular-nums text-cyan-300">{m.value}</div>
            <div className="text-[11px] text-slate-400 leading-snug">
              {isFr ? m.labelFr : m.labelEn}
            </div>
          </div>
        ))}
      </div>

      {/* Collapsible Verified Certifications, Education & Clearance Reference Drawer */}
      {showCertsDrawer && (
        <div className="p-5 border-b border-slate-800 bg-slate-950/80 grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
          <div className="lg:col-span-5 space-y-2.5">
            <div className="text-[11px] font-mono uppercase text-emerald-400 font-semibold flex items-center gap-1.5">
              <Landmark className="w-3.5 h-3.5" />
              <span>{isFr ? 'Habilitation & Environnements Classifiés' : 'Security Clearance & Classified Track Record'}</span>
            </div>
            <div className="text-slate-100 font-semibold">
              {isFr
                ? FOUNDER_PROFILE.clearanceAndDefence.clearanceLevelFr
                : FOUNDER_PROFILE.clearanceAndDefence.clearanceLevel}
            </div>
            <ul className="space-y-1 text-slate-300 list-disc pl-4">
              {FOUNDER_PROFILE.clearanceAndDefence.classifiedEnvironments.map((env) => (
                <li key={env}>{env}</li>
              ))}
            </ul>
            <p className="text-[11px] text-slate-400 pt-1">
              {FOUNDER_PROFILE.clearanceAndDefence.militaryFormation}
            </p>
            <p className="text-[11px] font-mono text-amber-300/90">
              {FOUNDER_PROFILE.clearanceAndDefence.habilitationNote}
            </p>
          </div>

          <div className="lg:col-span-4 space-y-2">
            <div className="text-[11px] font-mono uppercase text-cyan-400 font-semibold">
              {isFr ? 'Certifications Vérifiées (CV)' : 'Verified Certifications (CV)'}
            </div>
            <ul className="space-y-1.5 text-slate-300">
              {FOUNDER_CERTIFICATIONS.map((c) => (
                <li key={`${c.year}-${c.title}`} className="flex items-start gap-2">
                  <span className="font-mono text-cyan-400 tabular-nums shrink-0">{c.year}</span>
                  <div>
                    <span className="text-slate-200">{c.title}</span>
                    <span className="text-slate-500"> · {c.locationOrBody}</span>
                    {c.statusNote && (
                      <div className="text-[10.5px] font-mono text-amber-300">{c.statusNote}</div>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <div className="lg:col-span-3 space-y-3">
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono uppercase text-cyan-400 font-semibold">
                {isFr ? 'Formation Académique & Militaire' : 'Academic & Military Education'}
              </div>
              <ul className="space-y-1.5 text-slate-300">
                {FOUNDER_EDUCATION.map((e) => (
                  <li key={e.year} className="space-y-0.5">
                    <div className="font-semibold text-slate-200">
                      <span className="font-mono text-emerald-400 mr-1.5 tabular-nums">{e.year}</span>
                      {isFr ? e.degreeFr : e.degreeEn}
                    </div>
                    <div className="text-[11px] text-slate-400">{e.detail}</div>
                  </li>
                ))}
              </ul>
            </div>
            <div className="pt-2 border-t border-slate-800 space-y-1">
              <div className="text-[11px] font-mono uppercase text-slate-400">
                {isFr ? 'Transparence Exécutive' : 'Executive Candour Note'}
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {FOUNDER_PROFILE.clearanceAndDefence.executiveTransparencyNote}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Filter & Search Bar */}
      <div className="px-6 py-3.5 border-b border-slate-800 bg-slate-950/40 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          {CATEGORY_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setCategory(opt.id)}
              className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap ${
                category === opt.id
                  ? 'bg-cyan-950 text-cyan-300 font-semibold border-cyan-700'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {isFr ? opt.labelFr : opt.labelEn}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <div className="relative min-w-[220px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={isFr ? 'Filtrer SWIFT, OIV, PQC, Nozomi...' : 'Search SWIFT, OIV, PQC, Nozomi...'}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <button
            type="button"
            onClick={() => handleExpandAll(true)}
            className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 whitespace-nowrap"
          >
            {isFr ? 'Tout ouvrir' : 'Expand all'}
          </button>
          <span className="text-slate-700">·</span>
          <button
            type="button"
            onClick={() => handleExpandAll(false)}
            className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 whitespace-nowrap"
          >
            {isFr ? 'Réduire' : 'Collapse'}
          </button>
        </div>
      </div>

      {/* Q&A Accordion List */}
      <div className="divide-y divide-slate-800/80">
        {filteredQa.length === 0 ? (
          <div className="p-8 text-center text-xs font-mono text-slate-500">
            {isFr
              ? 'Aucune question ne correspond à ce filtre.'
              : 'No questions match the current filter.'}
          </div>
        ) : (
          filteredQa.map((item, idx) => {
            const open = !!expandedIds[item.id];
            const questionText = isFr ? item.questionFr : item.questionEn;
            const answerText = isFr ? item.answerFr : item.answerEn;

            return (
              <div key={item.id} className="bg-slate-900/40">
                <button
                  type="button"
                  onClick={() => toggleExpand(item.id)}
                  className="w-full px-6 py-4 text-left flex items-start justify-between gap-4 hover:bg-slate-800/30 transition-colors"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="text-[11px] font-mono text-slate-400">
                      <span className="text-cyan-400 tabular-nums">Q{String(idx + 1).padStart(2, '0')}</span>
                      <span className="mx-1.5 text-slate-600">·</span>
                      <span>{item.audience}</span>
                    </div>
                    <div className="text-sm font-semibold text-slate-100 leading-snug">
                      {questionText}
                    </div>
                  </div>
                  <div className="text-slate-400 shrink-0 mt-1">
                    {open ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                  </div>
                </button>

                {open && (
                  <div className="px-6 pb-5 pt-1 space-y-3.5">
                    <p className="text-xs text-slate-300 leading-relaxed max-w-4xl">
                      {answerText}
                    </p>

                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-slate-800/70">
                      <div className="text-[11px] font-mono text-emerald-400/90 leading-relaxed">
                        {item.verifiedProofPoints.join('  ·  ')}
                      </div>

                      <div className="flex items-center gap-2 shrink-0 font-mono text-[11px]">
                        <button
                          type="button"
                          onClick={() => handleCopyItem(item)}
                          className="px-2.5 py-1 rounded bg-slate-950 border border-slate-700 text-slate-200 hover:border-cyan-500/60 inline-flex items-center gap-1 transition-colors"
                        >
                          {copiedId === item.id ? (
                            <>
                              <Check className="w-3 h-3 text-emerald-400" />
                              <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3 h-3 text-cyan-400" />
                              <span>{isFr ? 'Copier Q&R' : 'Copy Q&A'}</span>
                            </>
                          )}
                        </button>

                        {onInjectIntoBrief && (
                          <button
                            type="button"
                            onClick={() => onInjectIntoBrief(formatQaBlock(item), questionText)}
                            className="px-2.5 py-1 rounded bg-slate-950 border border-cyan-800 text-cyan-300 hover:bg-cyan-950/60 inline-flex items-center gap-1 transition-colors"
                          >
                            <Sparkles className="w-3 h-3" />
                            <span>{isFr ? 'Injecter dans Brief RFP' : 'Use in RFP Brief'}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Footer Attribution */}
      <div className="px-6 py-3 border-t border-slate-800 bg-slate-950/60 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500">
        <span className="inline-flex items-center gap-1.5">
          <FileText className="w-3.5 h-3.5 text-cyan-400" />
          <span>
            {FOUNDER_PROFILE.fullName} · {FOUNDER_PROFILE.email} · {FOUNDER_PROFILE.phone} · {FOUNDER_PROFILE.location}
          </span>
        </span>
        <span>
          {filteredQa.length} / {FOUNDER_DILIGENCE_QA.length} {isFr ? 'questions vérifiées' : 'verified questions'}
        </span>
      </div>
    </section>
  );
};
