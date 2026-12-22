import React, { useMemo, useState } from 'react';
import {
  Shield,
  Crosshair,
  GitCompare,
  Layers,
  CheckCircle2,
  Radio,
  BookOpen,
  Scale,
} from 'lucide-react';
import {
  ALL_MITRE_TACTICS,
  ANSSI_EBIOS_RM_WORKSHOPS,
  MITRE_ENTERPRISE_TACTICS,
  MITRE_ICS_TACTICS,
  MITRE_MOBILE_TACTICS,
  MitreMatrixDomain,
  MitreTacticFrameworkMapping,
  NIST_CSF_2_0_FUNCTIONS,
} from '../data/mitreNistEbiosCatalog';
import {
  buildTriTeamBriefFromMitreTactic,
  useTriTeamThreatSync,
} from '../utils/triTeamThreatSync';
import { useI18n } from '../i18n/translations';

interface MitreNistEbiosCoverageMatrixProps {
  /** Additional MITRE tactic IDs currently covered by active console exercises (e.g. TA0001, TA0040) */
  coveredTacticIds?: string[];
  /** Additional MITRE tactic IDs validated / gap-closed in Purple/Blue operations */
  validatedTacticIds?: string[];
}

type MatrixViewTab = MitreMatrixDomain | 'GOVERNANCE';

export const MitreNistEbiosCoverageMatrix: React.FC<MitreNistEbiosCoverageMatrixProps> = ({
  coveredTacticIds = [],
  validatedTacticIds = [],
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const { briefs, syncBrief } = useTriTeamThreatSync();

  const [activeTab, setActiveTab] = useState<MatrixViewTab>('ENTERPRISE');
  const [selectedTacticId, setSelectedTacticId] = useState<string>('TA0001');
  const [stagedTacticFeedback, setStagedTacticFeedback] = useState<string | null>(null);

  const coverageSets = useMemo(() => {
    const activeSet = new Set<string>(coveredTacticIds.map((id) => id.toUpperCase()));
    const validatedSet = new Set<string>(validatedTacticIds.map((id) => id.toUpperCase()));

    for (const brief of briefs) {
      const taId = brief.frameworkCrosswalk?.mitreTacticId?.toUpperCase();
      if (taId) {
        activeSet.add(taId);
        if (
          brief.purpleBrief.status === 'GAP_CLOSED' ||
          brief.blueBrief.status === 'CONTAINED'
        ) {
          validatedSet.add(taId);
        }
      }
    }
    return { activeSet, validatedSet };
  }, [briefs, coveredTacticIds, validatedTacticIds]);

  const displayedTactics: MitreTacticFrameworkMapping[] = useMemo(() => {
    if (activeTab === 'ICS') return MITRE_ICS_TACTICS;
    if (activeTab === 'MOBILE') return MITRE_MOBILE_TACTICS;
    return MITRE_ENTERPRISE_TACTICS;
  }, [activeTab]);

  const selectedTactic = useMemo(() => {
    return (
      ALL_MITRE_TACTICS.find((t) => t.tacticId === selectedTacticId) ||
      displayedTactics[0]
    );
  }, [displayedTactics, selectedTacticId]);

  const summaryStats = useMemo(() => {
    const enterpriseCovered = MITRE_ENTERPRISE_TACTICS.filter((t) =>
      coverageSets.activeSet.has(t.tacticId)
    ).length;
    const icsCovered = MITRE_ICS_TACTICS.filter((t) =>
      coverageSets.activeSet.has(t.tacticId)
    ).length;
    const mobileCovered = MITRE_MOBILE_TACTICS.filter((t) =>
      coverageSets.activeSet.has(t.tacticId)
    ).length;
    const totalValidated = ALL_MITRE_TACTICS.filter((t) =>
      coverageSets.validatedSet.has(t.tacticId)
    ).length;
    return {
      enterpriseCovered,
      icsCovered,
      mobileCovered,
      totalValidated,
    };
  }, [coverageSets]);

  const handleStageTacticToTeams = (tactic: MitreTacticFrameworkMapping) => {
    const brief = buildTriTeamBriefFromMitreTactic(tactic);
    syncBrief(brief);
    setStagedTacticFeedback(tactic.tacticId);
    setTimeout(() => {
      setStagedTacticFeedback((curr) => (curr === tactic.tacticId ? null : curr));
    }, 2400);
  };

  return (
    <section
      data-testid="mitre-nist-ebios-coverage-matrix"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 font-sans"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3.5 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-cyan-300">
            <Layers className="w-3.5 h-3.5 shrink-0" />
            <span className="font-bold uppercase tracking-wider">
              {isFr
                ? 'COUVERTURE COMPLÈTE MITRE ATT&CK (38 TACTIQUES) × NIST CSF 2.0 × NIST SP 800-53 × ANSSI EBIOS-RM'
                : 'FULL MITRE ATT&CK (38 TACTICS) × NIST CSF 2.0 × NIST SP 800-53 REV. 5 × ANSSI EBIOS-RM'}
            </span>
          </div>
          <h3 className="text-base font-bold text-slate-100">
            {isFr
              ? 'Matrice Unifiée ATT&CK Enterprise (14) · ICS/OT (12) · Mobile (12) & Correspondance Gouvernance'
              : 'Unified ATT&CK Enterprise (14) · ICS/OT (12) · Mobile (12) & Risk Governance Crosswalk'}
          </h3>
          <p className="text-xs text-slate-400">
            {isFr
              ? 'Chaque tactique MITRE est reliée en cohérence aux 6 fonctions NIST CSF 2.0, aux contrôles NIST SP 800-53 et aux 5 ateliers ANSSI EBIOS Risk Manager, avec diffusion directe vers Red, Blue et Purple Team.'
              : 'Every MITRE tactic is coherently cross-mapped to all 6 NIST CSF 2.0 functions, NIST SP 800-53 Rev. 5 controls, and all 5 ANSSI EBIOS Risk Manager workshops with one-click Red, Blue, and Purple Team staging.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums shrink-0">
          <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-cyan-300">
            Enterprise: {summaryStats.enterpriseCovered}/14
          </span>
          <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-amber-300">
            ICS/OT: {summaryStats.icsCovered}/12
          </span>
          <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-purple-300">
            Mobile: {summaryStats.mobileCovered}/12
          </span>
          <span className="px-2.5 py-1 rounded-lg bg-emerald-950/60 border border-emerald-800 text-emerald-300 font-bold">
            {isFr ? 'Validés' : 'Validated'}: {summaryStats.totalValidated}/38
          </span>
        </div>
      </div>

      {/* Matrix Domain Switcher */}
      <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
        {(
          [
            {
              id: 'ENTERPRISE' as const,
              label: isFr ? 'Enterprise ATT&CK (14/14)' : 'Enterprise ATT&CK (14/14)',
            },
            {
              id: 'ICS' as const,
              label: isFr ? 'ICS / OT-SCADA (12/12)' : 'ICS / OT-SCADA (12/12)',
            },
            {
              id: 'MOBILE' as const,
              label: isFr ? 'Mobile & MDM (12/12)' : 'Mobile & MDM (12/12)',
            },
            {
              id: 'GOVERNANCE' as const,
              label: isFr
                ? 'NIST CSF 2.0 · SP 800-53 · EBIOS-RM (5 Ateliers)'
                : 'NIST CSF 2.0 · SP 800-53 · EBIOS-RM (5 Workshops)',
            },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => {
              setActiveTab(tab.id);
              if (tab.id === 'ENTERPRISE') setSelectedTacticId(MITRE_ENTERPRISE_TACTICS[0].tacticId);
              if (tab.id === 'ICS') setSelectedTacticId(MITRE_ICS_TACTICS[0].tacticId);
              if (tab.id === 'MOBILE') setSelectedTacticId(MITRE_MOBILE_TACTICS[0].tacticId);
            }}
            className={`px-3 py-1.5 rounded-lg border transition-colors cursor-pointer ${
              activeTab === tab.id
                ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200 font-bold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* MITRE Tactic Grid (Enterprise 14 / ICS 12 / Mobile 12) */}
      {activeTab !== 'GOVERNANCE' ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-7 gap-2.5">
            {displayedTactics.map((tactic) => {
              const isSelected = selectedTactic.tacticId === tactic.tacticId;
              const isValidated = coverageSets.validatedSet.has(tactic.tacticId);
              const isActive = coverageSets.activeSet.has(tactic.tacticId);
              const isSyncedBrief = briefs.some(
                (b) => b.frameworkCrosswalk?.mitreTacticId === tactic.tacticId
              );

              return (
                <button
                  key={tactic.tacticId}
                  type="button"
                  onClick={() => setSelectedTacticId(tactic.tacticId)}
                  className={`p-3 rounded-xl border text-left transition-all cursor-pointer flex flex-col justify-between gap-2 ${
                    isSelected
                      ? 'bg-slate-950 border-cyan-400 ring-1 ring-cyan-500/40'
                      : isValidated
                        ? 'bg-emerald-950/30 border-emerald-800/70 hover:border-emerald-600'
                        : isActive
                          ? 'bg-slate-950/90 border-purple-800/70 hover:border-purple-600'
                          : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-1 font-mono text-[10px]">
                      <span className="font-bold text-cyan-300">{tactic.tacticId}</span>
                      <span
                        className={`font-bold ${
                          isValidated
                            ? 'text-emerald-400'
                            : isActive
                              ? 'text-purple-300'
                              : 'text-slate-500'
                        }`}
                      >
                        {isValidated
                          ? isFr
                            ? 'CLOS'
                            : 'VERIFIED'
                          : isActive
                            ? isFr
                              ? 'ACTIF'
                              : 'ACTIVE'
                            : 'MAPPED'}
                      </span>
                    </div>
                    <div className="text-xs font-bold text-slate-100 leading-snug">
                      {isFr ? tactic.nameFr : tactic.nameEn}
                    </div>
                  </div>

                  <div className="pt-1.5 border-t border-slate-800/80 space-y-0.5 font-mono text-[10px]">
                    <div className="text-sky-300 truncate">
                      CSF {tactic.nistCsfFunction} · {tactic.nistCsfCategory.split(' ')[0]}
                    </div>
                    <div className="text-slate-400 truncate">
                      NIST {tactic.nist80053Controls.slice(0, 2).join(', ')}
                    </div>
                    <div className="text-amber-300 truncate">
                      {isFr
                        ? tactic.ebiosRmWorkshop.split('—')[0].trim()
                        : tactic.ebiosRmWorkshopEn.split('—')[0].trim()}
                      {isSyncedBrief ? ' · LIVE' : ''}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Selected Tactic Deep Governance & Tri-Team Detail Panel */}
          <div
            data-testid="selected-mitre-tactic-detail"
            className="p-4 rounded-xl bg-slate-950 border border-cyan-900/60 space-y-3"
          >
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-2.5 border-b border-slate-800">
              <div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <span className="font-bold text-cyan-300">
                    {selectedTactic.matrix} · {selectedTactic.tacticId}
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-sky-300">
                    NIST CSF 2.0 ({selectedTactic.nistCsfFunction}: {selectedTactic.nistCsfCategory})
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-amber-300">
                    {isFr ? selectedTactic.ebiosRmWorkshop : selectedTactic.ebiosRmWorkshopEn}
                  </span>
                </div>
                <h4 className="text-sm font-bold text-slate-100 mt-0.5">
                  {isFr ? selectedTactic.nameFr : selectedTactic.nameEn}
                </h4>
              </div>

              <button
                type="button"
                data-testid="stage-mitre-tactic-to-teams-btn"
                onClick={() => handleStageTacticToTeams(selectedTactic)}
                className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-mono font-bold text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 self-start md:self-auto"
              >
                {stagedTacticFeedback === selectedTactic.tacticId ? (
                  <>
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>
                      {isFr ? 'Synchronisé Red / Blue / Purple' : 'Staged to Red / Blue / Purple'}
                    </span>
                  </>
                ) : (
                  <>
                    <Radio className="w-3.5 h-3.5" />
                    <span>
                      {isFr
                        ? 'Diffuser vers Red / Blue / Purple'
                        : 'Stage into Red / Blue / Purple Queue'}
                    </span>
                  </>
                )}
              </button>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[10px] font-bold uppercase text-sky-400">
                  NIST CSF 2.0 &amp; SP 800-53 Rev. 5
                </div>
                <div className="text-slate-200 font-semibold">
                  {isFr ? selectedTactic.nistCsfLabelFr : selectedTactic.nistCsfLabelEn}
                </div>
                <div className="font-mono text-[11px] text-cyan-300">
                  Controls: {selectedTactic.nist80053Controls.join(' · ')}
                </div>
                <div className="font-mono text-[10px] text-slate-400">
                  {isFr ? 'Techniques clés : ' : 'Key Techniques: '}
                  {selectedTactic.sampleTechniques.join(' · ')}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[10px] font-bold uppercase text-amber-400">
                  ANSSI EBIOS Risk Manager
                </div>
                <div className="text-slate-200 font-semibold">
                  {isFr ? selectedTactic.ebiosRmWorkshop : selectedTactic.ebiosRmWorkshopEn}
                </div>
                <p className="text-slate-400 leading-relaxed text-[11px]">
                  {isFr ? selectedTactic.ebiosRmFocusFr : selectedTactic.ebiosRmFocusEn}
                </p>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 font-mono text-[11px]">
                <div className="text-[10px] font-bold uppercase text-purple-300">
                  {isFr ? 'Alignement Red · Blue · Purple' : 'Red · Blue · Purple Execution'}
                </div>
                <div className="text-rose-300 break-all">
                  <span className="font-bold">RED:</span> {selectedTactic.redEmulationHint}
                </div>
                <div className="text-sky-300">
                  <span className="font-bold">BLUE:</span> {selectedTactic.blueDetectionControl}
                </div>
                <div className="text-purple-200 font-sans">
                  <span className="font-mono font-bold text-purple-400">PURPLE:</span>{' '}
                  {selectedTactic.purpleValidationGoal}
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* Unified NIST CSF 2.0 + NIST SP 800-53 Rev. 5 + ANSSI EBIOS-RM (5 Workshops) Governance View */
        <div className="space-y-5">
          {/* NIST CSF 2.0 (6 Functions) */}
          <div className="space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-sky-300">
              <Shield className="w-4 h-4 shrink-0" />
              <span>
                {isFr
                  ? 'NIST CSF 2.0 (6 Fonctions) × NIST SP 800-53 Rev. 5 — Couverture ATT&CK Temps Réel'
                  : 'NIST CSF 2.0 (6 Functions) × NIST SP 800-53 Rev. 5 — Live ATT&CK Coverage'}
              </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {NIST_CSF_2_0_FUNCTIONS.map((fn) => {
                const mappedTactics = ALL_MITRE_TACTICS.filter(
                  (t) => t.nistCsfFunction === fn.code
                );
                const coveredCount = mappedTactics.filter((t) =>
                  coverageSets.activeSet.has(t.tacticId)
                ).length;

                return (
                  <div
                    key={fn.code}
                    className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="text-sm font-bold text-sky-300">
                        {isFr ? fn.nameFr : fn.nameEn}
                      </span>
                      <span className="text-[11px] text-emerald-400 font-bold tabular-nums">
                        {coveredCount}/{mappedTactics.length} ATT&amp;CK
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-300">
                      {fn.keyCategories.join(' · ')}
                    </div>
                    <div className="text-[11px] font-mono text-cyan-300">
                      NIST SP 800-53: {fn.nist80053Families.join(', ')}
                    </div>
                    <div className="text-[11px] text-amber-300/90 leading-snug pt-1 border-t border-slate-800/80">
                      EBIOS-RM: {isFr ? fn.ebiosRmAlignmentFr : fn.ebiosRmAlignmentEn}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* ANSSI EBIOS Risk Manager — All 5 Workshops */}
          <div className="space-y-2.5 pt-2 border-t border-slate-800">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-amber-300">
              <Scale className="w-4 h-4 shrink-0" />
              <span>
                {isFr
                  ? 'ANSSI EBIOS Risk Manager (5 Ateliers) — Cohérence Stratégique & Opérationnelle ATT&CK'
                  : 'ANSSI EBIOS Risk Manager (5 Workshops) — Strategic & Operational ATT&CK Coherence'}
              </span>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-5 gap-2.5">
              {ANSSI_EBIOS_RM_WORKSHOPS.map((ws) => (
                <div
                  key={ws.id}
                  className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2 flex flex-col justify-between"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between font-mono text-[10px]">
                      <span className="font-bold text-amber-400">
                        {isFr ? `ATELIER ${ws.number}` : `WORKSHOP ${ws.number}`}
                      </span>
                      <span className="text-sky-300">CSF: {ws.nistCsfLinks.join('/')}</span>
                    </div>
                    <div className="text-xs font-bold text-slate-100 leading-snug">
                      {isFr ? ws.titleFr : ws.titleEn}
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      {isFr ? ws.deliverableFr : ws.deliverableEn}
                    </p>
                  </div>
                  <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[10px]">
                    <div className="font-mono text-cyan-300">
                      800-53: {ws.nist80053Links.join(' · ')}
                    </div>
                    <div className="text-purple-300 leading-snug">
                      {isFr ? ws.mitreRoleFr : ws.mitreRoleEn}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
