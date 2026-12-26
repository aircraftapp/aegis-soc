import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Lock,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import {
  INSTITUTION_SCOPE_LABELS,
  type FinancialInstitutionScope,
} from '../../data/centralBankOpsData';
import {
  DATA_CLASSIFICATION_LABELS,
  evaluateCrossBorderTransfer,
  INITIAL_RESIDENCY_CORRIDORS,
  JURISDICTION_LABELS,
  type DataClassificationId,
  type JurisdictionCode,
} from '../../data/enterpriseFinancialResilienceData';

interface CrossBorderResidencySanctionsPanelProps {
  institutionScope: FinancialInstitutionScope;
  onEnforceGeoEgressBlock: (payload: {
    cidr: string;
    jurisdictionLabel: string;
    reason: string;
  }) => void;
}

export const CrossBorderResidencySanctionsPanel: React.FC<
  CrossBorderResidencySanctionsPanelProps
> = ({ institutionScope, onEnforceGeoEgressBlock }) => {
  const [simSector, setSimSector] = useState<Exclude<FinancialInstitutionScope, 'ALL'>>(
    institutionScope === 'ALL' ? 'MNC_TREASURY' : institutionScope
  );
  const [sourceJurisdiction, setSourceJurisdiction] =
    useState<JurisdictionCode>('INDIA_RBI');
  const [destJurisdiction, setDestJurisdiction] =
    useState<JurisdictionCode>('US_NYDFS_SEC');
  const [dataClass, setDataClass] = useState<DataClassificationId>(
    'PAYMENT_CLEARING_LEDGER'
  );
  const [enforcedNotice, setEnforcedNotice] = useState<string | null>(null);

  const visibleCorridors = useMemo(() => {
    if (institutionScope === 'ALL') return INITIAL_RESIDENCY_CORRIDORS;
    return INITIAL_RESIDENCY_CORRIDORS.filter((c) =>
      c.applicableSectors.includes(institutionScope)
    );
  }, [institutionScope]);

  const evalResult = useMemo(
    () =>
      evaluateCrossBorderTransfer({
        sector: simSector,
        source: sourceJurisdiction,
        destination: destJurisdiction,
        classification: dataClass,
      }),
    [simSector, sourceJurisdiction, destJurisdiction, dataClass]
  );

  const handleEnforceBlock = (cidr: string, label: string, reason: string) => {
    onEnforceGeoEgressBlock({ cidr, jurisdictionLabel: label, reason });
    setEnforcedNotice(
      `Pushed sovereign egress deny rule for ${cidr} (${label}) to Global Deny List & 15,000+ firewall shards.`
    );
  };

  return (
    <div className="space-y-5" data-testid="cross-border-residency-sanctions-panel">
      {/* Header */}
      <div className="border-b border-slate-800 pb-4 space-y-1">
        <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
          <Globe className="w-4 h-4 shrink-0" />
          <span>GDPR · RBI Localization · FINMA · PIPL · NYDFS · OFAC/EU Sanctions Guard</span>
        </div>
        <h2 className="text-lg font-bold text-slate-100">
          Cross-Border MNC, Banking &amp; Insurance Data Residency &amp; Sanctions Firewall Guard
        </h2>
        <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
          Pre-flight evaluates cross-border payment ledgers, policyholder health/claims records, MNC SAP/HR transfers, and trading order books against statutory localization laws and OFAC/EU/UN sanctions, synthesizing and enforcing wire-speed firewall egress rules across 15,000+ nodes.
        </p>
      </div>

      {enforcedNotice && (
        <div className="px-3.5 py-2 rounded-lg bg-emerald-950/30 border border-emerald-800/70 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span>{enforcedNotice}</span>
          <button
            type="button"
            onClick={() => setEnforcedNotice(null)}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Interactive Cross-Border Transfer Pre-Flight Evaluator */}
      <div className="bg-slate-950 border border-cyan-900/60 rounded-xl p-4 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div className="text-xs font-mono font-bold text-cyan-300 flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-cyan-400" />
            <span>Interactive Cross-Border Transfer &amp; Sanctions Pre-Flight Evaluator</span>
          </div>
          <span className="text-[10.5px] font-mono text-slate-400">
            Deterministic Jurisdiction Policy Engine
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs font-mono">
          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">Institution Sector</label>
            <select
              aria-label="Institution sector"
              value={simSector}
              onChange={(e) =>
                setSimSector(e.target.value as Exclude<FinancialInstitutionScope, 'ALL'>)
              }
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100"
            >
              {(
                [
                  'CENTRAL_BANK',
                  'TIER1_BANK',
                  'INSURANCE',
                  'MNC_TREASURY',
                  'NON_BANK_FI',
                ] as const
              ).map((s) => (
                <option key={s} value={s}>
                  {INSTITUTION_SCOPE_LABELS[s]}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">Source Jurisdiction</label>
            <select
              aria-label="Source jurisdiction"
              value={sourceJurisdiction}
              onChange={(e) => setSourceJurisdiction(e.target.value as JurisdictionCode)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100"
            >
              {(Object.keys(JURISDICTION_LABELS) as JurisdictionCode[]).map((code) => (
                <option key={code} value={code}>
                  {JURISDICTION_LABELS[code]}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">Destination Jurisdiction</label>
            <select
              aria-label="Destination jurisdiction"
              value={destJurisdiction}
              onChange={(e) => setDestJurisdiction(e.target.value as JurisdictionCode)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100"
            >
              {(Object.keys(JURISDICTION_LABELS) as JurisdictionCode[]).map((code) => (
                <option key={code} value={code}>
                  {JURISDICTION_LABELS[code]}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-[10.5px] text-slate-400">Data Classification</label>
            <select
              aria-label="Data classification"
              value={dataClass}
              onChange={(e) => setDataClass(e.target.value as DataClassificationId)}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-2 text-slate-100"
            >
              {(Object.keys(DATA_CLASSIFICATION_LABELS) as DataClassificationId[]).map(
                (cls) => (
                  <option key={cls} value={cls}>
                    {DATA_CLASSIFICATION_LABELS[cls]}
                  </option>
                )
              )}
            </select>
          </div>
        </div>

        {/* Verdict Readout */}
        <div
          className={`rounded-lg border p-4 space-y-3 ${
            evalResult.verdict === 'DENY_EGRESS_MANDATORY'
              ? 'bg-rose-950/25 border-rose-700/70'
              : evalResult.verdict === 'RESTRICT_LOCAL_MIRROR_ONLY'
                ? 'bg-amber-950/20 border-amber-700/70'
                : 'bg-emerald-950/20 border-emerald-700/70'
          }`}
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div
                className={`text-sm font-bold flex items-center gap-2 ${
                  evalResult.verdict === 'DENY_EGRESS_MANDATORY'
                    ? 'text-rose-300'
                    : evalResult.verdict === 'RESTRICT_LOCAL_MIRROR_ONLY'
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                }`}
              >
                {evalResult.verdict === 'DENY_EGRESS_MANDATORY' ? (
                  <ShieldBan className="w-4 h-4 shrink-0" />
                ) : evalResult.verdict === 'RESTRICT_LOCAL_MIRROR_ONLY' ? (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                )}
                <span>{evalResult.headline}</span>
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                Legal Basis: {evalResult.legalBasis}
              </div>
            </div>

            {evalResult.suggestedDenyCidr && (
              <button
                type="button"
                onClick={() =>
                  handleEnforceBlock(
                    evalResult.suggestedDenyCidr!,
                    `${sourceJurisdiction} -> ${destJurisdiction}`,
                    `${evalResult.headline} (${evalResult.legalBasis})`
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500 hover:bg-rose-400 text-slate-950 text-xs font-mono font-bold cursor-pointer whitespace-nowrap shrink-0"
              >
                <ShieldBan className="w-3.5 h-3.5" />
                <span>Enforce Egress Block ({evalResult.suggestedDenyCidr})</span>
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
            <div className="space-y-1.5">
              <div className="font-mono text-[10.5px] text-slate-400">
                Mandatory Technical &amp; Cryptographic Controls
              </div>
              <ul className="space-y-1 text-slate-200 list-disc pl-4">
                {evalResult.requiredControls.map((ctrl) => (
                  <li key={ctrl}>{ctrl}</li>
                ))}
              </ul>
            </div>
            <div className="space-y-1.5">
              <div className="font-mono text-[10.5px] text-slate-400">
                Synthesized Perimeter Firewall Directive (OpenBSD PF / nftables)
              </div>
              <pre className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-[10.5px] font-mono text-cyan-200 overflow-x-auto whitespace-pre-wrap">
                {evalResult.firewallSnippet}
              </pre>
            </div>
          </div>
        </div>
      </div>

      {/* Active Jurisdictional Corridor Matrix */}
      <div className="overflow-x-auto bg-slate-950 border border-slate-800 rounded-xl">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
              <th className="py-3 px-3 font-semibold">Jurisdiction &amp; Statute</th>
              <th className="py-3 px-3 font-semibold">Localization / Sanctions Mandate</th>
              <th className="py-3 px-3 font-semibold">Cryptographic Guard</th>
              <th className="py-3 px-3 font-semibold">Fleet Coverage</th>
              <th className="py-3 px-3 font-semibold text-right">Posture / Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {visibleCorridors.map((corr) => (
              <tr key={corr.id} className="hover:bg-slate-900/50 transition-colors">
                <td className="py-3 px-3 align-top max-w-[220px]">
                  <div className="font-semibold text-slate-100">
                    {JURISDICTION_LABELS[corr.jurisdiction]}
                  </div>
                  <div className="text-[10.5px] font-mono text-cyan-300 mt-0.5">
                    {corr.regulatoryCitation}
                  </div>
                </td>
                <td className="py-3 px-3 align-top max-w-[270px] text-slate-300 leading-snug">
                  <div>{corr.localizationMandate}</div>
                  <div className="font-mono text-[10px] text-slate-500 mt-1">
                    CIDR: {corr.enforcedCidrOrAsnSample}
                  </div>
                </td>
                <td className="py-3 px-3 align-top max-w-[220px] font-mono text-[10.5px] text-emerald-300">
                  {corr.requiredCryptoControl}
                </td>
                <td className="py-3 px-3 align-top font-mono text-[11px] text-slate-200 tabular-nums whitespace-nowrap">
                  {corr.enforcedAcrossFleetNodes.toLocaleString()} nodes
                </td>
                <td className="py-3 px-3 align-top text-right font-mono whitespace-nowrap">
                  <div className="inline-flex flex-col items-end gap-1.5">
                    <span
                      className={`inline-flex items-center gap-1 text-[10.5px] font-bold ${
                        corr.firewallEnforcedAction === 'BLOCK_EGRESS_STRICT'
                          ? 'text-rose-400'
                          : corr.firewallEnforcedAction === 'LOCAL_MIRROR_ONLY'
                            ? 'text-amber-300'
                            : 'text-emerald-400'
                      }`}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>{corr.firewallEnforcedAction.replace(/_/g, ' ')}</span>
                    </span>
                    {corr.firewallEnforcedAction === 'BLOCK_EGRESS_STRICT' && (
                      <button
                        type="button"
                        onClick={() =>
                          handleEnforceBlock(
                            corr.enforcedCidrOrAsnSample.split(' ')[0],
                            JURISDICTION_LABELS[corr.jurisdiction],
                            `${corr.regulatoryCitation} — ${corr.localizationMandate}`
                          )
                        }
                        className="px-2.5 py-1 rounded bg-rose-950/60 hover:bg-rose-900/80 border border-rose-700/70 text-rose-200 text-[10px] font-semibold cursor-pointer"
                      >
                        Push Block to Fleet
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
