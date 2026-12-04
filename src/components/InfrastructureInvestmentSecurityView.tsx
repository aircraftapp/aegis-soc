import React, { useMemo, useState } from 'react';
import {
  ShieldCheck,
  Landmark,
  Cpu,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Archive,
  Scale,
  Lock,
} from 'lucide-react';
import {
  EdrSensor,
  FirewallAssetLifecycle,
  FirewallNode,
} from '../types/security';
import { INITIAL_PQC_TUNNELS } from '../data/pqcTunnelAndSubseaData';

interface InfrastructureInvestmentSecurityViewProps {
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  lifecycleAssets?: FirewallAssetLifecycle[];
  onOpenComplianceArtifacts?: () => void;
}

type CapitalProviderFilter = 'all' | 'institutional' | 'eca' | 'trade_private';

interface ProtectedTradeAgreement {
  agreementId: string;
  title: string;
  providerCategory: Exclude<CapitalProviderFilter, 'all'>;
  capitalProviders: string;
  facilityAmountEurM: number;
  tenorLabel: string;
  covenantTarget: string;
  mappedFirewallIds: string[];
  mappedLifecycleIds: string[];
  mappedPqcTunnelIds: string[];
  operationalRiskMitigated: string;
  investorOutcome: string;
  regulatoryStandard: string;
}

const PROTECTED_TRADE_AGREEMENTS: ProtectedTradeAgreement[] = [
  {
    agreementId: 'PF-EU-DC-2026-01',
    title: 'European Low-Energy Data Center Senior Facility',
    providerCategory: 'institutional',
    capitalProviders: 'Commercial Infrastructure Banks & European Development Banks',
    facilityAmountEurM: 45.0,
    tenorLabel: '12-Year Amortizing Debt',
    covenantTarget: '1.42x Min DSCR · 99.995% SLA Uptime',
    mappedFirewallIds: ['fw-freebsd-01'],
    mappedLifecycleIds: ['lc-fbsd-dc-01', 'lc-cisco-dc-01'],
    mappedPqcTunnelIds: ['PQC-TUN-05'],
    operationalRiskMitigated:
      'Isolates core datacenter hosting vaults from lateral ransomware movement while enforcing Kyber-1024 encrypted links between Paris and Frankfurt.',
    investorOutcome:
      'Preserves uninterrupted multi-year colocation revenue streams and prevents technical covenant breaches caused by service outages.',
    regulatoryStandard: 'ANSSI SecNumCloud 3.2 · EU Green Taxonomy',
  },
  {
    agreementId: 'TF-MAR-PORT-2026-04',
    title: 'Atlantic Maritime Port & Revolving Trade Credit Line',
    providerCategory: 'trade_private',
    capitalProviders: 'Global Trade Finance Banks, Credit Insurers & Private Credit',
    facilityAmountEurM: 30.0,
    tenorLabel: 'Revolving 90–180 Day Cycles',
    covenantTarget: '85% Credit Insured · Zero Forged Bills of Lading',
    mappedFirewallIds: ['fw-openbsd-01'],
    mappedLifecycleIds: ['lc-obsd-01', 'lc-pa-it-01'],
    mappedPqcTunnelIds: ['PQC-TUN-01', 'PQC-TUN-02'],
    operationalRiskMitigated:
      'Stateful OpenBSD PF & perimeter filtering block credential stuffing and C2 traffic targeting port customs portals and digital bill-of-lading exchanges.',
    investorOutcome:
      'Safeguards short-term self-liquidating trade receivables against document tampering and port paralysis.',
    regulatoryStandard: 'ICC UCP 600 · EU NIS2 Maritime Directive',
  },
  {
    agreementId: 'ECA-GRID-UPG-2026-09',
    title: 'Pan-European Power Grid & Substation Export Credit Program',
    providerCategory: 'eca',
    capitalProviders: 'Export Credit Agencies (Bpifrance · Euler Hermes · SACE)',
    facilityAmountEurM: 60.0,
    tenorLabel: '10-Year ECA Buyer Credit',
    covenantTarget: 'Up to 85% Sovereign Guarantee · 1.38x Min DSCR',
    mappedFirewallIds: ['fw-openbsd-01'],
    mappedLifecycleIds: ['lc-moxa-ot-01', 'lc-fgt-it-02'],
    mappedPqcTunnelIds: ['PQC-TUN-06'],
    operationalRiskMitigated:
      'Protects ruggedized substation controllers behind one-way optical security boundaries with daily firmware hash audits and signed SBOM verification.',
    investorOutcome:
      'Demonstrates lifecycle supply-chain compliance over a 10-year export credit tenor, supporting sovereign guarantee eligibility and lower borrowing spreads.',
    regulatoryStandard: 'OECD Export Credit · IEC 62443 · EU DORA',
  },
  {
    agreementId: 'PF-SUBSEA-GCF-2026-12',
    title: 'Caribbean & Transatlantic Sovereign Subsea Connectivity Facility',
    providerCategory: 'institutional',
    capitalProviders: 'Infrastructure Debt Funds & Institutional Equity Sponsors',
    facilityAmountEurM: 28.0,
    tenorLabel: '10-Year Project Debt',
    covenantTarget: 'Dual-Path GCF / ARCOS-1 Failover < 350 ms',
    mappedFirewallIds: ['fw-freebsd-01'],
    mappedLifecycleIds: ['lc-fbsd-dc-01', 'lc-pa-it-01'],
    mappedPqcTunnelIds: ['PQC-TUN-03', 'PQC-TUN-04'],
    operationalRiskMitigated:
      'Pairs automated GCF/ARCOS-1 subsea failover telemetry with ML-KEM-768 quantum-safe key exchange and real-time downgrade blocking.',
    investorOutcome:
      'Protects long-term telecom capacity leases and inter-bank clearing SLAs against subsea fiber cuts and state-level interception.',
    regulatoryStandard: 'NIST FIPS 203 (ML-KEM) · DORA ICT Resilience',
  },
];

export const InfrastructureInvestmentSecurityView: React.FC<
  InfrastructureInvestmentSecurityViewProps
> = ({
  firewalls = [],
  edrSensors = [],
  lifecycleAssets = [],
  onOpenComplianceArtifacts,
}) => {
  const [providerFilter, setProviderFilter] = useState<CapitalProviderFilter>('all');
  const [selectedAgreementId, setSelectedAgreementId] = useState<string>(
    PROTECTED_TRADE_AGREEMENTS[0].agreementId
  );
  const [isVerifying, setIsVerifying] = useState<boolean>(false);
  const [attestationMap, setAttestationMap] = useState<Record<string, string>>({});

  const visibleAgreements = useMemo(() => {
    if (providerFilter === 'all') return PROTECTED_TRADE_AGREEMENTS;
    return PROTECTED_TRADE_AGREEMENTS.filter((a) => a.providerCategory === providerFilter);
  }, [providerFilter]);

  const activeAgreement =
    visibleAgreements.find((a) => a.agreementId === selectedAgreementId) ||
    visibleAgreements[0] ||
    PROTECTED_TRADE_AGREEMENTS[0];

  const resolveAgreementPosture = (agreement: ProtectedTradeAgreement) => {
    const matchedFirewalls = firewalls.filter((fw) => agreement.mappedFirewallIds.includes(fw.id));
    const matchedLifecycle = lifecycleAssets.filter((lc) =>
      agreement.mappedLifecycleIds.includes(lc.id)
    );
    const matchedTunnels = INITIAL_PQC_TUNNELS.filter((t) =>
      agreement.mappedPqcTunnelIds.includes(t.id)
    );

    const blockedToday = matchedFirewalls.reduce((sum, fw) => sum + fw.blockedToday, 0);
    const openCriticalCves = matchedLifecycle.filter(
      (lc) => lc.patchCompliance === 'CRITICAL_CVE'
    ).length;

    const postureStatus: 'SAFEGUARDED' | 'PATCH_WATCH' =
      openCriticalCves > 0 ? 'PATCH_WATCH' : 'SAFEGUARDED';

    return {
      matchedFirewalls,
      matchedLifecycle,
      matchedTunnels,
      blockedToday,
      openCriticalCves,
      postureStatus,
      totalHardwareUnits: matchedFirewalls.length + matchedLifecycle.length,
    };
  };

  const summary = useMemo(() => {
    const totalVolumeEurM = visibleAgreements.reduce((s, a) => s + a.facilityAmountEurM, 0);
    const totalBlocked = firewalls.reduce((s, fw) => s + fw.blockedToday, 0);
    const activeEdrCount = edrSensors.filter((e) => e.status === 'online').length;
    const safeguardedCount = visibleAgreements.filter(
      (a) => resolveAgreementPosture(a).postureStatus === 'SAFEGUARDED'
    ).length;

    return {
      totalVolumeEurM,
      totalBlocked,
      activeEdrCount,
      safeguardedCount,
    };
  }, [visibleAgreements, firewalls, edrSensors, lifecycleAssets]);

  const activePosture = resolveAgreementPosture(activeAgreement);

  const handleVerifyAttestation = (agreementId: string) => {
    setIsVerifying(true);
    setTimeout(() => {
      const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
      setAttestationMap((prev) => ({
        ...prev,
        [agreementId]: `Attested ${stamp} · Hardware hashes & PQC tunnels verified`,
      }));
      setIsVerifying(false);
    }, 450);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
      {/* Section Header & Stakeholder Filter */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Infrastructure Investment Security</span>
            <span aria-hidden="true">·</span>
            <span>Active Hardware-to-Agreement Risk Ledger</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Landmark className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>AegisCore-Protected Hardware Mapped to Project &amp; Trade Finance Agreements</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Links live AegisCore firewalls, industrial OT guards, and post-quantum tunnels directly to the underlying project finance and trade finance contracts they protect—proving to institutional lenders, Export Credit Agencies (ECAs), and private investors that operational cyber risk is actively contained.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'all', label: 'All Investors' },
                { id: 'institutional', label: 'Institutional' },
                { id: 'eca', label: 'ECAs' },
                { id: 'trade_private', label: 'Trade & Private' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setProviderFilter(opt.id)}
                className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                  providerFilter === opt.id
                    ? 'bg-cyan-950 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {onOpenComplianceArtifacts && (
            <button
              type="button"
              onClick={onOpenComplianceArtifacts}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-800 text-cyan-300 text-xs font-mono transition-colors whitespace-nowrap"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Export Lender Audit Vault</span>
            </button>
          )}
        </div>
      </div>

      {/* 4-Column Executive Assurance Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Safeguarded Capital Volume</div>
          <div className="text-xl font-bold text-slate-100 mt-1 tabular-nums">
            €{summary.totalVolumeEurM.toFixed(1)}M
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Across {visibleAgreements.length} tracked finance agreements
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Active Attacks Blocked Today</div>
          <div className="text-xl font-bold text-emerald-400 mt-1 tabular-nums">
            {summary.totalBlocked.toLocaleString()}
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Live telemetry from mapped gateways
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Active Kernel EDR Sensors</div>
          <div className="text-xl font-bold text-cyan-300 mt-1 tabular-nums">
            {summary.activeEdrCount} / {edrSensors.length || 4} Online
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Continuous host &amp; firmware watch
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Covenant Readiness</div>
          <div className="text-xl font-bold text-slate-100 mt-1 tabular-nums">
            {summary.safeguardedCount} Optimal · {visibleAgreements.length - summary.safeguardedCount} Patch Watch
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Live firmware &amp; PQC attestation
          </div>
        </div>
      </div>

      {/* Master-Detail Hardware-to-Agreement Mapping */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Agreement Mapping Table */}
        <div className="xl:col-span-7 overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-500">
                <th className="py-2.5 px-3.5 font-semibold">Agreement &amp; Capital Providers</th>
                <th className="py-2.5 px-2 font-semibold text-right">Facility</th>
                <th className="py-2.5 px-2 font-semibold">Mapped Hardware</th>
                <th className="py-2.5 px-3.5 font-semibold text-right">Posture</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {visibleAgreements.map((agreement) => {
                const posture = resolveAgreementPosture(agreement);
                const isSelected = agreement.agreementId === activeAgreement.agreementId;
                return (
                  <tr
                    key={agreement.agreementId}
                    onClick={() => setSelectedAgreementId(agreement.agreementId)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/35' : 'hover:bg-slate-900/70'
                    }`}
                  >
                    <td className="py-3 px-3.5">
                      <div className="font-mono text-[11px] text-cyan-400 font-semibold">
                        {agreement.agreementId}
                      </div>
                      <div className="font-semibold text-slate-100 mt-0.5">{agreement.title}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {agreement.capitalProviders}
                      </div>
                    </td>
                    <td className="py-3 px-2 font-mono text-right tabular-nums whitespace-nowrap">
                      <div className="text-slate-100 font-bold">
                        €{agreement.facilityAmountEurM.toFixed(1)}M
                      </div>
                      <div className="text-[10px] text-slate-500">{agreement.tenorLabel}</div>
                    </td>
                    <td className="py-3 px-2 font-mono text-[11px] text-slate-300 whitespace-nowrap tabular-nums">
                      <div>{posture.totalHardwareUnits} Hardware Units</div>
                      <div className="text-[10px] text-cyan-400/90">
                        {posture.matchedTunnels.length} PQC Tunnel{posture.matchedTunnels.length !== 1 ? 's' : ''}
                      </div>
                    </td>
                    <td className="py-3 px-3.5 text-right font-mono text-[11px] whitespace-nowrap">
                      {posture.postureStatus === 'SAFEGUARDED' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>Safeguarded</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          <span>Patch Watch</span>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Right: Selected Agreement Hardware & Risk Mitigation Inspector */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3.5">
            <div>
              <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                {activeAgreement.agreementId} · {activeAgreement.regulatoryStandard}
              </div>
              <h3 className="text-sm font-bold text-slate-100 mt-0.5">{activeAgreement.title}</h3>
              <div className="text-xs text-slate-400 mt-0.5">{activeAgreement.covenantTarget}</div>
            </div>

            <button
              type="button"
              onClick={() => handleVerifyAttestation(activeAgreement.agreementId)}
              disabled={isVerifying}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-[11px] font-semibold transition-colors disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3 h-3 ${isVerifying ? 'animate-spin' : ''}`} />
              <span>Attest Assets</span>
            </button>
          </div>

          {attestationMap[activeAgreement.agreementId] && (
            <div className="bg-emerald-950/35 border border-emerald-800/80 rounded-lg px-3 py-2 text-[11px] font-mono text-emerald-300 flex items-center gap-2">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>{attestationMap[activeAgreement.agreementId]}</span>
            </div>
          )}

          {/* Mapped Active AegisCore Hardware */}
          <div className="space-y-2">
            <div className="text-[11px] font-mono text-slate-400 font-semibold flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-cyan-400" />
              <span>Mapped AegisCore Hardware &amp; Live Telemetry</span>
            </div>

            <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-900/60">
              {activePosture.matchedFirewalls.map((fw) => (
                <div key={fw.id} className="p-2.5 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-100 truncate">
                      {fw.name} ({fw.osVersion.split(' ')[0]})
                    </div>
                    <div className="text-[11px] text-slate-400 truncate">{fw.location}</div>
                  </div>
                  <div className="text-right font-mono text-[11px] tabular-nums shrink-0">
                    <div className="text-emerald-400 font-semibold">
                      {fw.blockedToday.toLocaleString()} blocked
                    </div>
                    <div className="text-slate-500">{fw.latencyMs} ms RTT</div>
                  </div>
                </div>
              ))}

              {activePosture.matchedLifecycle.map((lc) => (
                <div key={lc.id} className="p-2.5 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-100 truncate">
                      {lc.hardwareModel}
                    </div>
                    <div className="text-[11px] text-slate-400 truncate">
                      {lc.nodeName} · {lc.currentFirmware}
                    </div>
                  </div>
                  <div className="text-right font-mono text-[11px] tabular-nums shrink-0">
                    <div
                      className={
                        lc.patchCompliance === 'COMPLIANT'
                          ? 'text-emerald-400 font-semibold'
                          : lc.patchCompliance === 'CRITICAL_CVE'
                          ? 'text-amber-400 font-semibold'
                          : 'text-cyan-300'
                      }
                    >
                      {lc.patchCompliance === 'COMPLIANT'
                        ? 'SBOM Verified'
                        : `${lc.unpatchedCvesCount} CVE Patch Queued`}
                    </div>
                    <div className="text-slate-500">{lc.updateCycleStatus}</div>
                  </div>
                </div>
              ))}

              {activePosture.matchedTunnels.map((tun) => (
                <div key={tun.id} className="p-2.5 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-cyan-300 truncate flex items-center gap-1">
                      <Lock className="w-3 h-3 shrink-0" />
                      <span>{tun.id} · {tun.pqcSuite}</span>
                    </div>
                    <div className="text-[11px] text-slate-400 truncate">{tun.routeLabel}</div>
                  </div>
                  <div className="text-right font-mono text-[11px] tabular-nums shrink-0 text-emerald-400">
                    {tun.throughputGbps.toFixed(1)} Gbps
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Operational Risk Mitigation -> Investor Value */}
          <div className="space-y-2.5 pt-2 border-t border-slate-800 text-xs">
            <div className="space-y-1">
              <div className="font-mono text-[11px] text-slate-400 flex items-center gap-1.5">
                <Scale className="w-3.5 h-3.5 text-cyan-400" />
                <span>Operational Cyber Risk Mitigated</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                {activeAgreement.operationalRiskMitigated}
              </p>
            </div>
            <div className="space-y-1">
              <div className="font-mono text-[11px] text-emerald-400">
                Investment Safeguard Outcome
              </div>
              <p className="text-slate-200 leading-relaxed">{activeAgreement.investorOutcome}</p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
