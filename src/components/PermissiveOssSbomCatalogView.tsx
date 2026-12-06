import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  Layers,
  Scale,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  COPYLEFT_WATCHLIST,
  OssDomainCategory,
  PERMISSIVE_OSS_CATALOG,
  PermissiveLicenseFamily,
  PermissiveOssSolution,
} from '../data/permissiveOssCatalogData';
import { formatZuluTime } from '../utils/zuluTime';

type LicenseFilter = 'ALL' | PermissiveLicenseFamily;
type CategoryFilter = 'ALL' | OssDomainCategory;

const DOMAIN_CATEGORIES: OssDomainCategory[] = [
  'OS & Virtualization',
  'Firewall, Routing & Telecom NFV',
  'NSM, EDR & Threat Intel',
  'IAM, PAM & Zero Trust',
  'PKI, PQC & Cryptography',
  'Proxy, DNS & Zulu Time Sync',
  'Cloud, Storage, SIEM & DevSecOps',
];

function getLicenseDisplay(family: PermissiveLicenseFamily): {
  label: string;
  textClass: string;
} {
  if (family === 'BSD_ISC') {
    return { label: 'BSD / ISC', textClass: 'text-emerald-300' };
  }
  if (family === 'MIT') {
    return { label: 'MIT', textClass: 'text-cyan-300' };
  }
  return { label: 'Apache-2.0', textClass: 'text-violet-300' };
}

export const PermissiveOssSbomCatalogView: React.FC = () => {
  const [licenseFilter, setLicenseFilter] = useState<LicenseFilter>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedIds, setSelectedIds] = useState<string[]>(() =>
    PERMISSIVE_OSS_CATALOG.filter((item) => item.presets.includes('bsd_appliance')).map(
      (i) => i.id
    )
  );
  const [expandedId, setExpandedId] = useState<string | null>('openbsd-pf');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exportConfirmation, setExportConfirmation] = useState<string | null>(null);
  const [deploymentArchetype, setDeploymentArchetype] = useState<
    'commercial_appliance' | 'saas_xdr' | 'internal_soc'
  >('commercial_appliance');

  const counts = useMemo(() => {
    const bsd = PERMISSIVE_OSS_CATALOG.filter((i) => i.licenseFamily === 'BSD_ISC').length;
    const mit = PERMISSIVE_OSS_CATALOG.filter((i) => i.licenseFamily === 'MIT').length;
    const apache = PERMISSIVE_OSS_CATALOG.filter((i) => i.licenseFamily === 'APACHE_2').length;
    return {
      total: PERMISSIVE_OSS_CATALOG.length,
      bsd,
      mit,
      apache,
    };
  }, []);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return PERMISSIVE_OSS_CATALOG.filter((item) => {
      if (licenseFilter !== 'ALL' && item.licenseFamily !== licenseFilter) return false;
      if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
      if (!q) return true;
      const haystack = [
        item.name,
        item.spdxId,
        item.category,
        item.summary,
        item.sovereignRole,
        item.complianceFit.join(' '),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [licenseFilter, categoryFilter, searchQuery]);

  const selectedItems = useMemo(
    () => PERMISSIVE_OSS_CATALOG.filter((i) => selectedIds.includes(i.id)),
    [selectedIds]
  );

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
    setExportConfirmation(null);
  };

  const applyPreset = (preset: 'bsd_appliance' | 'telco_openstack' | 'ztna_pqc' | 'all') => {
    if (preset === 'all') {
      setSelectedIds(PERMISSIVE_OSS_CATALOG.map((i) => i.id));
    } else {
      setSelectedIds(
        PERMISSIVE_OSS_CATALOG.filter((i) => i.presets.includes(preset)).map((i) => i.id)
      );
    }
    setExportConfirmation(null);
  };

  const handleCopyCommand = (item: PermissiveOssSolution) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(item.verifyCommand);
    }
    setCopiedId(item.id);
    window.setTimeout(() => setCopiedId((curr) => (curr === item.id ? null : curr)), 1800);
  };

  const handleExportCycloneDxSbom = () => {
    const generatedAtZ = new Date().toISOString();
    const displayZ = formatZuluTime();
    const sbomPayload = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      metadata: {
        timestamp: generatedAtZ,
        component: {
          name: 'AegisCore-Sovereign-Permissive-Stack',
          type: 'platform',
          description:
            'Permissive-only Open Source SBOM (BSD / ISC / MIT / Apache-2.0) — Zero GPL/AGPL/SSPL Copyleft Policy',
        },
        licensesSummary: {
          totalSelected: selectedItems.length,
          bsdIsc: selectedItems.filter((i) => i.licenseFamily === 'BSD_ISC').length,
          mit: selectedItems.filter((i) => i.licenseFamily === 'MIT').length,
          apache2: selectedItems.filter((i) => i.licenseFamily === 'APACHE_2').length,
        },
      },
      components: selectedItems.map((item) => ({
        'bom-ref': `pkg:sovereign/${item.id}`,
        type: 'application',
        name: item.name,
        group: item.category,
        licenses: [{ license: { id: item.spdxId } }],
        description: item.summary,
        properties: [
          { name: 'sovereign:role', value: item.sovereignRole },
          { name: 'sovereign:patent-grant', value: item.patentGrant },
          { name: 'sovereign:compliance', value: item.complianceFit.join(', ') },
          { name: 'sovereign:verify-cmd', value: item.verifyCommand },
        ],
      })),
    };

    const blob = new Blob([JSON.stringify(sbomPayload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-permissive-sbom-${Date.now()}.cdx.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportConfirmation(
      `Exported CycloneDX 1.5 SBOM (${selectedItems.length} permissive components) at ${displayZ}.`
    );
  };

  return (
    <div className="space-y-6">
      {/* Header & Primary Export Bar */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
              <span className="text-emerald-300 font-semibold">BSD-2 / BSD-3 / ISC</span>
              <span aria-hidden="true">·</span>
              <span className="text-cyan-300 font-semibold">MIT</span>
              <span aria-hidden="true">·</span>
              <span className="text-violet-300 font-semibold">Apache-2.0 (Patent Grant)</span>
              <span aria-hidden="true">·</span>
              <span>Zero Copyleft Commercial &amp; Sovereign Clearance</span>
            </div>

            <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
              <Scale className="w-5 h-5 text-emerald-400 shrink-0" />
              <span>Permissive Open-Source Stack &amp; SPDX SBOM Catalog</span>
            </h1>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Audited catalog of enterprise, telecom NFV, OpenStack, PKI/PQC, and cybersecurity
              components governed strictly by permissive BSD/ISC, MIT, and Apache-2.0 licenses.
              Select components below to assemble and export a CycloneDX 1.5 SBOM free of GPL,
              AGPL, BSL, or SSPL obligations.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportCycloneDxSbom}
              disabled={selectedItems.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-400 hover:bg-emerald-300 disabled:opacity-40 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CycloneDX SBOM ({selectedItems.length})</span>
            </button>
          </div>
        </div>

        {exportConfirmation && (
          <div className="rounded-lg bg-emerald-950/30 border border-emerald-800/70 px-4 py-2.5 text-xs font-mono text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{exportConfirmation}</span>
          </div>
        )}

        {/* 4-Column Hairline License Distribution Summary */}
        <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950/50 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 font-mono">
          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Audited Permissive Solutions</div>
            <div className="text-xl font-bold text-slate-100 tabular-nums">{counts.total}</div>
            <div className="text-[11px] text-slate-500">
              {selectedItems.length} selected in active SBOM
            </div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">BSD-2 / BSD-3 / ISC</div>
            <div className="text-xl font-bold text-emerald-300 tabular-nums">{counts.bsd}</div>
            <div className="text-[11px] text-slate-500">OS · PF · Zeek · DPDK · Valkey</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">MIT Licensed</div>
            <div className="text-xl font-bold text-cyan-300 tabular-nums">{counts.mit}</div>
            <div className="text-[11px] text-slate-500">liboqs · CrowdSec · authentik · Nuclei</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Apache-2.0 (Patent Grant)</div>
            <div className="text-xl font-bold text-violet-300 tabular-nums">{counts.apache}</div>
            <div className="text-[11px] text-slate-500">OpenStack · Keycloak · OpenCTI · OTel</div>
          </div>
        </div>

        {/* Stack Presets + License Filter Bar + Search */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          {/* Functional Segmented License Filter */}
          <div
            role="group"
            aria-label="Filter solutions by permissive license family"
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs"
          >
            {(
              [
                { id: 'ALL', label: `All (${counts.total})` },
                { id: 'BSD_ISC', label: `BSD / ISC (${counts.bsd})` },
                { id: 'MIT', label: `MIT (${counts.mit})` },
                { id: 'APACHE_2', label: `Apache-2.0 (${counts.apache})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setLicenseFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  licenseFilter === tab.id
                    ? 'bg-slate-800 text-slate-50 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by architectural domain"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as CategoryFilter)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value="ALL">All Domains ({DOMAIN_CATEGORIES.length})</option>
              {DOMAIN_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>

            <div className="relative min-w-[220px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search SPDX, tool, compliance..."
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
        </div>

        {/* One-Click Sovereign Stack Presets */}
        <div className="flex flex-wrap items-center gap-2 text-xs pt-1">
          <span className="text-[11px] font-mono text-slate-400">SBOM Stack Presets:</span>
          <button
            type="button"
            onClick={() => applyPreset('bsd_appliance')}
            className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-emerald-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            Strict BSD-Only Appliance
          </button>
          <button
            type="button"
            onClick={() => applyPreset('telco_openstack')}
            className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-violet-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            Telecom 5G + OpenStack Cloud
          </button>
          <button
            type="button"
            onClick={() => applyPreset('ztna_pqc')}
            className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            Zero-Trust IAM &amp; PQC Stack
          </button>
          <button
            type="button"
            onClick={() => applyPreset('all')}
            className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            Select All ({counts.total})
          </button>
          {selectedIds.length > 0 && (
            <button
              type="button"
              onClick={() => setSelectedIds([])}
              className="px-2 py-1 text-[11px] font-mono text-slate-400 hover:text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              Clear Selection
            </button>
          )}
        </div>

        {/* High-Density SPDX Solutions Table */}
        <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/60">
          {filteredItems.length === 0 ? (
            <div className="py-10 px-4 text-center space-y-2">
              <div className="text-xs font-mono text-slate-300 font-semibold">
                No permissive solutions match your current filter
              </div>
              <button
                type="button"
                onClick={() => {
                  setLicenseFilter('ALL');
                  setCategoryFilter('ALL');
                  setSearchQuery('');
                }}
                className="px-3 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 cursor-pointer"
              >
                Reset Catalog Filters
              </button>
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <tr>
                  <th className="py-2.5 px-3 w-10">SBOM</th>
                  <th className="py-2.5 px-3">Solution &amp; Role</th>
                  <th className="py-2.5 px-3">SPDX License</th>
                  <th className="py-2.5 px-3">Domain</th>
                  <th className="py-2.5 px-3">Compliance Alignment</th>
                  <th className="py-2.5 px-3 text-right">Audit CLI</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredItems.map((item) => {
                  const isSelected = selectedIds.includes(item.id);
                  const isExpanded = expandedId === item.id;
                  const licMeta = getLicenseDisplay(item.licenseFamily);

                  return (
                    <React.Fragment key={item.id}>
                      <tr className="hover:bg-slate-900/50">
                        <td className="py-2.5 px-3 align-top">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => toggleSelect(item.id)}
                            aria-label={`Include ${item.name} in CycloneDX SBOM`}
                            className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-400 focus:ring-cyan-500 cursor-pointer"
                          />
                        </td>
                        <td className="py-2.5 px-3 align-top">
                          <button
                            type="button"
                            onClick={() => setExpandedId(isExpanded ? null : item.id)}
                            className="text-left group cursor-pointer"
                          >
                            <div className="font-semibold text-slate-100 group-hover:text-cyan-300 transition-colors">
                              {item.name}
                            </div>
                            <div className="text-[11.5px] text-slate-400 leading-relaxed max-w-xl">
                              {item.summary}
                            </div>
                          </button>
                        </td>
                        <td className="py-2.5 px-3 align-top font-mono">
                          <div className={`font-semibold ${licMeta.textClass}`}>{item.spdxId}</div>
                          <div className="text-[10.5px] text-slate-500">{item.patentGrant}</div>
                        </td>
                        <td className="py-2.5 px-3 align-top text-slate-300 whitespace-nowrap">
                          {item.category}
                        </td>
                        <td className="py-2.5 px-3 align-top font-mono text-[11px] text-slate-400">
                          {item.complianceFit.join(' · ')}
                        </td>
                        <td className="py-2.5 px-3 align-top text-right">
                          <button
                            type="button"
                            onClick={() => handleCopyCommand(item)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
                          >
                            {copiedId === item.id ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" />
                                <span className="text-emerald-300">Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3 h-3" />
                                <span>Verify CLI</span>
                              </>
                            )}
                          </button>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-slate-900/75">
                          <td colSpan={6} className="px-4 py-3 text-xs border-t border-slate-800/70">
                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                              <div className="lg:col-span-7 space-y-1">
                                <div className="text-[11px] font-mono text-slate-400">
                                  Sovereign / Enterprise Architecture Role
                                </div>
                                <p className="text-slate-200 leading-relaxed">{item.sovereignRole}</p>
                                <div className="text-[11px] font-mono text-emerald-300/90 pt-1">
                                  {item.commercialEmbedding} · Patent Grant: {item.patentGrant}
                                </div>
                              </div>
                              <div className="lg:col-span-5 space-y-1">
                                <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                                  <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                                  <span>Verification &amp; Attestation Command</span>
                                </div>
                                <code className="block p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 break-all">
                                  {item.verifyCommand}
                                </code>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Copyleft & Source-Available Risk Watchlist + License Comparison */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div className="space-y-0.5">
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>Copyleft &amp; Source-Available Watchlist — Permissive Drop-In Replacements</span>
            </h2>
            <p className="text-xs text-slate-400">
              Commonly misclassified GPL, AGPL, BSL, and SSPL packages paired with verified
              BSD/MIT/Apache-2.0 substitutes for clean commercial &amp; defence redistribution.
            </p>
          </div>
          <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>SPDX Legal Policy Gate</span>
          </div>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/60">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">Restricted / Copyleft Tool</th>
                <th className="py-2.5 px-3">License</th>
                <th className="py-2.5 px-3">Commercial / Sovereign Risk</th>
                <th className="py-2.5 px-3">Permissive Drop-In Replacement</th>
                <th className="py-2.5 px-3 text-right">Replacement SPDX</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {COPYLEFT_WATCHLIST.map((row) => (
                <tr key={row.tool} className="hover:bg-slate-900/50">
                  <td className="py-2.5 px-3 font-semibold text-slate-200">{row.tool}</td>
                  <td className="py-2.5 px-3 font-mono text-amber-300 font-semibold whitespace-nowrap">
                    {row.license}
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">{row.riskNote}</td>
                  <td className="py-2.5 px-3 font-semibold text-emerald-300">
                    {row.permissiveAlternative}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono text-cyan-300 whitespace-nowrap">
                    {row.alternativeSpdx}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1 text-xs">
          <div className="p-3.5 rounded-lg bg-slate-950/60 border border-slate-800 space-y-1">
            <div className="font-mono font-semibold text-emerald-300 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" />
              <span>BSD-2-Clause / BSD-3-Clause / ISC</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Ultra-minimal permissive terms: retain copyright notice and disclaimer. Ideal for
              proprietary hardware appliances (OpenBSD PF, FreeBSD IPFW, Zeek, DPDK), though silent
              on explicit patent grants.
            </p>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-950/60 border border-slate-800 space-y-1">
            <div className="font-mono font-semibold text-cyan-300 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" />
              <span>MIT License</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Maximum commercial and proprietary embedding flexibility (liboqs, CrowdSec, authentik)
              with a single attribution notice requirement and zero copyleft obligations.
            </p>
          </div>
          <div className="p-3.5 rounded-lg bg-slate-950/60 border border-slate-800 space-y-1">
            <div className="font-mono font-semibold text-violet-300 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" />
              <span>Apache License 2.0</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Enterprise gold standard for cloud-native &amp; eBPF security (Falco, Cilium, Tetragon,
              OpenCTI): explicit contributor patent grant + defensive termination, GPLv3-compatible.
            </p>
          </div>
        </div>
      </section>

      {/* BSD vs Apache-2.0 vs GPLv2 / GPLv3 / AGPLv3 Architecture & Productization Research Matrix */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div className="space-y-1">
            <div className="text-[11px] font-mono text-cyan-400 font-semibold">
              Open-Source Licensing &amp; Productization Research · BSD · Apache-2.0 · GPLv2 · GPLv3 · AGPLv3
            </div>
            <h2 className="text-base font-bold text-slate-100">
              Cybersecurity Stack License Architecture Advisor
            </h2>
            <p className="text-xs text-slate-400">
              Select your target deployment model to inspect patent protection, hardware Secure-Boot
              (&ldquo;Tivoization&rdquo;) impact, SaaS network copyleft triggers, and recommended OSS engines.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg text-xs font-mono shrink-0">
            {(
              [
                { id: 'commercial_appliance', label: 'Hardware Appliance' },
                { id: 'saas_xdr', label: 'Cloud SaaS XDR' },
                { id: 'internal_soc', label: 'Internal Enterprise SOC' },
              ] as const
            ).map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setDeploymentArchetype(mode.id)}
                className={`px-3 py-1.5 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  deploymentArchetype === mode.id
                    ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950/60">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <tr>
                <th className="py-2.5 px-3">License Family</th>
                <th className="py-2.5 px-3">Flagship Security Engines</th>
                <th className="py-2.5 px-3">Patent Grant</th>
                <th className="py-2.5 px-3">Hardware / SaaS Copyleft Trigger</th>
                <th className="py-2.5 px-3 text-right">Fit for Selected Model</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {[
                {
                  license: 'BSD-2 / BSD-3 / ISC',
                  color: 'text-emerald-300',
                  engines: 'OpenBSD PF, FreeBSD IPFW, OPNsense, Zeek, DPDK, Valkey',
                  patent: 'Silent (No express grant)',
                  trigger: 'None — full closed-source embedding & signed firmware allowed',
                  fit: {
                    commercial_appliance: { label: 'OPTIMAL · CORE BASE', cls: 'text-emerald-400' },
                    saas_xdr: { label: 'OPTIMAL · TELEMETRY', cls: 'text-emerald-400' },
                    internal_soc: { label: 'OPTIMAL', cls: 'text-emerald-400' },
                  },
                },
                {
                  license: 'Apache-2.0',
                  color: 'text-violet-300',
                  engines: 'Falco, Cilium, Tetragon, OpenCTI, Keycloak, Envoy, OpenStack',
                  patent: 'Express + Defensive Retaliation',
                  trigger: 'None — retain NOTICE & mark modified files; GPLv3-compatible',
                  fit: {
                    commercial_appliance: { label: 'GOLD STANDARD', cls: 'text-emerald-400' },
                    saas_xdr: { label: 'GOLD STANDARD', cls: 'text-emerald-400' },
                    internal_soc: { label: 'GOLD STANDARD', cls: 'text-emerald-400' },
                  },
                },
                {
                  license: 'GPLv2',
                  color: 'text-amber-300',
                  engines: 'Linux Kernel / XDP, Suricata NIDS, Wazuh XDR/SIEM',
                  patent: 'Implied only (no express clause)',
                  trigger: 'Binary distribution requires source release of modified GPLv2 code; keep proprietary heuristics decoupled via IPC/API',
                  fit: {
                    commercial_appliance: { label: 'ISOLATE BOUNDARY', cls: 'text-amber-300' },
                    saas_xdr: { label: 'SAFE (NO DISTRO)', cls: 'text-cyan-300' },
                    internal_soc: { label: 'CLEAR · INTERNAL', cls: 'text-emerald-400' },
                  },
                },
                {
                  license: 'GPLv3',
                  color: 'text-orange-400',
                  engines: 'GNU Utilities, Selected Crypto & Routing Packages',
                  patent: 'Express + Defensive Retaliation',
                  trigger: 'Anti-Tivoization ("User Product"): hardware must allow user-modified firmware unless strictly commercial B2B',
                  fit: {
                    commercial_appliance: { label: 'SECURE-BOOT RISK', cls: 'text-red-400' },
                    saas_xdr: { label: 'SAFE (NO DISTRO)', cls: 'text-cyan-300' },
                    internal_soc: { label: 'CLEAR · INTERNAL', cls: 'text-emerald-400' },
                  },
                },
                {
                  license: 'AGPLv3',
                  color: 'text-red-400',
                  engines: 'MISP Threat Sharing, AGPL Analytics Modules',
                  patent: 'Express + Defensive Retaliation',
                  trigger: 'Network Clause (§13): remote SaaS / web API interaction triggers full source disclosure of modified backend',
                  fit: {
                    commercial_appliance: { label: 'AVOID / SIDECAR ONLY', cls: 'text-red-400' },
                    saas_xdr: { label: 'HIGH RISK · USE OPENCTI', cls: 'text-red-400' },
                    internal_soc: { label: 'UNMODIFIED FEED OK', cls: 'text-amber-300' },
                  },
                },
              ].map((row) => {
                const verdict = row.fit[deploymentArchetype];
                return (
                  <tr key={row.license} className="hover:bg-slate-900/50">
                    <td className={`py-2.5 px-3 font-mono font-bold whitespace-nowrap ${row.color}`}>
                      {row.license}
                    </td>
                    <td className="py-2.5 px-3 text-slate-200 font-medium">{row.engines}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">{row.patent}</td>
                    <td className="py-2.5 px-3 text-slate-400 leading-snug">{row.trigger}</td>
                    <td className={`py-2.5 px-3 text-right font-mono font-bold whitespace-nowrap ${verdict.cls}`}>
                      {verdict.label}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
