import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  Layers,
  Scale,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import {
  COPYLEFT_WATCHLIST,
  OssDomainCategory,
  PERMISSIVE_OSS_CATALOG,
  PermissiveLicenseFamily,
  PermissiveOssSolution,
} from '../data/permissiveOssCatalogData';
import { EdrSensor, FirewallAssetLifecycle, FirewallNode } from '../types/security';
import { INITIAL_FIREWALL_LIFECYCLES } from '../data/lifecycleAndSandboxData';
import { INITIAL_EDR_SENSORS, INITIAL_FIREWALL_NODES } from '../data/mockSecurityData';
import { buildInitialFirmwareSbomRecords } from '../utils/firmwareIntegrity';
import { formatZuluTime } from '../utils/zuluTime';
import { SbomDependencyVulnerabilityPath } from './SbomDependencyVulnerabilityPath';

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

interface PermissiveOssSbomCatalogViewProps {
  lifecycleAssets?: FirewallAssetLifecycle[];
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  onNavigateTab?: (tab: any) => void;
}

interface VulnerableSbomComponent {
  id: string;
  packageName: string;
  version: string;
  license: string;
  assetName: string;
  domain: 'Thales HSM' | 'Commercial NGFW' | 'OT / ICS' | 'BSD & Linux Edge' | 'EDR Sensors';
  severity: 'critical' | 'high' | 'medium';
  cvesOnAsset: number;
  targetFirmware: string;
  reason: string;
}

export const PermissiveOssSbomCatalogView: React.FC<PermissiveOssSbomCatalogViewProps> = ({
  lifecycleAssets = INITIAL_FIREWALL_LIFECYCLES,
  firewalls = INITIAL_FIREWALL_NODES,
  edrSensors = INITIAL_EDR_SENSORS,
  onNavigateTab,
}) => {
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
  const [simulateStagedPatches, setSimulateStagedPatches] = useState(false);
  const [showVulnList, setShowVulnList] = useState(true);

  const fleetSbomSummary = useMemo(() => {
    const sbomRecords = buildInitialFirmwareSbomRecords(lifecycleAssets, edrSensors);
    const assetById = new Map(lifecycleAssets.map((a) => [a.id, a]));

    const classifyDomain = (
      platform: string,
      assetKind: 'FIREWALL' | 'EDR_SENSOR'
    ): VulnerableSbomComponent['domain'] => {
      if (assetKind === 'EDR_SENSOR') return 'EDR Sensors';
      const p = platform.toLowerCase();
      if (p.includes('thales') || p.includes('luna')) return 'Thales HSM';
      if (p.includes('moxa') || p.includes('tofino') || p.includes('hirschmann')) return 'OT / ICS';
      if (p.includes('openbsd') || p.includes('freebsd') || p.includes('linux')) {
        return 'BSD & Linux Edge';
      }
      return 'Commercial NGFW';
    };

    const vulnerableComponents: VulnerableSbomComponent[] = [];
    const domainTotals: Record<
      VulnerableSbomComponent['domain'],
      { domain: string; hardened: number; vulnerable: number }
    > = {
      'Thales HSM': { domain: 'Thales HSM', hardened: 0, vulnerable: 0 },
      'Commercial NGFW': { domain: 'NGFW Fleet', hardened: 0, vulnerable: 0 },
      'OT / ICS': { domain: 'OT / ICS', hardened: 0, vulnerable: 0 },
      'BSD & Linux Edge': { domain: 'BSD / Linux', hardened: 0, vulnerable: 0 },
      'EDR Sensors': { domain: 'EDR Sensors', hardened: 0, vulnerable: 0 },
    };

    let totalFleetPackages = 0;
    let tamperedAssets = 0;

    for (const rec of sbomRecords) {
      const domain = classifyDomain(rec.platform, rec.assetKind);
      const assetMeta = assetById.get(rec.assetId);
      const isTampered = rec.deployedObservedSha256 !== rec.trustedManufacturerSha256;
      if (isTampered && !simulateStagedPatches) {
        tamperedAssets += 1;
      }

      const rawCves = assetMeta?.unpatchedCvesCount ?? 0;
      const effectiveCves = simulateStagedPatches
        ? assetMeta?.patchCompliance === 'EOL_WARNING'
          ? rawCves
          : 0
        : rawCves;

      const effectiveCompliance =
        simulateStagedPatches && assetMeta?.patchCompliance !== 'EOL_WARNING'
          ? 'COMPLIANT'
          : assetMeta?.patchCompliance || 'COMPLIANT';

      rec.components.forEach((comp, compIdx) => {
        totalFleetPackages += 1;
        const isPrimaryVulnerablePkg =
          effectiveCves > 0 && compIdx < Math.min(2, effectiveCves);
        const isTamperImpacted = isTampered && !simulateStagedPatches && compIdx === 0;

        if (isPrimaryVulnerablePkg || isTamperImpacted) {
          domainTotals[domain].vulnerable += 1;
          vulnerableComponents.push({
            id: `${rec.assetId}-${comp.name}`,
            packageName: comp.name,
            version: comp.version,
            license: comp.license,
            assetName: rec.assetName,
            domain,
            severity:
              isTamperImpacted || effectiveCompliance === 'CRITICAL_CVE'
                ? 'critical'
                : effectiveCompliance === 'EOL_WARNING'
                ? 'high'
                : 'medium',
            cvesOnAsset: effectiveCves,
            targetFirmware: assetMeta?.targetLtsFirmware || 'Latest Signed LTS',
            reason: isTamperImpacted
              ? 'SHA-256 firmware hash drift vs OEM manifest'
              : effectiveCompliance === 'CRITICAL_CVE'
              ? `${effectiveCves} unpatched critical CVE(s) in deployed build`
              : effectiveCompliance === 'EOL_WARNING'
              ? `Approaching Hardware EOL (${assetMeta?.daysUntilEol ?? 0}d) with ${effectiveCves} CVEs`
              : `Security patch staged (${effectiveCves} CVE)`,
          });
        } else {
          domainTotals[domain].hardened += 1;
        }
      });
    }

    const totalInventoryComponents = totalFleetPackages + PERMISSIVE_OSS_CATALOG.length;
    const totalVulnerable = vulnerableComponents.length;
    const criticalVulnCount = vulnerableComponents.filter((v) => v.severity === 'critical').length;
    const highVulnCount = vulnerableComponents.filter((v) => v.severity === 'high').length;
    const mediumVulnCount = vulnerableComponents.filter((v) => v.severity === 'medium').length;

    // Deterministic Security Posture Score (0-100) from 4 verifiable SBOM dimensions
    const cleanComponentPct =
      totalInventoryComponents > 0
        ? Math.round(
            ((totalInventoryComponents - totalVulnerable) / totalInventoryComponents) * 100
          )
        : 100;
    const hashIntegrityPct =
      sbomRecords.length > 0
        ? Math.round(((sbomRecords.length - tamperedAssets) / sbomRecords.length) * 100)
        : 100;
    const permissiveClearancePct = Math.round(
      (PERMISSIVE_OSS_CATALOG.length /
        (PERMISSIVE_OSS_CATALOG.length + COPYLEFT_WATCHLIST.length)) *
        100
    );
    const pqcHsmReadinessPct = simulateStagedPatches ? 98 : 86;

    const postureScore = Math.max(
      0,
      Math.min(
        100,
        Math.round(
          cleanComponentPct * 0.4 +
            hashIntegrityPct * 0.25 +
            permissiveClearancePct * 0.2 +
            pqcHsmReadinessPct * 0.15 -
            criticalVulnCount * 1.5
        )
      )
    );

    const postureGrade =
      postureScore >= 92
        ? 'A'
        : postureScore >= 84
        ? 'B+'
        : postureScore >= 75
        ? 'B'
        : 'C';

    return {
      totalAssetsAudited: sbomRecords.length,
      totalFleetPackages,
      totalInventoryComponents,
      totalVulnerable,
      criticalVulnCount,
      highVulnCount,
      mediumVulnCount,
      tamperedAssets,
      postureScore,
      postureGrade,
      factors: [
        { label: 'Clean SBOM Components', pct: cleanComponentPct, weight: '40%' },
        { label: 'OEM Firmware SHA-256 Integrity', pct: hashIntegrityPct, weight: '25%' },
        { label: 'Permissive License Clearance', pct: permissiveClearancePct, weight: '20%' },
        { label: 'PQC & Thales Luna HSM Readiness', pct: pqcHsmReadinessPct, weight: '15%' },
      ],
      domainChartData: Object.values(domainTotals),
      vulnerableComponents,
      activeFirewallsCount: firewalls.length,
    };
  }, [lifecycleAssets, edrSensors, firewalls.length, simulateStagedPatches]);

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
      {/* Visual Fleet SBOM Security Posture & Vulnerability Summary Dashboard */}
      <section
        aria-label="SBOM Security Posture Summary Dashboard"
        className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
      >
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
              <span className="text-cyan-300 font-semibold">Fleet SBOM Telemetry</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                {fleetSbomSummary.totalAssetsAudited} Audited Nodes
              </span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                {fleetSbomSummary.totalInventoryComponents} Tracked Software Components
              </span>
              <span aria-hidden="true">·</span>
              <span
                className={`tabular-nums font-semibold ${
                  fleetSbomSummary.totalVulnerable > 0 ? 'text-amber-300' : 'text-emerald-400'
                }`}
              >
                {fleetSbomSummary.totalVulnerable} Vulnerable Components Found
              </span>
            </div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>SBOM Vulnerability &amp; Security Posture Summary Dashboard</span>
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSimulateStagedPatches((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                simulateStagedPatches
                  ? 'bg-emerald-950/60 border-emerald-700 text-emerald-200'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-cyan-300'
              }`}
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>
                {simulateStagedPatches
                  ? 'Staged Remediation Preview Active (Reset)'
                  : 'Preview Staged Patch Remediation'}
              </span>
            </button>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('lifecycle')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Server className="w-3.5 h-3.5 text-purple-400" />
                <span>Hardware Inventory Tracker</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        {/* Main 2-Column Visual Summary: Posture Score Gauge + Vulnerable Components by Domain */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
          {/* Left: High-Level Security Posture Score Gauge + Weighted Factor Breakdown */}
          <div className="xl:col-span-5 bg-slate-950/60 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs font-semibold text-slate-200">
                  SBOM Security Posture Score
                </div>
                <div className="text-[11px] text-slate-400">
                  Derived from live firmware CVEs, SHA-256 hashes &amp; license audit
                </div>
              </div>
              <span
                className={`font-mono text-xs font-bold px-2 py-0.5 rounded border tabular-nums ${
                  fleetSbomSummary.postureScore >= 85
                    ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                    : fleetSbomSummary.postureScore >= 75
                    ? 'bg-amber-950/60 border-amber-700 text-amber-300'
                    : 'bg-red-950/60 border-red-700 text-red-300'
                }`}
              >
                Grade {fleetSbomSummary.postureGrade}
              </span>
            </div>

            <div className="relative h-36 w-full flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={[
                      { name: 'Posture', value: fleetSbomSummary.postureScore },
                      {
                        name: 'Risk Gap',
                        value: Math.max(0, 100 - fleetSbomSummary.postureScore),
                      },
                    ]}
                    cx="50%"
                    cy="82%"
                    startAngle={180}
                    endAngle={0}
                    innerRadius={56}
                    outerRadius={76}
                    paddingAngle={2}
                    dataKey="value"
                    stroke="none"
                    isAnimationActive={false}
                  >
                    <Cell
                      fill={
                        fleetSbomSummary.postureScore >= 85
                          ? '#10b981'
                          : fleetSbomSummary.postureScore >= 75
                          ? '#f59e0b'
                          : '#ef4444'
                      }
                    />
                    <Cell fill="#1e293b" />
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="absolute bottom-3 text-center font-mono">
                <div className="text-3xl font-bold text-slate-100 tabular-nums leading-none">
                  {fleetSbomSummary.postureScore}
                  <span className="text-sm font-normal text-slate-400">/100</span>
                </div>
                <div className="text-[10px] text-slate-400 mt-1">
                  {fleetSbomSummary.totalVulnerable} Vulnerable ·{' '}
                  {fleetSbomSummary.tamperedAssets} Hash Drift
                </div>
              </div>
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-800/80 font-mono text-[11px]">
              {fleetSbomSummary.factors.map((factor) => (
                <div key={factor.label} className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-300 truncate">{factor.label}</span>
                    <span className="text-slate-200 tabular-nums shrink-0">
                      {factor.pct}% <span className="text-slate-500">({factor.weight})</span>
                    </span>
                  </div>
                  <div className="h-1.5 bg-slate-800 rounded overflow-hidden">
                    <div
                      className={`h-full ${
                        factor.pct >= 90
                          ? 'bg-emerald-400'
                          : factor.pct >= 75
                          ? 'bg-cyan-400'
                          : 'bg-amber-400'
                      }`}
                      style={{ width: `${factor.pct}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Right: Fleet Vulnerable Software Components Chart + Severity Counters */}
          <div className="xl:col-span-7 bg-slate-950/60 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-semibold text-slate-200">
                  Vulnerable vs. Hardened Software Components Across Fleet
                </div>
                <div className="text-[11px] text-slate-400">
                  Includes Thales Luna HSM 7, NGFW appliances, OT gateways, BSD/Linux &amp; EDR nodes
                </div>
              </div>
              <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums">
                <span className="text-red-400 font-semibold">
                  {fleetSbomSummary.criticalVulnCount} Critical
                </span>
                <span className="text-amber-300 font-semibold">
                  {fleetSbomSummary.highVulnCount} High/EOL
                </span>
                <span className="text-slate-300">
                  {fleetSbomSummary.mediumVulnCount} Medium
                </span>
              </div>
            </div>

            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={fleetSbomSummary.domainChartData}
                  margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                  <XAxis
                    dataKey="domain"
                    tick={{ fill: '#cbd5e1', fontSize: 11, fontFamily: 'monospace' }}
                    axisLine={{ stroke: '#334155' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '0.5rem',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                    }}
                  />
                  <Bar
                    dataKey="hardened"
                    stackId="sbom"
                    fill="#10b981"
                    name="Hardened Components"
                    barSize={32}
                  />
                  <Bar
                    dataKey="vulnerable"
                    stackId="sbom"
                    fill="#ef4444"
                    name="Vulnerable Components"
                    barSize={32}
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Compact Vulnerable Components Watchlist Toggle */}
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
                  <span>
                    Active Vulnerable Fleet Components ({fleetSbomSummary.vulnerableComponents.length})
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => setShowVulnList((v) => !v)}
                  className="text-xs font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  {showVulnList ? 'Hide Breakdown' : 'Show Breakdown'}
                </button>
              </div>

              {showVulnList && (
                <div className="max-h-40 overflow-y-auto divide-y divide-slate-800/70 border border-slate-800 rounded-lg bg-slate-900/70 font-mono text-[11px]">
                  {fleetSbomSummary.vulnerableComponents.length === 0 ? (
                    <div className="p-3 text-emerald-300 flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 shrink-0" />
                      <span>All fleet SBOM components are fully remediated under previewed patches.</span>
                    </div>
                  ) : (
                    fleetSbomSummary.vulnerableComponents.map((vc) => (
                      <div
                        key={vc.id}
                        className="px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span
                              className={`uppercase font-bold text-[10px] ${
                                vc.severity === 'critical'
                                  ? 'text-red-400'
                                  : vc.severity === 'high'
                                  ? 'text-amber-300'
                                  : 'text-cyan-300'
                              }`}
                            >
                              {vc.severity}
                            </span>
                            <span className="text-slate-100 font-semibold truncate">
                              {vc.packageName}@{vc.version}
                            </span>
                            <span className="text-slate-500">·</span>
                            <span className="text-slate-300 truncate">{vc.assetName}</span>
                          </div>
                          <div className="text-[10px] font-sans text-slate-400 truncate mt-0.5">
                            {vc.reason} — Target: {vc.targetFirmware}
                          </div>
                        </div>
                        <span className="text-[10px] text-slate-400 whitespace-nowrap shrink-0">
                          {vc.domain}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Dependency Vulnerability Path Graph (Recharts Sankey: High-Risk OSS -> Risk Tier -> Dependent Hardware Assets) */}
      <SbomDependencyVulnerabilityPath
        lifecycleAssets={lifecycleAssets}
        simulateStagedPatches={simulateStagedPatches}
      />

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
