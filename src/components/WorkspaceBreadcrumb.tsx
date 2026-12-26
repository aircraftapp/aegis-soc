import React from 'react';
import { ArrowLeft, ChevronRight, Home } from 'lucide-react';
import { AppNavTab } from './TopNav';
import { useI18n } from '../i18n/translations';

interface WorkspaceBreadcrumbProps {
  activeTab: AppNavTab;
  previousTab: AppNavTab | null;
  onNavigateTab: (tab: AppNavTab) => void;
  contextEntityLabel?: string | null;
}

/**
 * Logical parent dashboard hierarchy for every SOC module so deep-linked URLs
 * (e.g. #/app/green_dc, #/app/file_gateway, #/app/soar) always render an accurate
 * ancestor trail with one-click navigation back to parent dashboards.
 */
const PARENT_DASHBOARD_MAP: Partial<Record<AppNavTab, AppNavTab>> = {
  // Operations & Maps
  banking_ops: 'overview',
  military_defense: 'overview',
  cti_maps: 'overview',
  infra_status: 'cti_maps',
  threat_intel: 'cti_maps',
  siem_hub: 'overview',
  telecom_carrier: 'overview',
  dark_web_intel: 'threat_intel',
  zero_day_intel: 'threat_intel',

  // Architecture & Zero Trust
  architecture: 'overview',
  full_circle_epc: 'architecture',
  topology: 'architecture',
  routing_protocols: 'topology',
  ztna: 'architecture',
  rbac_abac: 'ztna',
  file_gateway: 'ztna',
  pqc_readiness: 'ztna',
  vpn_pqc: 'ztna',
  pqc_tunnel_monitor: 'vpn_pqc',

  // Fleet & Perimeter
  firewalls: 'overview',
  discovery: 'firewalls',
  lifecycle: 'firewalls',
  hardware_audit: 'firewalls',
  sandbox: 'firewalls',
  edr: 'overview',
  telemetry_matrix: 'edr',

  // AI & Automation
  predictive: 'overview',
  soar: 'predictive',
  red_team: 'soar',
  training: 'predictive',

  // Compliance, ESG & Investors
  grc_eu_nasscom: 'overview',
  dora_compliance: 'overview',
  nis2_recyf: 'overview',
  security_policy_ops: 'overview',
  cyber_insurance: 'overview',
  anssi_backup: 'nis2_recyf',
  legal_vault: 'dora_compliance',
  uspto_ip_office: 'legal_vault',
  chain_of_custody: 'legal_vault',
  six_sigma_qc: 'dora_compliance',
  crisis_sectors: 'dora_compliance',
  health: 'dora_compliance',
  green_dc: 'health',
  knowledge: 'health',
  oss_sbom: 'knowledge',
  billing: 'overview',
};

function buildHierarchyTrail(activeTab: AppNavTab): AppNavTab[] {
  const trail: AppNavTab[] = [activeTab];
  const visited = new Set<AppNavTab>([activeTab]);
  let current: AppNavTab | undefined = PARENT_DASHBOARD_MAP[activeTab];

  while (current && !visited.has(current)) {
    trail.unshift(current);
    visited.add(current);
    current = PARENT_DASHBOARD_MAP[current];
  }

  return trail;
}

export const WorkspaceBreadcrumb: React.FC<WorkspaceBreadcrumbProps> = ({
  activeTab,
  previousTab,
  onNavigateTab,
  contextEntityLabel,
}) => {
  const { t } = useI18n();

  // Root overview has no parent dashboard to navigate back to
  if (activeTab === 'overview') {
    return null;
  }

  const hierarchyTrail = buildHierarchyTrail(activeTab);
  const immediateParent: AppNavTab =
    hierarchyTrail.length >= 2 ? hierarchyTrail[hierarchyTrail.length - 2] : 'overview';

  // Prefer returning to immediate parent dashboard when deep-linked directly,
  // or to the previous dashboard if the user jumped cross-domain.
  const returnTarget: AppNavTab =
    previousTab && previousTab !== activeTab ? previousTab : immediateParent;
  const isCrossDomainReturn = Boolean(
    previousTab && previousTab !== activeTab && previousTab !== immediateParent
  );

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/75 text-xs">
      <nav aria-label={t.consoleNav.breadcrumb.ariaLabel} className="min-w-0">
        <ol className="flex flex-wrap items-center gap-1.5">
          {hierarchyTrail.map((tabId, idx) => {
            const isLastTab = idx === hierarchyTrail.length - 1;
            const isRoot = tabId === 'overview';
            const label = t.consoleNav.tabs[tabId];

            return (
              <li key={tabId} className="inline-flex items-center gap-1.5 min-w-0">
                {idx > 0 && (
                  <ChevronRight
                    className="w-3.5 h-3.5 text-slate-600 shrink-0"
                    aria-hidden="true"
                  />
                )}

                {isLastTab && !contextEntityLabel ? (
                  <span
                    aria-current="page"
                    className="font-semibold text-slate-100 truncate max-w-[220px] sm:max-w-none"
                  >
                    {label}
                  </span>
                ) : isLastTab && contextEntityLabel ? (
                  <span className="font-medium text-slate-300 truncate max-w-[180px] sm:max-w-none">
                    {label}
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => onNavigateTab(tabId)}
                    className="inline-flex items-center gap-1 text-slate-400 hover:text-cyan-300 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    {isRoot && <Home className="w-3.5 h-3.5 shrink-0 text-slate-500" />}
                    <span>{label}</span>
                  </button>
                )}
              </li>
            );
          })}

          {contextEntityLabel && (
            <li className="inline-flex items-center gap-1.5 min-w-0">
              <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" aria-hidden="true" />
              <span
                aria-current="page"
                className="font-mono text-[11px] font-semibold text-cyan-300 truncate max-w-[200px] sm:max-w-[280px]"
                title={`${t.consoleNav.breadcrumb.deepLinkContext}: ${contextEntityLabel}`}
              >
                {contextEntityLabel}
              </span>
            </li>
          )}
        </ol>
      </nav>

      {/* One-Click Return to Parent / Previous Dashboard */}
      <button
        type="button"
        onClick={() => onNavigateTab(returnTarget)}
        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 hover:border-slate-700 text-[11px] font-medium text-slate-300 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
      >
        <ArrowLeft className="w-3 h-3 shrink-0" />
        <span>
          {isCrossDomainReturn
            ? t.consoleNav.breadcrumb.previousView
            : t.consoleNav.breadcrumb.backTo}{' '}
          {t.consoleNav.tabs[returnTarget]}
        </span>
      </button>
    </div>
  );
};
