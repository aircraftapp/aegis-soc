import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  FileSpreadsheet,
  Filter,
  Layers,
  Network,
  Radio,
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
import { OpenSourceCodeAuditWorkbench } from './OpenSourceCodeAuditWorkbench';

type LicenseFilter = 'ALL' | 'BSD_APACHE_GPL' | PermissiveLicenseFamily | 'GPL_LGPL';
type CategoryFilter = 'ALL' | OssDomainCategory;
type IntegrationFilter =
  | 'ALL'
  | 'DARKTRACE'
  | 'NOZOMI'
  | 'CLAROTY'
  | 'VECTRA';

interface NdrOtIntegrationConnector {
  id: Exclude<IntegrationFilter, 'ALL'>;
  vendor: string;
  product: string;
  protocol: string;
  domainFocus: string;
  sbomSyncMode: string;
  accentClass: string;
  badgeClass: string;
}

const NDR_OT_INTEGRATION_CONNECTORS: NdrOtIntegrationConnector[] = [
  {
    id: 'DARKTRACE',
    vendor: 'Darktrace',
    product: 'DETECT / RESPOND (Antigena)',
    protocol: 'REST API + STIX/CycloneDX Webhook',
    domainFocus: 'Enterprise IT, Cloud & Perimeter Autonomous Response',
    sbomSyncMode: 'Pushes filtered BSD/Apache/GPL CVE & license posture into Darktrace Model Breaches',
    accentClass: 'text-violet-300',
    badgeClass: 'bg-violet-950/60 border-violet-800 text-violet-200',
  },
  {
    id: 'NOZOMI',
    vendor: 'Nozomi Networks',
    product: 'Guardian & Vantage OT/IoT',
    protocol: 'Passive OT DPI + CSV/CycloneDX Sync',
    domainFocus: 'Purdue L1–L3 SCADA, Substations & Embedded BSD/Linux',
    sbomSyncMode: 'Correlates BSD/NetBSD/glibc package revisions with Nozomi passive asset fingerprints',
    accentClass: 'text-emerald-300',
    badgeClass: 'bg-emerald-950/60 border-emerald-800 text-emerald-200',
  },
  {
    id: 'CLAROTY',
    vendor: 'Claroty',
    product: 'xDome & CTD Cyber-Physical',
    protocol: 'CPS Inventory Graph + Virtual Patching',
    domainFocus: 'Industrial Firewalls, OT Gateways & Medical/Energy CPS',
    sbomSyncMode: 'Exports SPDX license clearance & CVE-2026-136270 exposure to Claroty risk scoring',
    accentClass: 'text-cyan-300',
    badgeClass: 'bg-cyan-950/60 border-cyan-800 text-cyan-200',
  },
  {
    id: 'VECTRA',
    vendor: 'Vectra AI',
    product: 'Attack Signal Intelligence NDR',
    protocol: 'OpenTelemetry + eBPF Host Attribution',
    domainFocus: 'Hybrid Cloud, Kubernetes CI Runners & East-West Lateral',
    sbomSyncMode: 'Links Apache-2.0/GPL runtime workload SBOMs with Vectra host privilege alerts',
    accentClass: 'text-amber-300',
    badgeClass: 'bg-amber-950/60 border-amber-800 text-amber-200',
  },
];

interface UnifiedSbomCatalogItem {
  id: string;
  name: string;
  licenseFamily: PermissiveLicenseFamily | 'GPL_LGPL';
  spdxId: string;
  patentGrant: string;
  category: OssDomainCategory;
  summary: string;
  sovereignRole: string;
  commercialEmbedding: string;
  complianceFit: string[];
  verifyCommand: string;
  integrations: Exclude<IntegrationFilter, 'ALL'>[];
  telemetryProtocol: string;
  advisoryPosture: string;
  permissiveSubstitute?: string;
  isPermissiveSelectable: boolean;
}

const GPL_LGPL_AUDIT_CATALOG_ITEMS: UnifiedSbomCatalogItem[] = [
  {
    id: 'gpl-glibc-2-44',
    name: 'GNU C Library (glibc / libc6)',
    licenseFamily: 'GPL_LGPL',
    spdxId: 'LGPL-2.1-or-later',
    patentGrant: 'Weak Copyleft (Dynamic Link)',
    category: 'OS & Virtualization',
    summary:
      'Core Linux system C library & dynamic linker. Affected by CVE-2026-136270 (OUTPUT_CHARSET AT_SECURE bypass) in versions 2.2–2.44; fixed via Ubuntu USN-9730-1 & Debian DSA-6693-1/DLA-4975-1.',
    sovereignRole:
      'Standard Linux userland foundation on Ubuntu/Debian/RHEL sensors and CI hosts; verify exact dpkg revision and reboot post-patch.',
    commercialEmbedding: 'LGPL-2.1 Dynamic Link Allowed · Patch Revision Audit Mandatory',
    complianceFit: ['EU CRA', 'NIS2', 'DORA', 'USN-9730-1', 'DSA-6693-1'],
    verifyCommand: "dpkg-query -W -f='${Package} ${Version}\\n' libc6",
    integrations: ['DARKTRACE', 'NOZOMI', 'CLAROTY', 'VECTRA'],
    telemetryProtocol: 'eBPF execve + Host Package Revision Feed',
    advisoryPosture: 'CVE-2026-136270 (7.8 HIGH) · CVE-2026-146837/146838/145112',
    permissiveSubstitute: 'OpenBSD/FreeBSD libc (BSD) or Alpine musl libc (MIT)',
    isPermissiveSelectable: false,
  },
  {
    id: 'gpl-linux-kernel-nftables',
    name: 'Linux Kernel & nftables / XDP',
    licenseFamily: 'GPL_LGPL',
    spdxId: 'GPL-2.0-only',
    patentGrant: 'Implied (GPLv2 Copyleft)',
    category: 'Firewall, Routing & Telecom NFV',
    summary:
      'Linux packet filtering subsystem (nftables/netfilter) and kernel execve AT_SECURE enforcement boundary powering Linux edge gateways and container hosts.',
    sovereignRole:
      'High-speed L3/L4 filtering, eBPF/XDP telemetry hooks, and nosuid/PR_SET_NO_NEW_PRIVS workload containment.',
    commercialEmbedding: 'GPLv2 Copyleft · Keep Proprietary Analytics Decoupled via API/IPC',
    complianceFit: ['NIS2', 'DORA', 'IEC 62443', 'ISO 27001'],
    verifyCommand: 'uname -r && nft --version',
    integrations: ['DARKTRACE', 'NOZOMI', 'VECTRA'],
    telemetryProtocol: 'Netlink / eBPF RingBuf + Syslog RFC 5424',
    advisoryPosture: 'Host OS Boundary — Enforce nosuid on shared CI/dev mounts',
    permissiveSubstitute: 'OpenBSD PF (ISC) / FreeBSD IPFW (BSD-2-Clause)',
    isPermissiveSelectable: false,
  },
  {
    id: 'gpl-suricata-wazuh',
    name: 'Suricata NIDS & Wazuh XDR Agent',
    licenseFamily: 'GPL_LGPL',
    spdxId: 'GPL-2.0-only',
    patentGrant: 'Implied (GPLv2 Copyleft)',
    category: 'NSM, EDR & Threat Intel',
    summary:
      'High-throughput Layer 7 IDS/IPS signature inspection (Suricata) and host integrity monitoring (Wazuh) streaming EVE JSON alerts to NDR/SIEM platforms.',
    sovereignRole:
      'Deep-packet inspection mirror feed feeding Darktrace, Nozomi Guardian, and AegisCore SOC correlation.',
    commercialEmbedding: 'Strong Copyleft · Standalone Process Boundary Required',
    complianceFit: ['DORA', 'NIS2', 'PCI-DSS', 'ISO 27001'],
    verifyCommand: 'suricata -V && ldd $(which suricata) | grep libc',
    integrations: ['DARKTRACE', 'NOZOMI', 'CLAROTY', 'VECTRA'],
    telemetryProtocol: 'EVE JSON / STIX 2.1 / Syslog TLS',
    advisoryPosture: 'Restart daemons after host libc6 upgrade to clear stale mappings',
    permissiveSubstitute: 'Zeek NSM (BSD-3) + Falco (Apache-2.0) + CrowdSec (MIT)',
    isPermissiveSelectable: false,
  },
  {
    id: 'gpl-frrouting-kvm',
    name: 'FRRouting (FRR) & Linux KVM Hypervisor',
    licenseFamily: 'GPL_LGPL',
    spdxId: 'GPL-2.0-or-later',
    patentGrant: 'Implied (GPLv2 Copyleft)',
    category: 'Firewall, Routing & Telecom NFV',
    summary:
      'BGP/OSPF/EVPN routing suite and hardware-assisted Linux KVM virtualization layer used across carrier spines and telco NFV compute nodes.',
    sovereignRole:
      'Dynamic route telemetry and isolated VM boundaries for untrusted CI workloads.',
    commercialEmbedding: 'GPLv2 Copyleft · Isolate Modifications in Upstream Contributions',
    complianceFit: ['MANRS', 'NIS2', 'DORA'],
    verifyCommand: 'vtysh -c "show version" && kvm-ok',
    integrations: ['DARKTRACE', 'NOZOMI', 'VECTRA'],
    telemetryProtocol: 'BMP / NetFlow v9 / IPFIX + SNMPv3',
    advisoryPosture: 'Verify host libc6 package revision on Debian/Ubuntu hypervisors',
    permissiveSubstitute: 'OpenBGPD (ISC) + FreeBSD bhyve (BSD-2-Clause)',
    isPermissiveSelectable: false,
  },
  {
    id: 'gpl-misp-threat-sharing',
    name: 'MISP Threat Intelligence Platform',
    licenseFamily: 'GPL_LGPL',
    spdxId: 'AGPL-3.0-only',
    patentGrant: 'Express (AGPLv3 Network Clause)',
    category: 'NSM, EDR & Threat Intel',
    summary:
      'Open-source threat intelligence sharing hub distributing CIRCL/ISAC IOC feeds, CVE advisories, and YARA/Suricata rule bundles across SOC ecosystems.',
    sovereignRole:
      'External CTI sharing sidecar exchanging STIX 2.1 bundles with Darktrace, Nozomi Vantage, and OpenCTI.',
    commercialEmbedding: 'AGPLv3 §13 Network Trigger · Deploy Only as Unmodified Sidecar',
    complianceFit: ['NIS2 Art. 29', 'DORA Art. 45', 'TLP:AMBER'],
    verifyCommand: 'curl -sI https://misp.local/servers/getPyMISPVersion.json',
    integrations: ['DARKTRACE', 'NOZOMI', 'CLAROTY', 'VECTRA'],
    telemetryProtocol: 'STIX 2.1 / TAXII 2.1 / MISP REST JSON',
    advisoryPosture: 'AGPLv3 SaaS License Watch — Unmodified Internal Sidecar Only',
    permissiveSubstitute: 'OpenCTI (Apache-2.0)',
    isPermissiveSelectable: false,
  },
];

function inferIntegrationsForPermissiveItem(
  item: PermissiveOssSolution
): {
  integrations: Exclude<IntegrationFilter, 'ALL'>[];
  telemetryProtocol: string;
} {
  if (item.category === 'NSM, EDR & Threat Intel') {
    return {
      integrations: ['DARKTRACE', 'NOZOMI', 'CLAROTY', 'VECTRA'],
      telemetryProtocol: 'STIX 2.1 / Zeek JSON / OpenTelemetry',
    };
  }
  if (item.category === 'Firewall, Routing & Telecom NFV') {
    return {
      integrations: ['DARKTRACE', 'NOZOMI', 'CLAROTY'],
      telemetryProtocol: 'IPFIX / NetFlow / Syslog RFC 5424 + REST API',
    };
  }
  if (item.category === 'OS & Virtualization') {
    return {
      integrations: ['NOZOMI', 'CLAROTY', 'VECTRA'],
      telemetryProtocol: 'Passive OS Fingerprint + CycloneDX 1.5 SBOM',
    };
  }
  if (item.category === 'Cloud, Storage, SIEM & DevSecOps') {
    return {
      integrations: ['DARKTRACE', 'VECTRA', 'NOZOMI'],
      telemetryProtocol: 'OpenSearch REST / CycloneDX / Webhook Push',
    };
  }
  return {
    integrations: ['DARKTRACE', 'VECTRA'],
    telemetryProtocol: 'OIDC / TLS Telemetry / Webhook Integration',
  };
}

const DOMAIN_CATEGORIES: OssDomainCategory[] = [
  'OS & Virtualization',
  'Firewall, Routing & Telecom NFV',
  'NSM, EDR & Threat Intel',
  'IAM, PAM & Zero Trust',
  'PKI, PQC & Cryptography',
  'Proxy, DNS & Zulu Time Sync',
  'Cloud, Storage, SIEM & DevSecOps',
];

function getLicenseDisplay(family: PermissiveLicenseFamily | 'GPL_LGPL'): {
  label: string;
  textClass: string;
} {
  if (family === 'BSD_ISC') {
    return { label: 'BSD / ISC', textClass: 'text-emerald-300' };
  }
  if (family === 'MIT') {
    return { label: 'MIT', textClass: 'text-cyan-300' };
  }
  if (family === 'GPL_LGPL') {
    return { label: 'GPL / LGPL', textClass: 'text-amber-300' };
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
  domain: 'Open-Source HSM' | 'Commercial NGFW' | 'OT / ICS' | 'BSD & Linux Edge' | 'EDR Sensors';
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
  const [integrationFilter, setIntegrationFilter] = useState<IntegrationFilter>('ALL');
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
      if (p.includes('thales') || p.includes('luna')) return 'Open-Source HSM';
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
      'Open-Source HSM': { domain: 'Open-Source HSM', hardened: 0, vulnerable: 0 },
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
        { label: 'PQC & Open-Source HSM (Nitrokey NetHSM / CrypTech) Readiness', pct: pqcHsmReadinessPct, weight: '15%' },
      ],
      domainChartData: Object.values(domainTotals),
      vulnerableComponents,
      activeFirewallsCount: firewalls.length,
    };
  }, [lifecycleAssets, edrSensors, firewalls.length, simulateStagedPatches]);

  const unifiedCatalog = useMemo<UnifiedSbomCatalogItem[]>(() => {
    const permissiveMapped: UnifiedSbomCatalogItem[] = PERMISSIVE_OSS_CATALOG.map((item) => {
      const { integrations, telemetryProtocol } = inferIntegrationsForPermissiveItem(item);
      return {
        id: item.id,
        name: item.name,
        licenseFamily: item.licenseFamily,
        spdxId: item.spdxId,
        patentGrant: item.patentGrant,
        category: item.category,
        summary: item.summary,
        sovereignRole: item.sovereignRole,
        commercialEmbedding: item.commercialEmbedding,
        complianceFit: item.complianceFit,
        verifyCommand: item.verifyCommand,
        integrations,
        telemetryProtocol,
        advisoryPosture:
          item.licenseFamily === 'BSD_ISC'
            ? 'Unaffected by glibc CVE-2026-136270 · Permissive Cleared'
            : 'Permissive Cleared · Audit Base OS Libc if Containerized',
        isPermissiveSelectable: true,
      };
    });
    return [...permissiveMapped, ...GPL_LGPL_AUDIT_CATALOG_ITEMS];
  }, []);

  const counts = useMemo(() => {
    const bsd = unifiedCatalog.filter((i) => i.licenseFamily === 'BSD_ISC').length;
    const mit = unifiedCatalog.filter((i) => i.licenseFamily === 'MIT').length;
    const apache = unifiedCatalog.filter((i) => i.licenseFamily === 'APACHE_2').length;
    const gpl = unifiedCatalog.filter((i) => i.licenseFamily === 'GPL_LGPL').length;
    return {
      total: unifiedCatalog.length,
      permissiveTotal: PERMISSIVE_OSS_CATALOG.length,
      bsd,
      mit,
      apache,
      gpl,
      bsdApacheGpl: bsd + apache + gpl,
    };
  }, [unifiedCatalog]);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return unifiedCatalog.filter((item) => {
      if (licenseFilter === 'BSD_APACHE_GPL') {
        if (
          item.licenseFamily !== 'BSD_ISC' &&
          item.licenseFamily !== 'APACHE_2' &&
          item.licenseFamily !== 'GPL_LGPL'
        ) {
          return false;
        }
      } else if (licenseFilter !== 'ALL' && item.licenseFamily !== licenseFilter) {
        return false;
      }
      if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
      if (integrationFilter !== 'ALL' && !item.integrations.includes(integrationFilter)) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.name,
        item.spdxId,
        item.licenseFamily,
        item.category,
        item.summary,
        item.sovereignRole,
        item.advisoryPosture,
        item.telemetryProtocol,
        item.integrations.join(' '),
        item.complianceFit.join(' '),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [unifiedCatalog, licenseFilter, categoryFilter, integrationFilter, searchQuery]);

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

  const handleCopyCommand = (item: Pick<UnifiedSbomCatalogItem, 'id' | 'verifyCommand'>) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(item.verifyCommand);
    }
    setCopiedId(item.id);
    window.setTimeout(() => setCopiedId((curr) => (curr === item.id ? null : curr)), 1800);
  };

  const handleExportCsvComplianceArtifact = () => {
    const generatedAtZ = new Date().toISOString();
    const displayZ = formatZuluTime();
    const artifactId = `SBOM-CSV-${generatedAtZ.slice(0, 10).replace(/-/g, '')}-${generatedAtZ.slice(11, 19).replace(/:/g, '')}`;
    const escapeCsv = (val: string | number | undefined) =>
      `"${String(val ?? '').replace(/"/g, '""')}"`;

    const headers = [
      'Compliance Artifact ID',
      'Export Timestamp (UTC)',
      'Active License Filter',
      'Active NDR/OT Connector Filter',
      'Component Name',
      'License Family',
      'SPDX License ID',
      'Patent / Copyleft Policy',
      'Architectural Domain',
      'NDR & OT Integrations (Darktrace / Nozomi / Claroty / Vectra)',
      'Telemetry Sync Protocol',
      'Compliance Frameworks',
      'Advisory & CVE Posture',
      'Permissive Substitute (If GPL/Copyleft)',
      'Verification Command',
    ];

    const rows = filteredItems.map((item) =>
      [
        artifactId,
        generatedAtZ,
        licenseFilter,
        integrationFilter,
        item.name,
        getLicenseDisplay(item.licenseFamily).label,
        item.spdxId,
        item.commercialEmbedding,
        item.category,
        item.integrations.join('; '),
        item.telemetryProtocol,
        item.complianceFit.join('; '),
        item.advisoryPosture,
        item.permissiveSubstitute || 'N/A (Permissive)',
        item.verifyCommand,
      ]
        .map(escapeCsv)
        .join(',')
    );

    const csvContent = '\uFEFF' + [headers.map(escapeCsv).join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const licenseSlug = licenseFilter.toLowerCase();
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore_oss_sbom_compliance_${licenseSlug}_${generatedAtZ.slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportConfirmation(
      `Exported CSV Compliance Artifact ${artifactId} (${filteredItems.length} filtered BSD/Apache/GPL components · Darktrace/Nozomi/Claroty/Vectra mapped) at ${displayZ}.`
    );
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
      {/* BSD, Apache-2.0 & GPL/LGPL Open-Source Code Security Analyzer (glibc CVE-2026-136270 & Companion Disclosures) */}
      <OpenSourceCodeAuditWorkbench firewalls={firewalls} edrSensors={edrSensors} />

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
                  Includes Open-Source HSM (Nitrokey NetHSM / CrypTech), NGFW appliances, OT gateways, BSD/Linux &amp; EDR nodes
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
              <span className="text-violet-300 font-semibold">Apache-2.0 (Patent Grant)</span>
              <span aria-hidden="true">·</span>
              <span className="text-amber-300 font-semibold">GPL / LGPL / AGPL Audit</span>
              <span aria-hidden="true">·</span>
              <span className="text-cyan-300 font-semibold">MIT</span>
              <span aria-hidden="true">·</span>
              <span>Darktrace · Nozomi · Claroty · Vectra SBOM Sync</span>
            </div>

            <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
              <Scale className="w-5 h-5 text-emerald-400 shrink-0" />
              <span>Open-Source Stack (BSD / Apache / GPL) &amp; SPDX SBOM Catalog</span>
            </h1>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Unified SBOM compliance catalog across BSD/ISC, Apache-2.0, MIT, and audited GPL/LGPL
              components. Isolate license families for compliance reviews, map live telemetry
              connectors for Darktrace, Nozomi Networks, Claroty, and Vectra AI, and export filtered
              CSV compliance artifacts or CycloneDX 1.5 bundles.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportCsvComplianceArtifact}
              disabled={filteredItems.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-950/80 hover:bg-cyan-900 disabled:opacity-40 border border-cyan-700 text-cyan-200 font-mono font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
              title="Download currently filtered BSD, Apache, MIT, and GPL open-source inventory as a CSV compliance artifact"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-cyan-300 shrink-0" />
              <span>Export CSV Compliance Artifact ({filteredItems.length})</span>
            </button>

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

        {/* 5-Column Hairline License Distribution Summary */}
        <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-800 rounded-lg bg-slate-950/50 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 font-mono">
          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Unified OSS Inventory</div>
            <div className="text-xl font-bold text-slate-100 tabular-nums">{counts.total}</div>
            <div className="text-[11px] text-slate-500">
              {filteredItems.length} in current review view
            </div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">BSD-2 / BSD-3 / ISC</div>
            <div className="text-xl font-bold text-emerald-300 tabular-nums">{counts.bsd}</div>
            <div className="text-[11px] text-slate-500">OpenBSD · PF · Zeek · DPDK</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">Apache-2.0 (Patent Grant)</div>
            <div className="text-xl font-bold text-violet-300 tabular-nums">{counts.apache}</div>
            <div className="text-[11px] text-slate-500">OpenStack · Cilium · OpenCTI</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">GPL / LGPL / AGPL Audit</div>
            <div className="text-xl font-bold text-amber-300 tabular-nums">{counts.gpl}</div>
            <div className="text-[11px] text-slate-500">glibc · nftables · Suricata · MISP</div>
          </div>

          <div className="p-3.5 space-y-1">
            <div className="text-[11px] text-slate-400">MIT Licensed</div>
            <div className="text-xl font-bold text-cyan-300 tabular-nums">{counts.mit}</div>
            <div className="text-[11px] text-slate-500">liboqs · CrowdSec · Nuclei</div>
          </div>
        </div>

        {/* NDR & OT Security Ecosystem Integration Bridge (Darktrace, Nozomi, Claroty, Vectra) */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span>
                NDR &amp; OT Platform SBOM Connectors (Darktrace · Nozomi Networks · Claroty · Vectra AI)
              </span>
            </div>
            {integrationFilter !== 'ALL' && (
              <button
                type="button"
                onClick={() => setIntegrationFilter('ALL')}
                className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Show All Platform Connectors
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2.5">
            {NDR_OT_INTEGRATION_CONNECTORS.map((conn) => {
              const active = integrationFilter === conn.id;
              const matchedCount = unifiedCatalog.filter((item) =>
                item.integrations.includes(conn.id)
              ).length;
              return (
                <button
                  key={conn.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() =>
                    setIntegrationFilter((prev) => (prev === conn.id ? 'ALL' : conn.id))
                  }
                  className={`text-left p-3 rounded-xl border transition-colors cursor-pointer space-y-1.5 ${
                    active
                      ? 'bg-slate-950 border-cyan-500 ring-1 ring-cyan-500/30'
                      : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-xs font-bold font-mono ${conn.accentClass}`}>
                      {conn.vendor}
                    </span>
                    <span className="text-[10px] font-mono text-slate-400 tabular-nums flex items-center gap-1">
                      <Radio className="w-2.5 h-2.5 text-emerald-400" />
                      {matchedCount} pkgs
                    </span>
                  </div>
                  <div className="text-[11px] font-semibold text-slate-200">{conn.product}</div>
                  <div className="text-[10px] font-mono text-cyan-400/90">{conn.protocol}</div>
                  <p className="text-[11px] text-slate-400 leading-snug">{conn.sbomSyncMode}</p>
                </button>
              );
            })}
          </div>
        </div>

        {/* License Filter Dropdown + Quick Segmented Filter + Domain/Integration + Search */}
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            {/* Dedicated License Filter Dropdown (BSD / Apache / GPL / MIT) */}
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono">
              <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <label htmlFor="sbom-license-filter-dropdown" className="text-slate-400 whitespace-nowrap">
                License:
              </label>
              <select
                id="sbom-license-filter-dropdown"
                aria-label="Filter SBOM inventory by BSD, Apache, GPL, or MIT license family"
                value={licenseFilter}
                onChange={(e) => setLicenseFilter(e.target.value as LicenseFilter)}
                className="bg-transparent text-xs font-mono text-slate-100 focus:outline-none cursor-pointer"
              >
                <option value="ALL" className="bg-slate-950">
                  All Licenses ({counts.total})
                </option>
                <option value="BSD_APACHE_GPL" className="bg-slate-950">
                  BSD + Apache-2.0 + GPL Core ({counts.bsdApacheGpl})
                </option>
                <option value="BSD_ISC" className="bg-slate-950">
                  BSD / ISC Only ({counts.bsd})
                </option>
                <option value="APACHE_2" className="bg-slate-950">
                  Apache-2.0 Only ({counts.apache})
                </option>
                <option value="GPL_LGPL" className="bg-slate-950">
                  GPL / LGPL / AGPL Only ({counts.gpl})
                </option>
                <option value="MIT" className="bg-slate-950">
                  MIT Only ({counts.mit})
                </option>
              </select>
            </div>

            {/* Functional Segmented License Quick-Buttons (Synced with Dropdown) */}
            <div
              role="group"
              aria-label="Quick isolate license families"
              className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs"
            >
              {(
                [
                  { id: 'ALL', label: `All (${counts.total})` },
                  { id: 'BSD_ISC', label: `BSD (${counts.bsd})` },
                  { id: 'APACHE_2', label: `Apache (${counts.apache})` },
                  { id: 'GPL_LGPL', label: `GPL (${counts.gpl})` },
                  { id: 'MIT', label: `MIT (${counts.mit})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setLicenseFilter(tab.id)}
                  className={`px-2 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap tabular-nums ${
                    licenseFilter === tab.id
                      ? 'bg-slate-800 text-slate-50 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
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

            <div className="relative min-w-[210px] flex-1 sm:flex-initial">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search SPDX, Darktrace, Nozomi, CVE..."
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
            Select All Permissive ({counts.permissiveTotal})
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
                No open-source solutions match your current license, connector, or domain filters
              </div>
              <button
                type="button"
                onClick={() => {
                  setLicenseFilter('ALL');
                  setCategoryFilter('ALL');
                  setIntegrationFilter('ALL');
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
                  <th className="py-2.5 px-3">NDR / OT Connectors</th>
                  <th className="py-2.5 px-3">Compliance &amp; Posture</th>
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
                          {item.isPermissiveSelectable ? (
                            <input
                              type="checkbox"
                              checked={isSelected}
                              onChange={() => toggleSelect(item.id)}
                              aria-label={`Include ${item.name} in CycloneDX SBOM`}
                              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-400 focus:ring-cyan-500 cursor-pointer"
                            />
                          ) : (
                            <span
                              className="inline-block mt-0.5 px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-amber-950/70 text-amber-300 border border-amber-800"
                              title="Copyleft audited item — included in CSV Compliance Artifact, excluded from zero-copyleft CycloneDX build"
                            >
                              GPL
                            </span>
                          )}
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
                        <td className="py-2.5 px-3 align-top font-mono whitespace-nowrap">
                          <div className={`font-semibold ${licMeta.textClass}`}>{item.spdxId}</div>
                          <div className="text-[10.5px] text-slate-500">{item.patentGrant}</div>
                        </td>
                        <td className="py-2.5 px-3 align-top">
                          <div className="flex flex-wrap gap-1">
                            {item.integrations.map((connId) => {
                              const connMeta = NDR_OT_INTEGRATION_CONNECTORS.find(
                                (c) => c.id === connId
                              );
                              return (
                                <span
                                  key={connId}
                                  className={`px-1.5 py-0.5 rounded text-[9.5px] font-mono font-semibold border whitespace-nowrap ${
                                    connMeta?.badgeClass || 'bg-slate-900 border-slate-700 text-slate-300'
                                  }`}
                                >
                                  {connMeta?.vendor || connId}
                                </span>
                              );
                            })}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500 mt-1">
                            {item.telemetryProtocol}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 align-top font-mono text-[11px]">
                          <div className="text-slate-300">{item.complianceFit.join(' · ')}</div>
                          <div
                            className={`text-[10px] mt-0.5 ${
                              item.licenseFamily === 'GPL_LGPL'
                                ? 'text-amber-300/90'
                                : 'text-emerald-400/90'
                            }`}
                          >
                            {item.advisoryPosture}
                          </div>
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
                              <div className="lg:col-span-7 space-y-1.5">
                                <div className="text-[11px] font-mono text-slate-400">
                                  Sovereign Architecture Role &amp; NDR/OT Telemetry Integration
                                </div>
                                <p className="text-slate-200 leading-relaxed">{item.sovereignRole}</p>
                                <div className="text-[11px] font-mono text-emerald-300/90">
                                  {item.commercialEmbedding} · Patent Grant: {item.patentGrant}
                                </div>
                                {item.permissiveSubstitute && (
                                  <div className="text-[11px] font-mono text-cyan-300">
                                    Permissive Drop-In Substitute: {item.permissiveSubstitute}
                                  </div>
                                )}
                              </div>
                              <div className="lg:col-span-5 space-y-1.5">
                                <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                                  <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                                  <span>Verification &amp; Attestation Command</span>
                                </div>
                                <code className="block p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 break-all">
                                  {item.verifyCommand}
                                </code>
                                <div className="text-[10.5px] font-mono text-slate-400">
                                  Syncs to: {item.integrations.join(' · ')} ({item.telemetryProtocol})
                                </div>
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
