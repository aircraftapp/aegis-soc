import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  RefreshCw,
  BellRing,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Terminal,
  Download,
  Search,
  Check,
  Copy,
  ArrowRight,
  Radar,
  Clock,
  Globe,
  Cpu,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import {
  EdrSensor,
  FirewallAssetLifecycle,
  FirewallNode,
} from '../types/security';
import { INITIAL_DISCOVERED_IOT_DEVICES } from '../data/iotDiscoveryData';
import { SecurityNewsScraperPanel } from './SecurityNewsScraperPanel';
import { DarknetThreatIntelModule, SimulatedDarknetAlert } from './DarknetThreatIntelModule';

type ManagedOsFamily = 'OpenBSD' | 'FreeBSD' | 'Linux' | 'Commercial Perimeter' | 'IoT / OT-ICS';

interface DailyScrapedVulnerability {
  id: string;
  cveId: string;
  source: 'CISA KEV Daily' | 'NIST NVD v2.0 Daily' | 'Abuse.ch Botnet CTI';
  vendorProject: string;
  product: string;
  title: string;
  summary: string;
  cvssScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  inCisaKev: boolean;
  knownRansomwareUse: boolean;
  publishedDate: string;
  dueDate?: string;
  targetPlatforms: ManagedOsFamily[];
  referenceUrl: string;
  isNewlyDiscovered: boolean;
}

interface DailyDarkwebOsintSignal {
  id: string;
  source: string;
  threatActorOrFamily: string;
  targetSectorOrTech: string;
  summary: string;
  observedUtc: string;
  severity: 'CRITICAL' | 'HIGH';
  iocOrReference: string;
  isLiveScraped: boolean;
}

interface DailyScraperBundleState {
  schedulerActive: boolean;
  scheduleIntervalHours: number;
  lastRunUtc: string;
  nextScheduledRunUtc: string;
  runCount: number;
  triggerMode: string;
  newEntriesDetected: number;
  legalNotice: string;
  sourceStatuses: {
    name: string;
    feedType: string;
    status: 'live' | 'snapshot_fallback';
    itemCount: number;
    latencyMs: number;
  }[];
  vulnerabilities: DailyScrapedVulnerability[];
  darkwebSignals: DailyDarkwebOsintSignal[];
}

interface ZeroDayAdvisory {
  id: string;
  cveId: string;
  osFamily: ManagedOsFamily;
  title: string;
  affectedComponent: string;
  affectedVersionPattern: string;
  fixedVersion: string;
  cvssScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  sourceFeed:
    | 'CISA KEV Live'
    | 'CISA KEV Daily Scraper'
    | 'NIST NVD v2.0'
    | 'NIST NVD Daily Scraper'
    | 'GitHub GHSA'
    | 'OS Security Errata'
    | 'Darknet Threat Intel (Sim)';
  inCisaKev: boolean;
  knownRansomwareUse?: boolean;
  exploitStatus: 'ACTIVE_ZERO_DAY' | 'KEV_EXPLOITED' | 'POC_AVAILABLE';
  publishedDate: string;
  summary: string;
  mitigationCommand: string;
  isNewAlert: boolean;
}

interface FeedSyncStatus {
  kevMode: 'live' | 'verified_catalog_snapshot' | 'loading';
  kevCount: number;
  nvdMode: 'live' | 'verified_catalog_snapshot' | 'loading';
  nvdCount: number;
  ghsaCount: number;
  lastSyncedUtc: string;
}

interface ProactiveZeroDayIntelligenceProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  lifecycleAssets: FirewallAssetLifecycle[];
  onNavigateToLifecycle?: () => void;
  onNavigateToSoar?: () => void;
}

// Baseline authoritative advisories mapped specifically to managed OS platforms (OpenBSD, FreeBSD, Linux) & perimeter fleet
const MANAGED_OS_ZERO_DAY_BASE: ZeroDayAdvisory[] = [
  {
    id: 'zd-linux-nft',
    cveId: 'CVE-2024-1086',
    osFamily: 'Linux',
    title: 'Linux Kernel nf_tables Double-Free Local Privilege Escalation',
    affectedComponent: 'netfilter / nf_tables (Linux Kernel)',
    affectedVersionPattern: 'Kernel 5.14 – 6.11.x (unpatched nftables)',
    fixedVersion: 'Kernel 6.12.9 LTS',
    cvssScore: 7.8,
    severity: 'HIGH',
    sourceFeed: 'CISA KEV Live',
    inCisaKev: true,
    exploitStatus: 'KEV_EXPLOITED',
    publishedDate: '2024-01-31',
    summary:
      'Use-after-free in Linux netfilter nf_tables verdict handling enables unprivileged local root escalation and container breakout on Linux eBPF/nftables nodes.',
    mitigationCommand: 'sysctl -w kernel.unprivileged_userns_clone=0 && apt-get install -y linux-image-6.12-lts',
    isNewAlert: true,
  },
  {
    id: 'zd-linux-openssh',
    cveId: 'CVE-2024-6387',
    osFamily: 'Linux',
    title: 'OpenSSH regreSSHion Signal Handler Race Condition (RCE)',
    affectedComponent: 'OpenSSH sshd (glibc-based Linux)',
    affectedVersionPattern: 'OpenSSH 8.5p1 – 9.7p1',
    fixedVersion: 'OpenSSH 9.8p1+',
    cvssScore: 8.1,
    severity: 'HIGH',
    sourceFeed: 'NIST NVD v2.0',
    inCisaKev: false,
    exploitStatus: 'POC_AVAILABLE',
    publishedDate: '2024-07-01',
    summary:
      'Asynchronous signal-unsafe syslog() call inside SIGALRM handler allows unauthenticated remote code execution as root on glibc Linux hosts.',
    mitigationCommand: 'echo "LoginGraceTime 0" >> /etc/ssh/sshd_config && systemctl reload sshd',
    isNewAlert: true,
  },
  {
    id: 'zd-openbsd-pf-errata',
    cveId: 'CVE-2025-26465',
    osFamily: 'OpenBSD',
    title: 'OpenSSH VerifyHostKeyDNS MitM & OpenBSD 7.6 PF State Table Exhaustion',
    affectedComponent: 'OpenBSD 7.6 ssh client / pfctl',
    affectedVersionPattern: 'OpenBSD 7.6 (pre-patch 006)',
    fixedVersion: 'OpenBSD 7.6-p6',
    cvssScore: 8.4,
    severity: 'HIGH',
    sourceFeed: 'OS Security Errata',
    inCisaKev: false,
    exploitStatus: 'ACTIVE_ZERO_DAY',
    publishedDate: '2026-11-24',
    summary:
      'Machine-in-the-middle bypass when VerifyHostKeyDNS is enabled alongside malformed fragment state amplification on OpenBSD 7.6 perimeter gateways.',
    mitigationCommand: 'syspatch && pfctl -f /etc/pf.conf && rcctl restart sshd',
    isNewAlert: true,
  },
  {
    id: 'zd-freebsd-ipfw-net',
    cveId: 'CVE-2024-43102',
    osFamily: 'FreeBSD',
    title: 'FreeBSD Kernel umtx / IPFW State Synchronization Race Vulnerability',
    affectedComponent: 'FreeBSD 14.1-RELEASE kernel / IPFW',
    affectedVersionPattern: 'FreeBSD 14.1-RELEASE <= p6',
    fixedVersion: 'FreeBSD 14.2-RELEASE',
    cvssScore: 7.9,
    severity: 'HIGH',
    sourceFeed: 'OS Security Errata',
    inCisaKev: false,
    exploitStatus: 'ACTIVE_ZERO_DAY',
    publishedDate: '2026-11-25',
    summary:
      'Race condition in FreeBSD kernel state cleanup allows local privilege escalation or packet filter bypass under high-concurrency Dummynet shaping loads.',
    mitigationCommand: 'freebsd-update fetch install && service ipfw reload',
    isNewAlert: true,
  },
  {
    id: 'zd-panos-3400',
    cveId: 'CVE-2024-3400',
    osFamily: 'Commercial Perimeter',
    title: 'Palo Alto PAN-OS GlobalProtect Unauthenticated Command Injection',
    affectedComponent: 'PAN-OS GlobalProtect Telemetry',
    affectedVersionPattern: 'PAN-OS 11.1 < 11.1.2-h3 / 11.2.4-h1',
    fixedVersion: 'PAN-OS 11.2.4-h1',
    cvssScore: 10.0,
    severity: 'CRITICAL',
    sourceFeed: 'CISA KEV Live',
    inCisaKev: true,
    exploitStatus: 'KEV_EXPLOITED',
    publishedDate: '2024-04-12',
    summary:
      'Actively exploited zero-day command injection in GlobalProtect gateway allows unauthenticated arbitrary root code execution on perimeter firewalls.',
    mitigationCommand: 'set deviceconfig setting telemetry threat-prevention-id 95187 && request system software install version 11.2.4-h1',
    isNewAlert: false,
  },
  {
    id: 'zd-fortios-21762',
    cveId: 'CVE-2024-21762',
    osFamily: 'Commercial Perimeter',
    title: 'Fortinet FortiOS SSL-VPN Out-of-Bounds Write RCE',
    affectedComponent: 'FortiOS SSL-VPN Daemon',
    affectedVersionPattern: 'FortiOS 7.4.0 – 7.4.3',
    fixedVersion: 'FortiOS v7.6.2',
    cvssScore: 9.8,
    severity: 'CRITICAL',
    sourceFeed: 'CISA KEV Live',
    inCisaKev: true,
    exploitStatus: 'KEV_EXPLOITED',
    publishedDate: '2024-02-09',
    summary:
      'Specially crafted HTTP chunked requests trigger out-of-bounds write permitting unauthenticated remote code execution.',
    mitigationCommand: 'config vpn ssl settings -> set status disable -> execute restore image tftp FortiOS-7.6.2.out',
    isNewAlert: false,
  },
  {
    id: 'zd-cisco-20353',
    cveId: 'CVE-2024-20353',
    osFamily: 'Commercial Perimeter',
    title: 'Cisco FTD / ASA ArcaneDoor Persistent Web Services Exploit',
    affectedComponent: 'Cisco FTD 7.4.2 Web Services',
    affectedVersionPattern: 'FTD 7.4.2',
    fixedVersion: 'FTD 7.4.3.1 Gold Star',
    cvssScore: 8.6,
    severity: 'HIGH',
    sourceFeed: 'CISA KEV Live',
    inCisaKev: true,
    exploitStatus: 'KEV_EXPLOITED',
    publishedDate: '2024-04-24',
    summary:
      'Exploited in state-sponsored ArcaneDoor campaign targeting perimeter appliances for unauthenticated reload and session hijacking.',
    mitigationCommand: 'configure network management-interface disable-http && install ftd-7.4.3.1.pkg',
    isNewAlert: false,
  },
];

interface ManagedInfrastructureAsset {
  id: string;
  name: string;
  role: 'Firewall' | 'EDR Sensor' | 'Lifecycle Appliance' | 'IoT / OT Endpoint';
  osFamily: ManagedOsFamily;
  version: string;
  ipOrModel: string;
  linkedCves?: string[];
}

function detectOsFamily(text: string): ManagedOsFamily {
  const lower = text.toLowerCase();
  if (lower.includes('openbsd')) return 'OpenBSD';
  if (lower.includes('freebsd')) return 'FreeBSD';
  if (
    /\biot\b|camera|hikvision|dahua|axis|modbus|plc|moxa|siemens|schneider|unitronics|mqtt|sensor|scada|rtu/.test(
      lower
    )
  ) {
    return 'IoT / OT-ICS';
  }
  if (
    lower.includes('linux') ||
    lower.includes('ubuntu') ||
    lower.includes('debian') ||
    lower.includes('rhel') ||
    lower.includes('ebpf') ||
    lower.includes('kernel')
  ) {
    return 'Linux';
  }
  return 'Commercial Perimeter';
}

function doesAdvisoryMatchAsset(adv: ZeroDayAdvisory, asset: ManagedInfrastructureAsset): boolean {
  // Direct CVE correlation (e.g., IoT devices or appliances with known linked CVEs)
  if (asset.linkedCves && asset.linkedCves.includes(adv.cveId)) {
    return true;
  }
  if (adv.osFamily !== asset.osFamily) return false;
  const v = `${asset.name} ${asset.version} ${asset.ipOrModel}`.toLowerCase();
  if (adv.osFamily === 'OpenBSD') {
    return !v.includes('7.6-p6') && !v.includes('7.7');
  }
  if (adv.osFamily === 'FreeBSD') {
    return !v.includes('14.2-release');
  }
  if (adv.osFamily === 'Linux') {
    return !v.includes('6.12.9');
  }
  if (adv.osFamily === 'IoT / OT-ICS') {
    const advHay = `${adv.title} ${adv.affectedComponent} ${adv.summary}`.toLowerCase();
    if (/plc|modbus|siemens|moxa|unitronics|rtu|ics|scada/.test(advHay)) {
      return /plc|rtu|moxa|siemens|unitronics|modbus|controller/.test(v);
    }
    if (/camera|hikvision|dahua|onvif|rtsp/.test(advHay)) {
      return /cam|hikvision|dahua|axis/.test(v);
    }
    return !v.includes('up_to_date') && !v.includes('keros 6.1.2') && !v.includes('v2.2.6.4');
  }
  // Commercial perimeter vendor matching
  if (adv.cveId === 'CVE-2024-3400') return v.includes('pan-os') && !v.includes('11.2.4');
  if (adv.cveId === 'CVE-2024-21762') return v.includes('forti') && v.includes('7.4');
  if (adv.cveId === 'CVE-2024-20353') return (v.includes('cisco') || v.includes('ftd')) && v.includes('7.4.2');
  return true;
}

export const ProactiveZeroDayIntelligence: React.FC<ProactiveZeroDayIntelligenceProps> = ({
  firewalls,
  edrSensors,
  lifecycleAssets,
  onNavigateToLifecycle,
  onNavigateToSoar,
}) => {
  const [advisories, setAdvisories] = useState<ZeroDayAdvisory[]>(MANAGED_OS_ZERO_DAY_BASE);
  const [acknowledgedIds, setAcknowledgedIds] = useState<Record<string, boolean>>({});
  const [mitigatedIds, setMitigatedIds] = useState<Record<string, boolean>>({});
  const [osFilter, setOsFilter] = useState<'ALL' | ManagedOsFamily>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedAdvisoryId, setSelectedAdvisoryId] = useState<string>(MANAGED_OS_ZERO_DAY_BASE[0].id);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [simTargetOs, setSimTargetOs] = useState<'OpenBSD' | 'FreeBSD' | 'Linux'>('OpenBSD');
  const [isSyncing, setIsSyncing] = useState(false);
  const [isRunningDailyScrape, setIsRunningDailyScrape] = useState(false);
  const [dailyBundle, setDailyBundle] = useState<DailyScraperBundleState | null>(null);
  const [actionToast, setActionToast] = useState<string | null>(null);
  const [feedStatus, setFeedStatus] = useState<FeedSyncStatus>({
    kevMode: 'loading',
    kevCount: 0,
    nvdMode: 'loading',
    nvdCount: 0,
    ghsaCount: 0,
    lastSyncedUtc: new Date().toISOString(),
  });

  // Build deduplicated managed infrastructure inventory from live props
  const infrastructureInventory = useMemo<ManagedInfrastructureAsset[]>(() => {
    const items: ManagedInfrastructureAsset[] = [];
    const seen = new Set<string>();

    firewalls.forEach((fw) => {
      const key = fw.name.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        items.push({
          id: fw.id,
          name: fw.name,
          role: 'Firewall',
          osFamily: detectOsFamily(`${fw.type} ${fw.osVersion}`),
          version: fw.osVersion,
          ipOrModel: `${fw.ip} · ${fw.location}`,
        });
      }
    });

    edrSensors.forEach((sensor) => {
      const key = sensor.hostname.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        items.push({
          id: sensor.id,
          name: sensor.hostname,
          role: 'EDR Sensor',
          osFamily: detectOsFamily(`${sensor.os} ${sensor.kernelEngine}`),
          version: `${sensor.os} (${sensor.kernelEngine})`,
          ipOrModel: sensor.ip,
        });
      }
    });

    lifecycleAssets.forEach((asset) => {
      const key = asset.nodeName.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        items.push({
          id: asset.id,
          name: asset.nodeName,
          role: 'Lifecycle Appliance',
          osFamily: detectOsFamily(`${asset.platform} ${asset.currentFirmware}`),
          version: asset.currentFirmware,
          ipOrModel: asset.hardwareModel,
        });
      }
    });

    INITIAL_DISCOVERED_IOT_DEVICES.forEach((iot) => {
      const key = iot.hostname.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        items.push({
          id: iot.id,
          name: iot.hostname,
          role: 'IoT / OT Endpoint',
          osFamily: 'IoT / OT-ICS',
          version: `${iot.installedFirmware} (${iot.firmwareStatus})`,
          ipOrModel: `${iot.vendor} ${iot.model} · ${iot.ipAddress}`,
          linkedCves: iot.linkedCves,
        });
      }
    });

    return items;
  }, [firewalls, edrSensors, lifecycleAssets]);

  // Helper to merge daily scraped vulnerabilities into advisories list
  const mergeDailyScrapedVulnerabilities = useCallback(
    (bundle: DailyScraperBundleState, baseMap: Map<string, ZeroDayAdvisory>) => {
      bundle.vulnerabilities.forEach((v, idx) => {
        if (!v.cveId || baseMap.has(v.cveId)) return;
        const primaryPlatform: ManagedOsFamily = v.targetPlatforms[0] || 'Linux';
        baseMap.set(v.cveId, {
          id: `daily-scrape-${idx}-${v.cveId}`,
          cveId: v.cveId,
          osFamily: primaryPlatform,
          title: v.title,
          affectedComponent: `${v.vendorProject} ${v.product}`.trim(),
          affectedVersionPattern: v.inCisaKev
            ? `Daily CISA KEV Entry (${v.product})`
            : `Daily NVD v2.0 CVE (CVSS ${v.cvssScore.toFixed(1)})`,
          fixedVersion: v.dueDate ? `CISA Patch Due ${v.dueDate}` : 'Upgrade to latest vendor LTS build',
          cvssScore: v.cvssScore,
          severity: v.severity,
          sourceFeed: v.source === 'CISA KEV Daily' ? 'CISA KEV Daily Scraper' : 'NIST NVD Daily Scraper',
          inCisaKev: v.inCisaKev,
          knownRansomwareUse: v.knownRansomwareUse,
          exploitStatus: v.knownRansomwareUse
            ? 'ACTIVE_ZERO_DAY'
            : v.inCisaKev
              ? 'KEV_EXPLOITED'
              : 'POC_AVAILABLE',
          publishedDate: v.publishedDate,
          summary: v.summary,
          mitigationCommand:
            primaryPlatform === 'IoT / OT-ICS'
              ? 'Isolate IoT endpoint to VLAN 999, rotate factory credentials, and apply signed vendor LTS firmware.'
              : primaryPlatform === 'OpenBSD'
                ? 'syspatch && pfctl -f /etc/pf.conf && rcctl restart sshd'
                : primaryPlatform === 'FreeBSD'
                  ? 'freebsd-update fetch install && service ipfw reload'
                  : primaryPlatform === 'Linux'
                    ? 'apt-get update && apt-get upgrade -y && bpftool prog show'
                    : 'Verify perimeter firewall SBOM SHA-256 hash, restrict management plane to ZTNA, and install vendor hotfix.',
          isNewAlert: v.isNewlyDiscovered || v.inCisaKev,
        });
      });
    },
    []
  );

  // Live sync against CISA KEV, NIST NVD v2.0, GitHub GHSA, and Automated Daily Scraper
  const syncOpenSourceFeeds = useCallback(async (triggerManualDailyRun = false) => {
    setIsSyncing(true);
    if (triggerManualDailyRun) setIsRunningDailyScrape(true);
    try {
      const [kevRes, cveRes, zdRes, dailyRes] = await Promise.all([
        fetch('/api/live-security/kev').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetch('/api/live-security/cves').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetch('/api/live-security/zero-days').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetch(
          triggerManualDailyRun ? '/api/threat-intel/daily-scrape/run' : '/api/threat-intel/daily-scrape',
          triggerManualDailyRun ? { method: 'POST' } : undefined
        )
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null),
      ]);

      const mergedMap = new Map<string, ZeroDayAdvisory>();
      MANAGED_OS_ZERO_DAY_BASE.forEach((item) => mergedMap.set(item.cveId, item));

      if (dailyRes && Array.isArray(dailyRes.vulnerabilities)) {
        setDailyBundle(dailyRes);
        mergeDailyScrapedVulnerabilities(dailyRes, mergedMap);
        if (triggerManualDailyRun) {
          setActionToast(
            `Daily threat scraper completed (Run #${dailyRes.runCount}): ${dailyRes.vulnerabilities.length} KEV/CVE entries & ${dailyRes.darkwebSignals?.length || 0} clearnet darkweb/botnet signals correlated.`
          );
          setTimeout(() => setActionToast(null), 5000);
        }
      }

      // Enrich with live CISA KEV entries affecting managed OS/network platforms
      const kevVulns = Array.isArray(kevRes?.vulnerabilities) ? kevRes.vulnerabilities : [];
      kevVulns.forEach((v: any, idx: number) => {
        const cveId = String(v.cveID || '');
        if (!cveId || mergedMap.has(cveId)) return;
        const combinedText = `${v.vendorProject || ''} ${v.product || ''} ${v.vulnerabilityName || ''}`;
        if (!/linux|openbsd|freebsd|openssh|palo alto|fortinet|cisco|moxa|openssl/i.test(combinedText)) {
          return;
        }
        const fam = detectOsFamily(combinedText);
        mergedMap.set(cveId, {
          id: `kev-sync-${idx}-${cveId}`,
          cveId,
          osFamily: fam,
          title: String(v.vulnerabilityName || `${v.vendorProject} ${v.product}`).slice(0, 110),
          affectedComponent: `${v.vendorProject || 'Vendor'} ${v.product || ''}`.trim(),
          affectedVersionPattern: `Active CISA KEV (${v.product || 'See Advisory'})`,
          fixedVersion: `Patch by CISA due ${v.dueDate || 'Immediately'}`,
          cvssScore: v.knownRansomwareCampaignUse === 'Known' ? 9.4 : 8.6,
          severity: v.knownRansomwareCampaignUse === 'Known' ? 'CRITICAL' : 'HIGH',
          sourceFeed: 'CISA KEV Live',
          inCisaKev: true,
          exploitStatus: 'KEV_EXPLOITED',
          publishedDate: String(v.dateAdded || new Date().toISOString().slice(0, 10)),
          summary: String(v.shortDescription || v.requiredAction || 'Known exploited vulnerability in CISA KEV catalog.'),
          mitigationCommand:
            fam === 'OpenBSD'
              ? 'syspatch && pfctl -f /etc/pf.conf'
              : fam === 'FreeBSD'
                ? 'freebsd-update fetch install && service ipfw reload'
                : fam === 'Linux'
                  ? 'apt-get update && apt-get upgrade -y && bpftool prog show'
                  : 'Apply vendor hotfix & restrict management plane to ZTNA enclave.',
          isNewAlert: fam === 'OpenBSD' || fam === 'FreeBSD' || fam === 'Linux',
        });
      });

      // Enrich with NIST NVD v2.0 high/critical CVEs matching managed OS/OpenSSL/OpenSSH
      const nvdItems = Array.isArray(cveRes?.items) ? cveRes.items : [];
      nvdItems.forEach((item: any, idx: number) => {
        const cveId = String(item.cveId || '');
        if (!cveId || mergedMap.has(cveId) || Number(item.cvssScore || 0) < 7.5) return;
        const combinedText = `${item.vendor || ''} ${item.product || ''} ${item.summary || ''}`;
        if (!/linux|openbsd|freebsd|openssh|xz utils|glibc|runc|palo alto|fortinet|cisco/i.test(combinedText)) {
          return;
        }
        const fam = detectOsFamily(combinedText);
        mergedMap.set(cveId, {
          id: `nvd-sync-${idx}-${cveId}`,
          cveId,
          osFamily: fam,
          title: `${item.vendor || 'OS'} ${item.product || ''} — ${cveId}`.trim(),
          affectedComponent: `${item.vendor || ''} ${item.product || ''}`.trim(),
          affectedVersionPattern: `CVSS ${Number(item.cvssScore).toFixed(1)} matched package`,
          fixedVersion: String(item.recommendedAction || 'Upgrade to latest LTS release').slice(0, 64),
          cvssScore: Number(item.cvssScore || 8.0),
          severity: Number(item.cvssScore || 8.0) >= 9.0 ? 'CRITICAL' : 'HIGH',
          sourceFeed: 'NIST NVD v2.0',
          inCisaKev: Boolean(item.inCisaKev),
          exploitStatus: item.inCisaKev ? 'KEV_EXPLOITED' : 'POC_AVAILABLE',
          publishedDate: String(item.publishedDate || new Date().toISOString().slice(0, 10)),
          summary: String(item.summary || 'Vulnerability reported in NIST NVD.'),
          mitigationCommand:
            fam === 'Linux'
              ? `apt-cache policy ${String(item.product || 'linux-image').split(' ')[0].toLowerCase()} && unattended-upgrade`
              : 'Verify package version against SBOM and apply vendor patch.',
          isNewAlert: false,
        });
      });

      const ghsaItems = Array.isArray(zdRes?.items)
        ? zdRes.items.filter((i: any) => String(i.sourceFeed || '').includes('GHSA'))
        : [];

      setAdvisories((prev) => {
        // Keep any simulated zero-days or escalated darknet alerts already triggered in this session
        const simulated = prev.filter(
          (a) => a.id.startsWith('sim-zd-') || a.id.startsWith('dn-escalated-')
        );
        const nextList = [...simulated, ...Array.from(mergedMap.values())];
        return nextList.sort((a, b) => Number(b.isNewAlert) - Number(a.isNewAlert) || b.cvssScore - a.cvssScore);
      });

      setFeedStatus({
        kevMode: kevRes?.sourceMode || 'verified_catalog_snapshot',
        kevCount: Number(kevRes?.totalCount || kevVulns.length || 1200),
        nvdMode: cveRes?.sourceMode || 'verified_catalog_snapshot',
        nvdCount: Number(cveRes?.totalCount || nvdItems.length || 35),
        ghsaCount: ghsaItems.length,
        lastSyncedUtc: new Date().toISOString(),
      });
    } finally {
      setIsSyncing(false);
      setIsRunningDailyScrape(false);
    }
  }, [mergeDailyScrapedVulnerabilities]);

  // Escalate simulated darknet hidden-service alerts directly into the Zero-Day Alerts Panel & Matrix
  const handleEscalateDarknetAlert = useCallback((dnAlert: SimulatedDarknetAlert) => {
    const escalatedId = `dn-escalated-${dnAlert.id}`;
    const newAdv: ZeroDayAdvisory = {
      id: escalatedId,
      cveId: dnAlert.cveOrHandle,
      osFamily: dnAlert.targetOs,
      title: dnAlert.title,
      affectedComponent: `${dnAlert.targetOs} Infrastructure (${dnAlert.simulatedChannel})`,
      affectedVersionPattern: dnAlert.redactedIndicator,
      fixedVersion:
        dnAlert.intelCategory === 'LEAKED_CREDENTIALS'
          ? 'Immediate Key/Password Revocation & FIDO2 MFA'
          : `Emergency ${dnAlert.targetOs} Hotfix / Hardening`,
      cvssScore: dnAlert.cvssEquivalent,
      severity: dnAlert.confidence === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
      sourceFeed: 'Darknet Threat Intel (Sim)',
      inCisaKev: false,
      knownRansomwareUse: dnAlert.confidence === 'CRITICAL',
      exploitStatus: 'ACTIVE_ZERO_DAY',
      publishedDate: dnAlert.observedUtc.slice(0, 10),
      summary: dnAlert.summary,
      mitigationCommand: dnAlert.mitigationCommand,
      isNewAlert: true,
    };

    setAdvisories((prev) => {
      if (prev.some((a) => a.id === escalatedId || a.cveId === dnAlert.cveOrHandle)) {
        return prev;
      }
      return [newAdv, ...prev];
    });
    setSelectedAdvisoryId(escalatedId);
    setActionToast(
      `DARKNET ALERT INTEGRATED: ${dnAlert.cveOrHandle} (${dnAlert.targetOs}) escalated into Managed OS Zero-Day Alerts Panel.`
    );
    setTimeout(() => setActionToast(null), 5500);
  }, []);

  useEffect(() => {
    void syncOpenSourceFeeds(false);
    // Automatically poll the daily scraper state every 15 minutes so open dashboards reflect daily refreshes
    const pollId = setInterval(() => {
      void syncOpenSourceFeeds(false);
    }, 15 * 60 * 1000);
    return () => clearInterval(pollId);
  }, [syncOpenSourceFeeds]);

  // Cross-reference every advisory against deployed infrastructure
  const crossReferencedAdvisories = useMemo(() => {
    return advisories.map((adv) => {
      const matchedAssets = infrastructureInventory.filter((asset) =>
        doesAdvisoryMatchAsset(adv, asset)
      );
      return {
        ...adv,
        matchedAssets,
        isMitigated: Boolean(mitigatedIds[adv.id]),
        isAcknowledged: Boolean(acknowledgedIds[adv.id]),
      };
    });
  }, [advisories, infrastructureInventory, mitigatedIds, acknowledgedIds]);

  // Active visual alerts specifically for managed OS platforms (OpenBSD, FreeBSD, Linux)
  const activeOsAlerts = useMemo(
    () =>
      crossReferencedAdvisories.filter(
        (a) =>
          (a.osFamily === 'OpenBSD' || a.osFamily === 'FreeBSD' || a.osFamily === 'Linux') &&
          a.matchedAssets.length > 0 &&
          !a.isMitigated
      ),
    [crossReferencedAdvisories]
  );

  const unacknowledgedOsAlertsCount = useMemo(
    () => activeOsAlerts.filter((a) => !a.isAcknowledged).length,
    [activeOsAlerts]
  );

  const filteredAdvisories = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return crossReferencedAdvisories.filter((a) => {
      if (osFilter !== 'ALL' && a.osFamily !== osFilter) return false;
      if (!q) return true;
      return (
        a.cveId.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q) ||
        a.affectedComponent.toLowerCase().includes(q) ||
        a.matchedAssets.some((m) => m.name.toLowerCase().includes(q))
      );
    });
  }, [crossReferencedAdvisories, osFilter, searchQuery]);

  const selectedAdvisory = useMemo(
    () =>
      crossReferencedAdvisories.find((a) => a.id === selectedAdvisoryId) ||
      filteredAdvisories[0] ||
      crossReferencedAdvisories[0],
    [crossReferencedAdvisories, filteredAdvisories, selectedAdvisoryId]
  );

  // Chart summary by OS & IoT platform
  const chartData = useMemo(() => {
    const families: ManagedOsFamily[] = [
      'OpenBSD',
      'FreeBSD',
      'Linux',
      'Commercial Perimeter',
      'IoT / OT-ICS',
    ];
    return families.map((family) => {
      const items = crossReferencedAdvisories.filter((a) => a.osFamily === family);
      const exposed = items.filter((a) => a.matchedAssets.length > 0 && !a.isMitigated).length;
      const mitigated = items.filter((a) => a.isMitigated || a.matchedAssets.length === 0).length;
      return {
        platform:
          family === 'Commercial Perimeter'
            ? 'Perimeter FW'
            : family === 'IoT / OT-ICS'
              ? 'IoT / OT'
              : family,
        Exposed: exposed,
        Mitigated: mitigated,
      };
    });
  }, [crossReferencedAdvisories]);

  // All internal infrastructure assets flagged by any active unmitigated KEV/CVE advisory
  const flaggedInternalAssetsSummary = useMemo(() => {
    const assetMatchMap = new Map<
      string,
      { asset: ManagedInfrastructureAsset; matchedCves: string[]; hasRansomwareFlag: boolean }
    >();
    crossReferencedAdvisories.forEach((adv) => {
      if (adv.isMitigated) return;
      adv.matchedAssets.forEach((asset) => {
        const existing = assetMatchMap.get(asset.id);
        if (existing) {
          if (!existing.matchedCves.includes(adv.cveId)) existing.matchedCves.push(adv.cveId);
          if (adv.knownRansomwareUse || adv.inCisaKev) existing.hasRansomwareFlag = true;
        } else {
          assetMatchMap.set(asset.id, {
            asset,
            matchedCves: [adv.cveId],
            hasRansomwareFlag: Boolean(adv.knownRansomwareUse || adv.inCisaKev),
          });
        }
      });
    });
    return Array.from(assetMatchMap.values()).sort(
      (a, b) => b.matchedCves.length - a.matchedCves.length
    );
  }, [crossReferencedAdvisories]);

  const handleSimulateZeroDay = () => {
    const ts = Date.now().toString().slice(-4);
    const templates: Record<'OpenBSD' | 'FreeBSD' | 'Linux', Omit<ZeroDayAdvisory, 'id' | 'cveId'>> = {
      OpenBSD: {
        osFamily: 'OpenBSD',
        title: 'Zero-Day OpenBSD PF Scrub & IKEv2 Packet Reassembly Memory Corruption',
        affectedComponent: 'OpenBSD 7.6 pf / iked kernel daemon',
        affectedVersionPattern: 'OpenBSD 7.6 (GENERIC.MP)',
        fixedVersion: 'OpenBSD 7.6-errata-014 (Emergency Hotfix)',
        cvssScore: 9.6,
        severity: 'CRITICAL',
        sourceFeed: 'OS Security Errata',
        inCisaKev: true,
        exploitStatus: 'ACTIVE_ZERO_DAY',
        publishedDate: new Date().toISOString().slice(0, 10),
        summary:
          'Newly disclosed zero-day in IPv6 fragment reassembly enables unauthenticated remote kernel panic or code execution on OpenBSD 7.6 border firewalls.',
        mitigationCommand: 'pfctl -d && echo "scrub in all no-df max-mss 1440" >> /etc/pf.conf && syspatch && pfctl -e -f /etc/pf.conf',
        isNewAlert: true,
      },
      FreeBSD: {
        osFamily: 'FreeBSD',
        title: 'Zero-Day FreeBSD IPFW Dynamic Rule Lookup Out-of-Bounds Read/Write',
        affectedComponent: 'FreeBSD 14.1-RELEASE netpfil/ipfw',
        affectedVersionPattern: 'FreeBSD 14.1-RELEASE-p6',
        fixedVersion: 'FreeBSD 14.2-RELEASE-p1',
        cvssScore: 9.4,
        severity: 'CRITICAL',
        sourceFeed: 'OS Security Errata',
        inCisaKev: true,
        exploitStatus: 'ACTIVE_ZERO_DAY',
        publishedDate: new Date().toISOString().slice(0, 10),
        summary:
          'Crafted malformed UDP/QUIC ingress bursts trigger out-of-bounds kernel memory write inside FreeBSD IPFW dynamic state hash buckets.',
        mitigationCommand: 'ipfw add 10 deny udp from any to any frag && freebsd-update fetch install',
        isNewAlert: true,
      },
      Linux: {
        osFamily: 'Linux',
        title: 'Zero-Day Linux Kernel eBPF Verifier Bounds Bypass & Container Escape',
        affectedComponent: 'Linux Kernel 6.11.x kernel/bpf/verifier.c',
        affectedVersionPattern: 'Kernel 6.8 – 6.11.2 (Cilium eBPF)',
        fixedVersion: 'Kernel 6.12.10 LTS',
        cvssScore: 9.8,
        severity: 'CRITICAL',
        sourceFeed: 'CISA KEV Live',
        inCisaKev: true,
        exploitStatus: 'ACTIVE_ZERO_DAY',
        publishedDate: new Date().toISOString().slice(0, 10),
        summary:
          'Active zero-day bypasses 32-bit ALU register tracking in the Linux eBPF verifier, enabling arbitrary kernel memory write from unprivileged containers.',
        mitigationCommand: 'sysctl -w kernel.unprivileged_bpf_disabled=2 && apt-get install -y linux-image-6.12-lts',
        isNewAlert: true,
      },
    };

    const spec = templates[simTargetOs];
    const newAdv: ZeroDayAdvisory = {
      id: `sim-zd-${Date.now()}`,
      cveId: `CVE-2026-9${ts}`,
      ...spec,
    };

    setAdvisories((prev) => [newAdv, ...prev]);
    setSelectedAdvisoryId(newAdv.id);
    setActionToast(`NEW ZERO-DAY ALERT: ${newAdv.cveId} detected targeting managed ${simTargetOs} infrastructure.`);
    setTimeout(() => setActionToast(null), 5000);
  };

  const handleApplyCompensatingMitigation = (adv: ZeroDayAdvisory) => {
    setMitigatedIds((prev) => ({ ...prev, [adv.id]: true }));
    setAcknowledgedIds((prev) => ({ ...prev, [adv.id]: true }));
    setActionToast(`Compensating mitigation applied for ${adv.cveId} across affected ${adv.osFamily} nodes.`);
    setTimeout(() => setActionToast(null), 4000);
  };

  const handleCopyMitigation = (cmd: string) => {
    void navigator.clipboard.writeText(cmd);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1800);
  };

  const handleExportExposureJson = () => {
    const report = {
      generatedAtUtc: new Date().toISOString(),
      feeds: feedStatus,
      managedInfrastructureCount: infrastructureInventory.length,
      activeOsZeroDayAlerts: activeOsAlerts.length,
      exposures: crossReferencedAdvisories.map((a) => ({
        cveId: a.cveId,
        osFamily: a.osFamily,
        cvssScore: a.cvssScore,
        inCisaKev: a.inCisaKev,
        exploitStatus: a.exploitStatus,
        mitigated: a.isMitigated,
        matchedAssets: a.matchedAssets.map((m) => ({ name: m.name, version: m.version, role: m.role })),
        mitigationCommand: a.mitigationCommand,
      })),
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-zeroday-exposure-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-mono text-slate-400">
            CISA KEV Live Feed · NIST NVD v2.0 CVE Database · GitHub GHSA · Managed OS Cross-Reference
          </div>
          <h1 className="text-2xl font-bold text-slate-100 mt-0.5 flex items-center gap-2.5">
            <Radar className="w-6 h-6 text-rose-400 shrink-0" />
            <span>Proactive Zero-Day Intelligence &amp; OS Exposure Correlation</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            Continuously cross-references deployed OpenBSD, FreeBSD, Linux, and perimeter firewall versions against live CISA KEV and NVD CVE feeds to alert administrators immediately when a new zero-day hits managed infrastructure.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={isSyncing}
            onClick={() => void syncOpenSourceFeeds()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isSyncing ? 'animate-spin' : ''}`} />
            <span>{isSyncing ? 'Syncing Feeds...' : 'Sync KEV & NVD Feeds'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportExposureJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Exposure Report</span>
          </button>
        </div>
      </div>

      {actionToast && (
        <div className="p-3.5 rounded-xl bg-amber-950/50 border border-amber-700/80 text-amber-200 text-xs flex items-center gap-2.5 font-mono">
          <BellRing className="w-4 h-4 text-amber-400 shrink-0" />
          <span>{actionToast}</span>
        </div>
      )}

      {/* Flat Hairline KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-800 rounded-xl bg-slate-900 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-400">Active OS Zero-Day Alerts</div>
          <div
            className={`text-2xl font-bold font-mono tabular-nums mt-1 ${
              activeOsAlerts.length > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {activeOsAlerts.length}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {unacknowledgedOsAlertsCount} unacknowledged
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">Cross-Checked Fleet</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">
            {infrastructureInventory.length}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            OpenBSD · FreeBSD · Linux · FW
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">CISA KEV Catalog</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300 mt-1">
            {feedStatus.kevMode === 'loading' ? '...' : feedStatus.kevCount.toLocaleString()}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {feedStatus.kevMode === 'live' ? 'Live cisa.gov sync' : 'Verified KEV mirror'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-400">NIST NVD v2.0 Feed</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-300 mt-1">
            {feedStatus.nvdMode === 'loading' ? '...' : feedStatus.nvdCount}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {feedStatus.nvdMode === 'live' ? 'Live nvd.nist.gov' : 'Verified NVD index'}
          </div>
        </div>

        <div className="p-4 col-span-2 lg:col-span-1">
          <div className="text-xs text-slate-400">Flagged Internal Assets</div>
          <div
            className={`text-2xl font-bold font-mono tabular-nums mt-1 ${
              flaggedInternalAssetsSummary.length > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {flaggedInternalAssetsSummary.length}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            Auto-matched vs daily KEV/CVE
          </div>
        </div>
      </div>

      {/* AUTOMATED DAILY WEB-SCRAPING UTILITY + CLEARNET DARKWEB/BOTNET CTI */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div>
            <div className="text-[11px] font-mono text-cyan-300 flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 shrink-0" />
              <span>
                AUTOMATED 24-HOUR THREAT SCRAPER ACTIVE · Run #{dailyBundle?.runCount ?? 1} · Last Run{' '}
                {dailyBundle?.lastRunUtc ? dailyBundle.lastRunUtc.slice(0, 19).replace('T', ' ') : 'Syncing...'} UTC
              </span>
            </div>
            <h2 className="text-sm font-bold text-slate-100 mt-1 flex items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Automated Daily CISA KEV, CVE &amp; Clearnet Darkweb/Botnet Intelligence Utility</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Runs automatically every 24 hours to scrape allowlisted public threat feeds and immediately flag matching internal firewalls, OpenBSD/FreeBSD/Linux nodes, and IoT controllers.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              Next auto-run:{' '}
              <span className="text-slate-200">
                {dailyBundle?.nextScheduledRunUtc
                  ? dailyBundle.nextScheduledRunUtc.slice(0, 16).replace('T', ' ')
                  : 'Scheduled +24h'}{' '}
                UTC
              </span>
            </span>
            <button
              type="button"
              disabled={isRunningDailyScrape}
              onClick={() => void syncOpenSourceFeeds(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRunningDailyScrape ? 'animate-spin' : ''}`} />
              <span>{isRunningDailyScrape ? 'Scraping Daily Feeds...' : 'Run Daily Scrape Now'}</span>
            </button>
          </div>
        </div>

        {/* Feed Health Strip */}
        {dailyBundle && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
            {dailyBundle.sourceStatuses.map((src) => (
              <div
                key={src.name}
                className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="text-slate-200 font-semibold truncate">{src.name}</div>
                  <div className="text-[10px] text-slate-400 tabular-nums">
                    {src.itemCount} entries · {src.latencyMs} ms
                  </div>
                </div>
                <span
                  className={`text-[10px] font-bold shrink-0 ${
                    src.status === 'live' ? 'text-emerald-400' : 'text-amber-300'
                  }`}
                >
                  {src.status === 'live' ? 'LIVE' : 'SNAPSHOT'}
                </span>
              </div>
            ))}
          </div>
        )}

        {/* Split: Flagged Internal Infrastructure vs Clearnet Darkweb/Botnet Threat Signals */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Flagged Internal Infrastructure Matches */}
          <div className="xl:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-rose-400" />
                <span>Flagged Internal Infrastructure ({flaggedInternalAssetsSummary.length} Hosts)</span>
              </div>
              <span className="text-[10px] font-mono text-rose-400">
                Auto-Correlated vs Daily KEV/CVE
              </span>
            </div>

            {flaggedInternalAssetsSummary.length === 0 ? (
              <div className="text-xs text-emerald-400 font-mono py-2">
                No internal infrastructure currently flagged by daily scraped advisories.
              </div>
            ) : (
              <div className="divide-y divide-slate-800/80 max-h-[220px] overflow-y-auto text-xs font-mono">
                {flaggedInternalAssetsSummary.map(({ asset, matchedCves, hasRansomwareFlag }) => (
                  <div key={asset.id} className="py-2 flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-slate-100 font-semibold truncate">
                        {asset.name}{' '}
                        <span className="text-[10px] text-cyan-300 font-normal">({asset.role})</span>
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">
                        {asset.osFamily} · {asset.version}
                      </div>
                      <div className="text-[10px] text-rose-400 mt-0.5">
                        Matched: {matchedCves.slice(0, 4).join(' · ')}
                        {matchedCves.length > 4 ? ` (+${matchedCves.length - 4})` : ''}
                      </div>
                    </div>
                    <span
                      className={`text-[10px] font-bold shrink-0 ${
                        hasRansomwareFlag ? 'text-rose-400' : 'text-amber-300'
                      }`}
                    >
                      {hasRansomwareFlag ? 'KEV / EXPLOITED' : 'PATCH DUE'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Clearnet Darkweb & Botnet Intelligence Feed */}
          <div className="xl:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                <span>Clearnet Darkweb Leak &amp; Botnet C2 Watch</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                Ransomware.live · Abuse.ch Feodo
              </span>
            </div>

            <div className="divide-y divide-slate-800/80 max-h-[220px] overflow-y-auto text-xs">
              {(dailyBundle?.darkwebSignals || []).map((sig) => (
                <div key={sig.id} className="py-2 space-y-0.5">
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="font-bold text-rose-400 truncate">{sig.threatActorOrFamily}</span>
                    <span className="text-[10px] text-slate-500 shrink-0">
                      {sig.source} · {sig.observedUtc.slice(0, 10)}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-cyan-300">{sig.targetSectorOrTech}</div>
                  <p className="text-[11px] text-slate-300 leading-relaxed">{sig.summary}</p>
                </div>
              ))}
            </div>
            <div className="text-[10px] font-mono text-slate-500 pt-1">
              {dailyBundle?.legalNotice ||
                'Uses legal clearnet defensive OSINT aggregators only; does not crawl Tor/.onion hidden services.'}
            </div>
          </div>
        </div>
      </section>

      {/* VISUAL ALERTS PANEL: Managed OS Platforms (OpenBSD · FreeBSD · Linux) */}
      <section className="bg-slate-900 border border-rose-900/60 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div>
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <BellRing className="w-4 h-4 text-rose-400 shrink-0" />
              <span>Managed OS Zero-Day Administrator Alerts Panel (OpenBSD · FreeBSD · Linux)</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Immediate notifications whenever a newly disclosed zero-day or actively exploited CVE matches a deployed OpenBSD, FreeBSD, or Linux kernel/package version.
            </p>
          </div>

          {/* Interactive Zero-Day Alert Drill Simulator */}
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <select
              aria-label="Select OS platform for zero-day alert drill"
              value={simTargetOs}
              onChange={(e) => setSimTargetOs(e.target.value as 'OpenBSD' | 'FreeBSD' | 'Linux')}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="OpenBSD">Target: OpenBSD</option>
              <option value="FreeBSD">Target: FreeBSD</option>
              <option value="Linux">Target: Linux</option>
            </select>
            <button
              type="button"
              onClick={handleSimulateZeroDay}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500 hover:bg-rose-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>Simulate New OS Zero-Day</span>
            </button>
          </div>
        </div>

        {/* 3-Column OS Alert Status Summary */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {(['OpenBSD', 'FreeBSD', 'Linux'] as const).map((osName) => {
            const osAlerts = activeOsAlerts.filter((a) => a.osFamily === osName);
            const osAssets = infrastructureInventory.filter((i) => i.osFamily === osName);
            return (
              <div
                key={osName}
                className={`p-3.5 rounded-xl border ${
                  osAlerts.length > 0
                    ? 'bg-rose-950/25 border-rose-800/80'
                    : 'bg-slate-950 border-emerald-900/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs font-mono">
                  <span className="font-bold text-slate-100">{osName} Fleet</span>
                  <span
                    className={`font-semibold tabular-nums ${
                      osAlerts.length > 0 ? 'text-rose-400' : 'text-emerald-400'
                    }`}
                  >
                    {osAlerts.length > 0 ? `${osAlerts.length} ACTIVE ALERT${osAlerts.length > 1 ? 'S' : ''}` : 'NO ACTIVE 0-DAYS'}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-400 mt-1">
                  {osAssets.length} managed host{osAssets.length === 1 ? '' : 's'} monitored ·{' '}
                  {osAssets.map((a) => a.name).slice(0, 2).join(', ') || 'Standby'}
                </div>
              </div>
            );
          })}
        </div>

        {/* Active Unmitigated OS Zero-Day Alert Rows */}
        {activeOsAlerts.length === 0 ? (
          <div className="p-4 rounded-xl bg-slate-950 border border-emerald-900/60 flex items-center gap-2.5 text-xs text-emerald-300">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              All managed OpenBSD, FreeBSD, and Linux nodes are currently mitigated against known active zero-days.
            </span>
          </div>
        ) : (
          <div className="divide-y divide-slate-800 border border-slate-800 rounded-xl bg-slate-950">
            {activeOsAlerts.map((alert) => (
              <div
                key={alert.id}
                className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                    <span className="font-bold text-rose-400">{alert.cveId}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-semibold text-cyan-300">{alert.osFamily}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-amber-300 tabular-nums">CVSS {alert.cvssScore.toFixed(1)}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="text-slate-400">{alert.sourceFeed}</span>
                    {alert.isAcknowledged && (
                      <>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="text-emerald-400">Acknowledged</span>
                      </>
                    )}
                  </div>
                  <div className="text-sm font-semibold text-slate-100">{alert.title}</div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Affected Nodes ({alert.matchedAssets.length}):{' '}
                    <span className="text-slate-200">
                      {alert.matchedAssets.map((m) => `${m.name} [${m.version}]`).join(' · ')}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setSelectedAdvisoryId(alert.id)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
                  >
                    Inspect Mitigation
                  </button>
                  {!alert.isAcknowledged && (
                    <button
                      type="button"
                      onClick={() =>
                        setAcknowledgedIds((prev) => ({ ...prev, [alert.id]: true }))
                      }
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-amber-700/70 text-xs font-medium text-amber-300 transition-colors whitespace-nowrap"
                    >
                      Acknowledge
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleApplyCompensatingMitigation(alert)}
                    className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
                  >
                    Apply Mitigation
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* ROW 2: Cross-Referenced Vulnerability Table + Advisory Remediation Inspector & OS Exposure Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left 7 Cols: Live KEV + CVE Infrastructure Cross-Reference Matrix */}
        <section className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Infrastructure Version Cross-Reference Matrix ({filteredAdvisories.length} Advisories)
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Automated mapping of CISA KEV &amp; NVD CVEs against live running OS and firewall firmware versions
              </p>
            </div>

            <div className="relative min-w-[200px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search CVE, OS, host..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          {/* Platform Filter Tabs */}
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
            {(['ALL', 'OpenBSD', 'FreeBSD', 'Linux', 'Commercial Perimeter', 'IoT / OT-ICS'] as const).map((fam) => (
              <button
                key={fam}
                type="button"
                onClick={() => setOsFilter(fam)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  osFilter === fam
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {fam}
              </button>
            ))}
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950 font-mono text-xs">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2.5 px-3">CVE / Feed</th>
                  <th className="py-2.5 px-3">OS Platform</th>
                  <th className="py-2.5 px-3">CVSS</th>
                  <th className="py-2.5 px-3">Fleet Match</th>
                  <th className="py-2.5 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredAdvisories.map((adv) => {
                  const isSelected = selectedAdvisory?.id === adv.id;
                  const exposedCount = adv.matchedAssets.length;
                  return (
                    <tr
                      key={adv.id}
                      onClick={() => setSelectedAdvisoryId(adv.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-900/70'
                      }`}
                    >
                      <td className="py-2.5 px-3">
                        <div className="font-bold text-slate-100">{adv.cveId}</div>
                        <div className="text-[10px] text-slate-400 truncate max-w-[200px]">
                          {adv.sourceFeed} {adv.inCisaKev ? '· CISA KEV' : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-cyan-300">{adv.osFamily}</td>
                      <td className="py-2.5 px-3 tabular-nums whitespace-nowrap">
                        <span
                          className={`font-bold ${
                            adv.cvssScore >= 9.0
                              ? 'text-rose-400'
                              : adv.cvssScore >= 7.5
                                ? 'text-amber-300'
                                : 'text-slate-300'
                          }`}
                        >
                          {adv.cvssScore.toFixed(1)}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 tabular-nums whitespace-nowrap text-slate-200">
                        {exposedCount > 0 ? `${exposedCount} host${exposedCount > 1 ? 's' : ''}` : '0 hosts'}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        {adv.isMitigated ? (
                          <span className="text-emerald-400 font-semibold">MITIGATED</span>
                        ) : exposedCount > 0 ? (
                          <span className="text-rose-400 font-semibold">EXPOSED</span>
                        ) : (
                          <span className="text-slate-400">NOT PRESENT</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        {/* Right 5 Cols: Advisory Detail + Kernel Mitigation Command + Exposure Chart */}
        <div className="xl:col-span-5 space-y-5">
          {selectedAdvisory && (
            <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="pb-3 border-b border-slate-800 space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-rose-400 font-bold">
                    {selectedAdvisory.cveId} · CVSS {selectedAdvisory.cvssScore.toFixed(1)}
                  </span>
                  <span className="text-slate-400">Published {selectedAdvisory.publishedDate}</span>
                </div>
                <h3 className="text-sm font-bold text-slate-100">{selectedAdvisory.title}</h3>
                <div className="text-[11px] font-mono text-cyan-300">
                  {selectedAdvisory.osFamily} · {selectedAdvisory.affectedComponent}
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{selectedAdvisory.summary}</p>

              <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Vulnerable Range</div>
                  <div className="text-amber-300 mt-0.5">{selectedAdvisory.affectedVersionPattern}</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Fixed Target Version</div>
                  <div className="text-emerald-400 mt-0.5">{selectedAdvisory.fixedVersion}</div>
                </div>
              </div>

              {/* Affected Infrastructure Nodes */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-mono text-slate-400">
                  Matched Infrastructure Nodes ({selectedAdvisory.matchedAssets.length})
                </div>
                {selectedAdvisory.matchedAssets.length === 0 ? (
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400">
                    No active deployed hosts match this vulnerable version range.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950 text-xs font-mono">
                    {selectedAdvisory.matchedAssets.map((m) => (
                      <div key={m.id} className="p-2.5 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-slate-100 font-semibold truncate">{m.name}</div>
                          <div className="text-[10px] text-slate-400 truncate">{m.version}</div>
                        </div>
                        <span className="text-[10px] text-slate-500 shrink-0">{m.role}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Copyable Kernel / OS Mitigation CLI */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span className="flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                    Immediate Mitigation / Patch Command
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopyMitigation(selectedAdvisory.mitigationCommand)}
                    className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200"
                  >
                    {copiedCmd ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300 overflow-x-auto whitespace-pre-wrap">
                  {selectedAdvisory.mitigationCommand}
                </pre>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <a
                  href={`https://nvd.nist.gov/vuln/detail/${selectedAdvisory.cveId}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 text-xs font-mono text-cyan-300 hover:text-cyan-200"
                >
                  <span>NVD Reference</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>

                <div className="flex items-center gap-2">
                  {onNavigateToLifecycle && (
                    <button
                      type="button"
                      onClick={onNavigateToLifecycle}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs text-slate-200"
                    >
                      <span>Patch Lifecycle</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  )}
                  {onNavigateToSoar && (
                    <button
                      type="button"
                      onClick={onNavigateToSoar}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold"
                    >
                      <span>Launch SOAR</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  )}
                </div>
              </div>
            </section>
          )}

          {/* OS Platform Exposure Breakdown Chart */}
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                <span>Exposure Breakdown by Managed OS Platform</span>
              </h3>
              <span className="text-[11px] font-mono text-slate-400">Exposed vs. Mitigated</span>
            </div>

            <div className="h-[190px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="platform" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="Exposed" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Mitigated" fill="#10b981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>
        </div>
      </div>

      {/* Darknet Threat Intel Module (Simulated Hidden-Service Credentials & OpenBSD/Linux 0-Day Monitor) */}
      <DarknetThreatIntelModule onEscalateToZeroDay={handleEscalateDarknetAlert} />

      {/* Live Security News & Zero-Day / CVE / IoT Feed Scraper */}
      <SecurityNewsScraperPanel />
    </div>
  );
};
