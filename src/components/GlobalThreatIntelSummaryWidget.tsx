import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  Globe,
  ShieldAlert,
  RefreshCw,
  ArrowRight,
  Server,
  Cpu,
  CheckCircle2,
  AlertTriangle,
  Zap,
  ChevronDown,
  ChevronUp,
  Layers,
  Lock,
  Activity,
  Radio,
} from 'lucide-react';
import { FirewallNode, EdrSensor, TelemetryEvent } from '../types/security';
import { INITIAL_IOCS } from './ThreatIntelFeed';
import { useI18n } from '../i18n/translations';
import {
  buildTriTeamBriefFromCve,
  useTriTeamThreatSync,
} from '../utils/triTeamThreatSync';
import { resolveFrameworkCrosswalk } from '../data/mitreNistEbiosCatalog';

interface GlobalThreatIntelSummaryWidgetProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  onViewFirewall: (fwId: string) => void;
  onViewEdr: (edrId: string) => void;
  onNavigateTab: (tab: string) => void;
  onExecuteSoarRemediation?: () => void;
  isSoarExecuting?: boolean;
}

interface RawCveItem {
  cveId: string;
  cvssScore: number;
  severity: string;
  vendor: string;
  product: string;
  publishedDate: string;
  inCisaKev: boolean;
  summary: string;
  recommendedAction: string;
}

interface RawKevItem {
  cveID?: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
}

interface MatchedInfraAsset {
  id: string;
  label: string;
  detail: string;
  kind: 'firewall' | 'edr';
}

interface EnrichedEmergingCve {
  cveId: string;
  cvssScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  vendor: string;
  product: string;
  inCisaKev: boolean;
  publishedDate: string;
  summary: string;
  recommendedAction: string;
  threatActor: string;
  feedSource: string;
  mitreTactic: string;
  iocMatchCount: number;
  liveStreamHits: number;
  matchedAssets: MatchedInfraAsset[];
  gpuImpactNote: string;
  priorityScore: number;
}

interface GpuSecurityUseCase {
  id: string;
  title: string;
  shortLabel: string;
  hardwareProfile: string;
  speedupMetric: string;
  latencyMetric: string;
  enclaveScope: string;
  description: string;
  activeWorkloadBenefit: string;
  targetTab: string;
  targetTabLabel: string;
}

// Baseline CVE metadata derived from ThreatIntelFeed IOCs so the widget renders instantaneously before/if live feeds refresh
const FALLBACK_FEED_CVES: RawCveItem[] = [
  {
    cveId: 'CVE-2024-3400',
    cvssScore: 10.0,
    severity: 'CRITICAL',
    vendor: 'Palo Alto Networks',
    product: 'PAN-OS GlobalProtect',
    publishedDate: '2024-04-12',
    inCisaKev: true,
    summary:
      'Unauthenticated OS command injection in PAN-OS GlobalProtect gateway telemetry enabling root execution on perimeter firewalls.',
    recommendedAction:
      'Apply PAN-OS hotfix immediately, enable Threat Prevention ID 95187, and isolate GlobalProtect management planes.',
  },
  {
    cveId: 'CVE-2024-21762',
    cvssScore: 9.8,
    severity: 'CRITICAL',
    vendor: 'Fortinet',
    product: 'FortiOS SSL VPN',
    publishedDate: '2024-02-09',
    inCisaKev: true,
    summary:
      'Out-of-bounds write in FortiOS SSL VPN daemon allowing pre-auth remote code execution via crafted HTTP requests.',
    recommendedAction:
      'Upgrade FortiOS to patched train or disable SSL VPN listener in favor of IPsec IKEv2 + ZTNA enforcement.',
  },
  {
    cveId: 'CVE-2024-1086',
    cvssScore: 7.8,
    severity: 'HIGH',
    vendor: 'Linux Kernel',
    product: 'netfilter nf_tables',
    publishedDate: '2024-01-31',
    inCisaKev: true,
    summary:
      'Use-after-free in Linux kernel nf_tables subsystem enabling local privilege escalation and container escape on worker nodes.',
    recommendedAction:
      'Patch Linux kernel >= 6.8.2, enforce eBPF LSM unprivileged userns restrictions, and audit Kubernetes GPU worker pods.',
  },
  {
    cveId: 'CVE-2024-21626',
    cvssScore: 8.6,
    severity: 'HIGH',
    vendor: 'OpenContainers',
    product: 'runc Container Runtime',
    publishedDate: '2024-01-31',
    inCisaKev: false,
    summary:
      'File descriptor leak in runc allowing malicious container workloads to break out onto host Linux filesystem.',
    recommendedAction:
      'Upgrade runc >= 1.1.12 across all Kubernetes & NVIDIA Container Toolkit GPU clusters and enforce Seccomp + AppArmor.',
  },
  {
    cveId: 'CVE-2024-20353',
    cvssScore: 8.6,
    severity: 'HIGH',
    vendor: 'Cisco',
    product: 'ASA / Firepower Threat Defense',
    publishedDate: '2024-04-24',
    inCisaKev: true,
    summary:
      'Web services denial-of-service and persistent implant vector exploited in ArcaneDoor espionage campaigns against edge firewalls.',
    recommendedAction:
      'Apply Cisco FTD/ASA security release, audit ROMMON integrity, and mirror perimeter flows to passive SPAN DPI.',
  },
];

const GPU_SECURITY_USE_CASES: GpuSecurityUseCase[] = [
  {
    id: 'gpu-dpi-fft',
    title: 'Line-Rate Encrypted Flow DPI & C2 Beaconing FFT',
    shortLabel: 'Encrypted DPI & FFT',
    hardwareProfile: 'NVIDIA BlueField-3 DPU + L40S TensorRT',
    speedupMetric: '11.4x vs x86 CPU',
    latencyMetric: '0.18 ms / flow batch',
    enclaveScope: 'Perimeter NGFW & 100G Dark Fiber Taps',
    description:
      'Offloads TLS 1.3 JA4 fingerprinting, packet inter-arrival FFT beacon detection, and encrypted payload entropy scoring directly onto GPU/DPU pipelines.',
    activeWorkloadBenefit:
      'Eliminates telemetry packet drops during 60-second DDoS or lateral-scan bursts while keeping edge firewall CPU utilization below 35%.',
    targetTab: 'firewalls',
    targetTabLabel: 'Inspect Firewall Fleet',
  },
  {
    id: 'gpu-cugraph-hunt',
    title: 'Graph Neural Network Lateral Movement Hunting',
    shortLabel: 'cuGraph Kill-Chain',
    hardwareProfile: 'NVIDIA H100 SXM + RAPIDS cuGraph',
    speedupMetric: '42x Graph Traversal',
    latencyMetric: '310 ms full-fleet pass',
    enclaveScope: 'Multi-OS EDR/eBPF & East-West Micro-Segments',
    description:
      'Builds real-time bipartite graphs of syscalls, Kerberos/SSH sessions, and firewall flows to score multi-hop privilege escalation paths before exfiltration.',
    activeWorkloadBenefit:
      'Detects Volt Typhoon living-off-the-land pivoting across BSD routers and Linux Kubernetes workers in sub-second cycles.',
    targetTab: 'predictive',
    targetTabLabel: 'Open Predictive AI',
  },
  {
    id: 'gpu-pqc-forensic',
    title: 'Post-Quantum Crypto & Forensic SHA-256 Offload',
    shortLabel: 'PQC & Forensic Seal',
    hardwareProfile: 'NVIDIA L40S CUDA + QKD Key Daemon',
    speedupMetric: '18x Lattice Throughput',
    latencyMetric: '42k ML-DSA-65 sigs/s',
    enclaveScope: 'SecNumCloud Backbone & Chain of Custody',
    description:
      'Accelerates NIST FIPS 203/204 (ML-KEM-768 / ML-DSA-65) hybrid handshakes and parallel Merkle-tree SHA-256 hashing of multi-gigabyte PCAP/RAM forensic dumps.',
    activeWorkloadBenefit:
      'Maintains zero-latency key rotation alongside ID Quantique/Toshiba QKD links and signs court-admissible forensic evidence bundles in real time.',
    targetTab: 'chain_of_custody',
    targetTabLabel: 'Open Forensic Custody',
  },
  {
    id: 'gpu-sovereign-soar',
    title: 'Sovereign Air-Gapped AI SOAR & NIS2 Co-Pilot',
    shortLabel: 'Sovereign AI SOAR',
    hardwareProfile: 'On-Prem 2x H100 NVL (SecNumCloud Enclave)',
    speedupMetric: '0 Bytes Cloud Egress',
    latencyMetric: '140 tok/s local synthesis',
    enclaveScope: 'Classified LPM / NIS2 Defense Networks',
    description:
      'Hosts quantized security LLMs strictly inside sovereign datacenter enclaves to generate firewall PF/nftables rollback rules and ANSSI incident notifications.',
    activeWorkloadBenefit:
      'Guarantees full legal sovereignty over sensitive telemetry, CISA KEV remediation diffs, and dark-web intelligence with air-gapped inference.',
    targetTab: 'soar',
    targetTabLabel: 'Open SOAR Engine',
  },
  {
    id: 'gpu-mig-sandbox',
    title: 'Confidential MIG GPU Sandbox & CUDA Enclave Guard',
    shortLabel: 'MIG Sandbox & CUDA Guard',
    hardwareProfile: 'H100 Confidential Computing + 7x MIG Slices',
    speedupMetric: 'Hardware Memory Enc.',
    latencyMetric: 'Zero Cross-Tenant Leak',
    enclaveScope: 'AI Training/Inference K8s & Malware Detonation',
    description:
      'Hardware-isolates untrusted zero-day payload detonation and multi-tenant LLM inference workloads using encrypted PCIe/HBM memory and eBPF LSM syscall confinement.',
    activeWorkloadBenefit:
      'Mitigates blast radius of Linux kernel nf_tables (CVE-2024-1086) and runc (CVE-2024-21626) container escapes targeting GPU host clusters.',
    targetTab: 'edr',
    targetTabLabel: 'Inspect EDR Sensors',
  },
];

function matchDeployedInfrastructure(
  cve: RawCveItem,
  firewalls: FirewallNode[],
  edrSensors: EdrSensor[]
): { assets: MatchedInfraAsset[]; gpuImpactNote: string } {
  const haystack = `${cve.cveId} ${cve.vendor} ${cve.product} ${cve.summary}`.toLowerCase();
  const assets: MatchedInfraAsset[] = [];

  for (const fw of firewalls) {
    const fwText = `${fw.name} ${fw.type} ${fw.osVersion} ${fw.location}`.toLowerCase();
    const isPaloMatch =
      (haystack.includes('palo alto') || haystack.includes('pan-os') || haystack.includes('globalprotect')) &&
      (fw.type === 'palo_alto' || fwText.includes('pan-os') || fwText.includes('palo'));
    const isFortiMatch =
      (haystack.includes('fortinet') || haystack.includes('fortios') || haystack.includes('fortigate')) &&
      (fw.type === 'fortinet' || fwText.includes('forti'));
    const isCiscoMatch =
      (haystack.includes('cisco') || haystack.includes('firepower') || haystack.includes('asa')) &&
      (fw.type === 'cisco_firepower' || fwText.includes('cisco'));
    const isLinuxFwMatch =
      (haystack.includes('linux') || haystack.includes('nf_tables') || haystack.includes('runc') || haystack.includes('openssh')) &&
      (fw.type === 'linux_nftables' || fw.type === 'cilium_tetragon' || fwText.includes('linux'));
    const isBsdMatch =
      (haystack.includes('openbsd') || haystack.includes('freebsd') || haystack.includes('openssh')) &&
      (fw.type === 'openbsd_pf' || fw.type === 'freebsd_ipfw' || fw.type === 'opnsense');

    if (isPaloMatch || isFortiMatch || isCiscoMatch || isLinuxFwMatch || isBsdMatch) {
      assets.push({
        id: fw.id,
        label: fw.name,
        detail: `${fw.osVersion} · ${fw.location}`,
        kind: 'firewall',
      });
    }
  }

  for (const edr of edrSensors) {
    const edrText = `${edr.hostname} ${edr.os} ${edr.kernelEngine}`.toLowerCase();
    const isLinuxEdrMatch =
      (haystack.includes('linux') || haystack.includes('nf_tables') || haystack.includes('runc') || haystack.includes('openssh') || haystack.includes('nvidia')) &&
      edrText.includes('linux');
    const isBsdEdrMatch =
      (haystack.includes('openbsd') || haystack.includes('freebsd') || haystack.includes('openssh')) &&
      (edrText.includes('openbsd') || edrText.includes('freebsd'));
    const isWinEdrMatch =
      (haystack.includes('windows') || haystack.includes('microsoft') || haystack.includes('active directory')) &&
      edrText.includes('windows');

    if (isLinuxEdrMatch || isBsdEdrMatch || isWinEdrMatch) {
      assets.push({
        id: edr.id,
        label: edr.hostname,
        detail: `${edr.os} · ${edr.kernelEngine}`,
        kind: 'edr',
      });
    }
  }

  // Contextual GPU / AI Enclave exposure analysis
  let gpuImpactNote =
    'Perimeter transit risk to sovereign GPU inference VLANs — GPU TensorRT DPI & eBPF flow guards monitoring east-west ingress.';
  if (haystack.includes('nf_tables') || haystack.includes('runc') || haystack.includes('linux')) {
    gpuImpactNote =
      'Direct risk to Linux GPU Kubernetes worker hosts (CUDA / NVIDIA Container Toolkit) — enforce MIG isolation & eBPF LSM confinement.';
  } else if (haystack.includes('palo alto') || haystack.includes('pan-os')) {
    gpuImpactNote =
      'Perimeter gateway protecting DMZ & AI inference ingress — offload encrypted TLS inspection to BlueField-3 DPU while hotfixing.';
  } else if (haystack.includes('fortinet') || haystack.includes('fortios')) {
    gpuImpactNote =
      'Remote VPN ingress path toward core SOC & GPU analytics enclave — enforce ZTNA token verification & cuGraph session anomaly scoring.';
  } else if (haystack.includes('cisco')) {
    gpuImpactNote =
      'Core WAN edge exposure — mirror perimeter flows to passive GPU SPAN DPI pipeline to catch pre-auth implants.';
  }

  return { assets, gpuImpactNote };
}

export const GlobalThreatIntelSummaryWidget: React.FC<GlobalThreatIntelSummaryWidgetProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  onViewFirewall,
  onViewEdr,
  onNavigateTab,
  onExecuteSoarRemediation,
  isSoarExecuting = false,
}) => {
  const { t, lang } = useI18n();
  const [liveCves, setLiveCves] = useState<RawCveItem[]>(FALLBACK_FEED_CVES);
  const [feedSourceMode, setFeedSourceMode] = useState<string>('ThreatIntelFeed + CISA KEV');
  const [lastSynced, setLastSynced] = useState<string>('Synced');
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [expandedCveId, setExpandedCveId] = useState<string | null>(null);
  const [stagedMitigations, setStagedMitigations] = useState<Record<string, boolean>>({});
  const [activeGpuUseCaseId, setActiveGpuUseCaseId] = useState<string>(GPU_SECURITY_USE_CASES[0].id);
  const { briefs: triTeamBriefs, syncBrief: syncCveToTriTeams } = useTriTeamThreatSync();

  const fetchLatestCves = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [cveRes, kevRes] = await Promise.all([
        fetch('/api/live-security/cves'),
        fetch('/api/live-security/kev'),
      ]);

      const mergedById = new Map<string, RawCveItem>();
      // Seed fallback baseline first so known ThreatIntelFeed CVEs always have complete metadata
      FALLBACK_FEED_CVES.forEach((c) => mergedById.set(c.cveId.toUpperCase(), c));

      let modeLabel = 'ThreatIntelFeed Cache';

      if (cveRes.ok) {
        const cvePayload = await cveRes.json();
        if (Array.isArray(cvePayload?.items) && cvePayload.items.length > 0) {
          cvePayload.items.forEach((item: RawCveItem) => {
            if (!item?.cveId) return;
            mergedById.set(item.cveId.toUpperCase(), {
              cveId: item.cveId.toUpperCase(),
              cvssScore: Number(item.cvssScore) || 8.0,
              severity: String(item.severity || 'HIGH').toUpperCase(),
              vendor: item.vendor || 'Multi-Vendor',
              product: item.product || 'Infrastructure Component',
              publishedDate: item.publishedDate || new Date().toISOString().slice(0, 10),
              inCisaKev: Boolean(item.inCisaKev),
              summary: item.summary || 'Emerging vulnerability detected across global security feeds.',
              recommendedAction:
                item.recommendedAction || 'Apply vendor security advisory and enforce virtual patching.',
            });
          });
          modeLabel = cvePayload.sourceMode === 'live' ? 'Live NVD/KEV + ThreatIntelFeed' : 'ThreatIntelFeed + KEV Sync';
        }
      }

      if (kevRes.ok) {
        const kevPayload = await kevRes.json();
        if (Array.isArray(kevPayload?.vulnerabilities)) {
          kevPayload.vulnerabilities.slice(0, 12).forEach((v: RawKevItem) => {
            if (!v?.cveID) return;
            const id = v.cveID.toUpperCase();
            const existing = mergedById.get(id);
            if (existing) {
              mergedById.set(id, { ...existing, inCisaKev: true });
            } else {
              mergedById.set(id, {
                cveId: id,
                cvssScore: 9.1,
                severity: 'CRITICAL',
                vendor: v.vendorProject || 'Enterprise Vendor',
                product: v.product || v.vulnerabilityName || 'Network Appliance',
                publishedDate: v.dateAdded || new Date().toISOString().slice(0, 10),
                inCisaKev: true,
                summary: v.shortDescription || v.vulnerabilityName || 'Actively exploited CISA KEV vulnerability.',
                recommendedAction:
                  v.requiredAction || 'Apply mitigations per vendor instructions immediately.',
              });
            }
          });
        }
      }

      setLiveCves(Array.from(mergedById.values()));
      setFeedSourceMode(modeLabel);
      setLastSynced(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      );
    } catch {
      setFeedSourceMode('ThreatIntelFeed Local Feed');
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchLatestCves();
  }, [fetchLatestCves]);

  // Dynamically correlate ThreatIntelFeed IOCs + live CVEs against currently deployed firewalls & EDR sensors
  const top3EmergingCves = useMemo<EnrichedEmergingCve[]>(() => {
    const iocIps = new Set(INITIAL_IOCS.filter((i) => i.type === 'IPv4').map((i) => i.indicatorValue));
    const activeStreamHitsByCve = new Map<string, number>();

    INITIAL_IOCS.forEach((ioc) => {
      const hits = telemetryEvents.filter(
        (evt) => evt.srcIp === ioc.indicatorValue || evt.dstIp === ioc.indicatorValue
      ).length;
      if (hits > 0 && iocIps.has(ioc.indicatorValue)) {
        ioc.cveReferences.forEach((ref) => {
          const key = ref.toUpperCase();
          activeStreamHitsByCve.set(key, (activeStreamHitsByCve.get(key) || 0) + hits);
        });
      }
    });

    const enriched: EnrichedEmergingCve[] = liveCves.map((cve) => {
      const cveKey = cve.cveId.toUpperCase();
      const matchingIocs = INITIAL_IOCS.filter((ioc) =>
        ioc.cveReferences.some((ref) => ref.toUpperCase() === cveKey)
      );
      const primaryIoc = matchingIocs[0];
      const { assets, gpuImpactNote } = matchDeployedInfrastructure(cve, firewalls, edrSensors);
      const liveStreamHits = activeStreamHitsByCve.get(cveKey) || 0;

      const severityNormalized: 'CRITICAL' | 'HIGH' | 'MEDIUM' =
        cve.cvssScore >= 9.0 || cve.severity === 'CRITICAL'
          ? 'CRITICAL'
          : cve.cvssScore >= 7.0 || cve.severity === 'HIGH'
          ? 'HIGH'
          : 'MEDIUM';

      // Prioritize CVEs that directly affect currently deployed infrastructure, are in CISA KEV, and tie to ThreatIntelFeed IoCs
      const priorityScore =
        (assets.length > 0 ? 45 + Math.min(assets.length, 4) * 5 : 0) +
        (cve.inCisaKev ? 22 : 0) +
        (matchingIocs.length > 0 ? 18 : 0) +
        liveStreamHits * 4 +
        cve.cvssScore * 3.2;

      return {
        cveId: cveKey,
        cvssScore: cve.cvssScore,
        severity: severityNormalized,
        vendor: cve.vendor,
        product: cve.product,
        inCisaKev: cve.inCisaKev,
        publishedDate: cve.publishedDate,
        summary: cve.summary,
        recommendedAction: cve.recommendedAction,
        threatActor: primaryIoc?.threatActor || (cve.inCisaKev ? 'Active Wild Exploitation' : 'Emerging PoC Watch'),
        feedSource: primaryIoc?.feedSource || (cve.inCisaKev ? 'CISA KEV' : 'NVD / ThreatIntelFeed'),
        mitreTactic: primaryIoc?.mitreTactic || 'Exploit Public-Facing Application (T1190)',
        iocMatchCount: matchingIocs.length,
        liveStreamHits,
        matchedAssets: assets,
        gpuImpactNote,
        priorityScore,
      };
    });

    return enriched.sort((a, b) => b.priorityScore - a.priorityScore).slice(0, 3);
  }, [liveCves, firewalls, edrSensors, telemetryEvents]);

  const totalImpactedAssets = useMemo(() => {
    const uniqueIds = new Set<string>();
    top3EmergingCves.forEach((cve) => cve.matchedAssets.forEach((a) => uniqueIds.add(a.id)));
    return uniqueIds.size;
  }, [top3EmergingCves]);

  const activeGpuUseCase =
    GPU_SECURITY_USE_CASES.find((uc) => uc.id === activeGpuUseCaseId) || GPU_SECURITY_USE_CASES[0];

  const handleToggleStageMitigation = (cveId: string) => {
    setStagedMitigations((prev) => ({
      ...prev,
      [cveId]: !prev[cveId],
    }));
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header Row */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Globe className="w-3.5 h-3.5" />
              {t.globalThreatIntel.kicker}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">{feedSourceMode}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {totalImpactedAssets} deployed fleet asset{totalImpactedAssets === 1 ? '' : 's'} exposed
            </span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            {t.globalThreatIntel.heading}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <span className="text-[11px] font-mono tabular-nums text-slate-500 hidden sm:inline">
            Updated {lastSynced}
          </span>
          <button
            type="button"
            onClick={fetchLatestCves}
            disabled={isRefreshing}
            className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            {isRefreshing ? t.globalThreatIntel.syncing : t.globalThreatIntel.syncFeed}
          </button>
          <button
            type="button"
            onClick={() => onNavigateTab('threat_intel')}
            className="px-3 py-1.5 text-xs font-semibold bg-cyan-950/60 hover:bg-cyan-900/60 text-cyan-300 border border-cyan-800/70 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap"
          >
            <span>{t.globalThreatIntel.openFeed}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Top 3 Emerging CVEs Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {top3EmergingCves.map((cve, idx) => {
          const isExpanded = expandedCveId === cve.cveId;
          const isStaged = Boolean(stagedMitigations[cve.cveId]);
          const syncedBrief = triTeamBriefs.find((b) => b.id === `CVE-SYNC-${cve.cveId}`);
          const severityColor =
            cve.severity === 'CRITICAL'
              ? 'text-red-400'
              : cve.severity === 'HIGH'
              ? 'text-amber-400'
              : 'text-cyan-400';

          const toggleExpand = () => setExpandedCveId(isExpanded ? null : cve.cveId);

          return (
            <div
              key={cve.cveId}
              role="button"
              tabIndex={0}
              aria-expanded={isExpanded}
              onClick={toggleExpand}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  toggleExpand();
                }
              }}
              className={`bg-slate-950/70 border rounded-xl p-4 flex flex-col justify-between gap-3.5 transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/70 ${
                isExpanded
                  ? 'border-cyan-700/80 ring-1 ring-cyan-500/30'
                  : 'border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="space-y-2.5">
                {/* Unboxed metadata kicker */}
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                  <div className="flex items-center gap-1.5 min-w-0 truncate">
                    <span className="text-slate-500">#{idx + 1}</span>
                    <span className="font-bold text-slate-100">{cve.cveId}</span>
                    <span className="text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span className={`font-bold ${severityColor}`}>
                      CVSS {cve.cvssScore.toFixed(1)}
                    </span>
                    {cve.inCisaKev && (
                      <>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-red-400 font-semibold">CISA KEV</span>
                      </>
                    )}
                  </div>
                  <span className="text-[10px] text-slate-500 shrink-0">{cve.publishedDate}</span>
                </div>

                {/* Vendor/Product Title & Attribution */}
                <div>
                  <div className="text-sm font-semibold text-slate-100 leading-snug">
                    {cve.vendor} — {cve.product}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5 flex flex-wrap items-center gap-1.5">
                    <span className="text-amber-300/90 font-medium">{cve.threatActor}</span>
                    <span aria-hidden="true">·</span>
                    <span>{cve.feedSource}</span>
                    {cve.liveStreamHits > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-red-400 font-mono tabular-nums font-semibold">
                          {cve.liveStreamHits} stream hit{cve.liveStreamHits > 1 ? 's' : ''}
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {/* Concise Summary */}
                <p className={`text-xs text-slate-400 leading-relaxed ${isExpanded ? '' : 'line-clamp-3'}`}>
                  {cve.summary}
                </p>

                {/* Matched Deployed Infrastructure Section */}
                <div className="pt-2 border-t border-slate-800/80 space-y-2">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-300 flex items-center gap-1.5">
                      <Server className="w-3.5 h-3.5 text-cyan-400" />
                      {t.globalThreatIntel.fleetImpact}
                    </span>
                    <span
                      className={`font-mono tabular-nums font-semibold ${
                        cve.matchedAssets.length > 0 ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      {cve.matchedAssets.length > 0
                        ? `${cve.matchedAssets.length} node${cve.matchedAssets.length > 1 ? 's' : ''} matched`
                        : 'No direct match'}
                    </span>
                  </div>

                  {cve.matchedAssets.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {cve.matchedAssets.slice(0, 4).map((asset) => (
                        <button
                          key={asset.id}
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            if (asset.kind === 'firewall') {
                              onViewFirewall(asset.id);
                            } else {
                              onViewEdr(asset.id);
                            }
                          }}
                          title={`Inspect ${asset.label} (${asset.detail})`}
                          className="px-2 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-[11px] font-mono text-cyan-300 hover:text-cyan-200 transition-colors flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              asset.kind === 'firewall' ? 'bg-amber-400' : 'bg-indigo-400'
                            }`}
                          />
                          <span>{asset.label}</span>
                        </button>
                      ))}
                      {cve.matchedAssets.length > 4 && (
                        <span className="text-[11px] font-mono text-slate-500 self-center">
                          +{cve.matchedAssets.length - 4} more
                        </span>
                      )}
                    </div>
                  ) : (
                    <div className="text-[11px] text-slate-500">
                      Monitored passively across perimeter DPI &amp; eBPF sensors.
                    </div>
                  )}

                  {/* GPU / Enclave Impact Line */}
                  <div className="text-[11px] text-slate-400 bg-slate-900/70 border border-slate-800/80 rounded-lg p-2 flex items-start gap-1.5 leading-snug">
                    <Cpu className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    <span>
                      <span className="text-emerald-300 font-medium">GPU / Enclave Impact: </span>
                      {cve.gpuImpactNote}
                    </span>
                  </div>
                </div>

                {/* Expandable Deeper Forensic Telemetry & Tri-Team Sync Guidance */}
                {isExpanded && (
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="p-2.5 rounded-lg bg-slate-900 border border-cyan-900/60 space-y-2 text-[11px]"
                  >
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="text-cyan-300 font-semibold">
                        MITRE: {cve.mitreTactic}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          syncCveToTriTeams(
                            buildTriTeamBriefFromCve({
                              cveId: cve.cveId,
                              vendor: cve.vendor,
                              product: cve.product,
                              severity: cve.severity,
                              threatActor: cve.threatActor,
                              feedSource: cve.feedSource,
                              mitreTactic: cve.mitreTactic,
                              summary: cve.summary,
                              recommendedAction: cve.recommendedAction,
                              publishedDate: cve.publishedDate,
                            })
                          )
                        }
                        className={`px-2 py-0.5 rounded border text-[10px] font-semibold inline-flex items-center gap-1 cursor-pointer transition-colors ${
                          syncedBrief
                            ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                            : 'bg-purple-950/70 hover:bg-purple-900/70 border-purple-700 text-purple-200'
                        }`}
                      >
                        <Radio className="w-3 h-3" />
                        <span>
                          {syncedBrief ? t.threatCard.teamsSyncedBtn : t.threatCard.syncTeamsBtn}
                        </span>
                      </button>
                    </div>
                    <div className="text-slate-300 leading-relaxed">
                      <span className="text-slate-400 font-semibold">Forensic Mitigation: </span>
                      {cve.recommendedAction}
                    </div>
                    {(() => {
                      const cw = resolveFrameworkCrosswalk(
                        cve.mitreTactic,
                        `${cve.vendor} ${cve.product}`,
                        'CVE',
                        lang === 'fr' ? 'fr' : 'en'
                      );
                      return (
                        <div className="pt-1.5 border-t border-slate-800 font-mono text-[10px] space-y-0.5">
                          <div className="text-sky-300">
                            NIST CSF 2.0: {cw.nistCsfFunction} ({cw.nistCsfCategory}) · SP 800-53: {cw.nist80053Controls.join(', ')}
                          </div>
                          <div className="text-amber-300">
                            EBIOS-RM: {cw.ebiosRmWorkshop} · MITRE {cw.mitreMatrix} ({cw.mitreTacticId})
                          </div>
                        </div>
                      );
                    })()}
                    {syncedBrief && (
                      <div className="font-mono text-[10px] text-purple-300 pt-1 border-t border-slate-800 flex flex-wrap gap-2">
                        <span>RED: {syncedBrief.redBrief.status}</span>
                        <span>·</span>
                        <span>BLUE: {syncedBrief.blueBrief.status}</span>
                        <span>·</span>
                        <span>PURPLE: {syncedBrief.purpleBrief.status}</span>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Card Action Footer */}
              <div
                onClick={(e) => e.stopPropagation()}
                className="flex items-center justify-between gap-2 pt-2.5 border-t border-slate-800/80"
              >
                <button
                  type="button"
                  onClick={toggleExpand}
                  className="text-[11px] font-medium text-slate-400 hover:text-slate-200 flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  {isExpanded ? (
                    <>
                      <span>{t.globalThreatIntel.hideRemediation}</span>
                      <ChevronUp className="w-3.5 h-3.5" />
                    </>
                  ) : (
                    <>
                      <span>{t.globalThreatIntel.remediationPlan}</span>
                      <ChevronDown className="w-3.5 h-3.5" />
                    </>
                  )}
                </button>

                <button
                  type="button"
                  onClick={() => handleToggleStageMitigation(cve.cveId)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors flex items-center gap-1.5 whitespace-nowrap border cursor-pointer ${
                    isStaged
                      ? 'bg-emerald-950/60 border-emerald-700/70 text-emerald-300'
                      : 'bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-200'
                  }`}
                >
                  {isStaged ? (
                    <>
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>{t.globalThreatIntel.virtualPatchStaged}</span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                      <span>{t.globalThreatIntel.stageVirtualPatch}</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {/* GPU-Accelerated Cyber Defense Use Cases Strip */}
      <div className="pt-4 border-t border-slate-800 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs">
            <Zap className="w-4 h-4 text-emerald-400 shrink-0" />
            <span className="font-bold text-slate-100">
              {t.globalThreatIntel.gpuUseCasesTitle}
            </span>
            <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
              ·
            </span>
            <span className="text-slate-400 hidden sm:inline">
              NVIDIA H100 / L40S &amp; BlueField-3 DPU Offload Matrix
            </span>
          </div>

          {onExecuteSoarRemediation && (
            <button
              type="button"
              onClick={onExecuteSoarRemediation}
              disabled={isSoarExecuting}
              className="text-[11px] font-mono text-amber-300 hover:text-amber-200 flex items-center gap-1.5 whitespace-nowrap self-start sm:self-auto disabled:opacity-50"
            >
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>
                {isSoarExecuting
                  ? t.consoleNav.actions.analyzing
                  : t.globalThreatIntel.runContainment}
              </span>
            </button>
          )}
        </div>

        {/* Use Case Selector Tabs */}
        <div className="flex flex-wrap gap-1.5">
          {GPU_SECURITY_USE_CASES.map((uc) => {
            const isActive = uc.id === activeGpuUseCase.id;
            return (
              <button
                key={uc.id}
                type="button"
                onClick={() => setActiveGpuUseCaseId(uc.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap border ${
                  isActive
                    ? 'bg-emerald-950/50 border-emerald-700/70 text-emerald-300 font-semibold'
                    : 'bg-slate-950/60 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                }`}
              >
                {uc.shortLabel}
              </button>
            );
          })}
        </div>

        {/* Selected GPU Use Case Detail Panel */}
        <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
          <div className="lg:col-span-7 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
              <span className="text-emerald-400 font-semibold">{activeGpuUseCase.hardwareProfile}</span>
              <span aria-hidden="true">·</span>
              <span>{activeGpuUseCase.enclaveScope}</span>
            </div>
            <h3 className="text-sm font-bold text-slate-100">{activeGpuUseCase.title}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">{activeGpuUseCase.description}</p>
            <div className="text-xs text-slate-300 pt-1 flex items-start gap-1.5">
              <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
              <span>
                <span className="text-cyan-300 font-medium">Fleet Impact: </span>
                {activeGpuUseCase.activeWorkloadBenefit}
              </span>
            </div>
          </div>

          <div className="lg:col-span-5 flex flex-col sm:flex-row lg:flex-col xl:flex-row items-stretch sm:items-center justify-between gap-3 pt-3 lg:pt-0 border-t lg:border-t-0 lg:border-l border-slate-800 lg:pl-4">
            <div className="grid grid-cols-2 gap-3 font-mono tabular-nums">
              <div>
                <div className="text-[10px] font-sans text-slate-500 uppercase tracking-wider">
                  Acceleration
                </div>
                <div className="text-sm font-bold text-emerald-400 mt-0.5 flex items-center gap-1">
                  <Activity className="w-3.5 h-3.5 shrink-0" />
                  <span>{activeGpuUseCase.speedupMetric}</span>
                </div>
              </div>
              <div>
                <div className="text-[10px] font-sans text-slate-500 uppercase tracking-wider">
                  Measured Latency
                </div>
                <div className="text-sm font-bold text-cyan-300 mt-0.5 flex items-center gap-1">
                  <Lock className="w-3.5 h-3.5 shrink-0" />
                  <span>{activeGpuUseCase.latencyMetric}</span>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => onNavigateTab(activeGpuUseCase.targetTab)}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-100 transition-colors flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <span>{activeGpuUseCase.targetTabLabel}</span>
              <ArrowRight className="w-3.5 h-3.5 text-cyan-400" />
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};
