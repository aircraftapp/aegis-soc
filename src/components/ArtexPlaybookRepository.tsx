import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  CheckCircle2,
  Clock,
  Layers,
  Play,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { EdrSensor, FirewallNode, SoarPlaybook, TelemetryEvent } from '../types/security';
import { ArtexControlId } from '../utils/artexDefenseFramework';

export type ArtexPlaybookCategory =
  | 'Boundary Defense'
  | 'Internal Segmentation'
  | 'Runtime Containment'
  | 'Cryptographic Custody';

export interface ArtexRepositoryEntry {
  id: string;
  title: string;
  artexCategory: ArtexPlaybookCategory;
  artexControls: ArtexControlId[];
  objective: string;
  triggerCondition: string;
  estimatedContainmentSeconds: number;
  mitreCoverage: string[];
  targetPlatforms: string[];
  isCoreOrchestratorPlaybook: boolean;
  corePlaybookRef?: SoarPlaybook;
  stepsSummary: { phase: string; name: string; command: string; targetPlatform: string }[];
  // Dynamic telemetry-evaluated metrics
  efficacyScore: number;
  matchedTelemetryCount: number;
  criticalMatchCount: number;
  telemetryAlignmentPct: number;
  speedBonusPct: number;
  fleetReadinessPct: number;
  efficacyRationale: string;
}

interface ArtexPlaybookRepositoryProps {
  playbooks: SoarPlaybook[];
  activePlaybookId: string;
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  isExecutingPlaybook: boolean;
  onSelectPlaybookInOrchestrator: (playbookId: string) => void;
  onSelectPlaybookWithForecast: (playbookId: string) => void;
  onGenerateCustomPlaybook: (scenario: string) => void;
}

const ARTEX_CATEGORIES: Array<'All Categories' | ArtexPlaybookCategory> = [
  'All Categories',
  'Boundary Defense',
  'Internal Segmentation',
  'Runtime Containment',
  'Cryptographic Custody',
];

interface SupplementalArtexPlaybook {
  id: string;
  title: string;
  artexCategory: ArtexPlaybookCategory;
  artexControls: ArtexControlId[];
  objective: string;
  triggerCondition: string;
  estimatedContainmentSeconds: number;
  mitreCoverage: string[];
  targetPlatforms: string[];
  matchKeywords: string[];
  stepsSummary: { phase: string; name: string; command: string; targetPlatform: string }[];
}

const SUPPLEMENTAL_ARTEX_PLAYBOOKS: SupplementalArtexPlaybook[] = [
  {
    id: 'PB-ARTEX-04',
    title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Isolation & HA Quorum Failover',
    artexCategory: 'Cryptographic Custody',
    artexControls: ['ARTEX-DC-04'],
    objective:
      'Prevent hardware partition zeroization during PKCS#11 credential spraying, isolate VLAN-9 NTLS ingress, and shift ML-KEM-1024 / ML-DSA-65 wrapping to verified HA standby.',
    triggerCondition: 'PKCS#11 C_Login failures >= 6 OR PED tamper pre-trip / NTLS cert mismatch',
    estimatedContainmentSeconds: 3.1,
    mitreCoverage: ['T1110.001', 'T1489', 'T1552.004'],
    targetPlatforms: ['OpenHSM', 'OpenBSD PF', 'VLAN-9 ACL'],
    matchKeywords: ['luna', 'hsm', 'pkcs', 'ntls', 'tamper', 'zeroization', 'ml-kem'],
    stepsSummary: [
      {
        phase: 'Containment',
        name: 'Isolate Unauthorized PKCS#11 Client on VLAN-9 ACL',
        targetPlatform: 'OpenBSD PF / VLAN-9',
        command: 'pfctl -t hsm_ntls_deny -T add 10.200.9.42 && pfctl -k 10.200.9.42',
      },
      {
        phase: 'Cryptographic Custody',
        name: 'Freeze Crypto Officer Retry Counter & Verify PED Sensors',
        targetPlatform: 'Open-Source HSM (Nitrokey NetHSM / CrypTech)',
        command: 'nethsm-cli partition changePolicy -p EU-PQC-HA01 -policy 15 -value 1',
      },
      {
        phase: 'Recovery',
        name: 'Promote Verified HA Standby Node for PQC Signing Quorum',
        targetPlatform: 'EU-PQC-HA01 Cluster',
        command: 'vtl haAdmin standbyMembers -set oss-hsm-ha-standby02 -group EU-PQC-HA01',
      },
    ],
  },
  {
    id: 'PB-ARTEX-05',
    title: 'ZTNA East-West Micro-Segmentation & Ephemeral SVID Revocation',
    artexCategory: 'Internal Segmentation',
    artexControls: ['ARTEX-DC-05', 'ARTEX-DC-03'],
    objective:
      'Sever unauthorized lateral movement across Kubernetes namespaces and ZTNA ML-KEM-768 peers by revoking compromised SPIFFE SVIDs and tightening internal nftables segmentation.',
    triggerCondition: 'Failed ZTNA device posture attestation OR lateral east-west TLS anomaly',
    estimatedContainmentSeconds: 2.6,
    mitreCoverage: ['T1021.004', 'T1550.001', 'T1071.001'],
    targetPlatforms: ['ZTNA Broker', 'SPIFFE/SPIRE', 'Linux nftables/eBPF'],
    matchKeywords: ['ztna', 'lateral', 'auth', 'cert', 'c2', 'edge-sync', 'kubernetes', 'dns'],
    stepsSummary: [
      {
        phase: 'Identity Containment',
        name: 'Revoke Short-Lived SPIFFE X.509 SVID & ZTNA Peer Lease',
        targetPlatform: 'SPIRE / ZTNA Broker',
        command: 'aegis-ztna peer revoke --require-attestation && spire-server entry delete -spiffeID prod-worker',
      },
      {
        phase: 'Internal Segmentation',
        name: 'Enforce Strict Namespace East-West Default-Deny Policy',
        targetPlatform: 'Linux nftables / Cilium eBPF',
        command: 'nft add rule inet filter east_west_seg ip saddr @quarantine_pods drop',
      },
      {
        phase: 'Verification',
        name: 'Sinkhole Lateral C2 Discovery Domains via Sovereign RPZ',
        targetPlatform: 'Unbound Sovereign RPZ',
        command: 'unbound-control local_zone "c2-relay.edge-sync.net" always_nxdomain',
      },
    ],
  },
  {
    id: 'PB-ARTEX-06',
    title: 'Regional RPKI Invalid Prefix Upstream Route-Map Rejection',
    artexCategory: 'Boundary Defense',
    artexControls: ['ARTEX-DC-06', 'ARTEX-DC-01'],
    objective:
      'Automatically reject RPKI-invalid BGP announcements from high-risk peering points across APAC, EMEA, and AMER borders before traffic steers into rogue transit ASNs.',
    triggerCondition: 'BMP / RPKI Validator reports INVALID ROA announcement from transit peer',
    estimatedContainmentSeconds: 2.2,
    mitreCoverage: ['T1584.008', 'T1557'],
    targetPlatforms: ['Border BGP', 'FreeBSD IPFW', 'Palo Alto PAN-OS'],
    matchKeywords: ['bgp', 'rpki', 'prefix', 'syn', 'flood', 'overload', 'drop', 'scan'],
    stepsSummary: [
      {
        phase: 'Boundary Defense',
        name: 'Apply Strict RPKI-Invalid Route-Map Reject on Border BGP',
        targetPlatform: 'FRR / OpenBGPD Edge',
        command: 'vtysh -c "conf t" -c "route-map RPKI-STRICT deny 10" -c "match rpki invalid"',
      },
      {
        phase: 'Peering Guard',
        name: 'Refresh RTR Cache Across APAC, EMEA & AMER Validators',
        targetPlatform: 'RPKI Validator Quorum',
        command: 'rpki-client -v && bgpctl reload',
      },
    ],
  },
];

function classifyCorePlaybook(pb: SoarPlaybook): {
  category: ArtexPlaybookCategory;
  controls: ArtexControlId[];
  keywords: string[];
} {
  const titleLower = `${pb.title} ${pb.objective} ${pb.scenarioType}`.toLowerCase();

  if (
    pb.scenarioType === 'hsm_pqc_crypto' ||
    titleLower.includes('hsm') ||
    titleLower.includes('luna') ||
    titleLower.includes('crypto') ||
    titleLower.includes('tpm') ||
    titleLower.includes('firmware')
  ) {
    return {
      category: 'Cryptographic Custody',
      controls: ['ARTEX-DC-04'],
      keywords: ['luna', 'hsm', 'pkcs', 'ntls', 'tamper', 'tpm', 'pcr', 'worm', 'ml-kem'],
    };
  }
  if (
    pb.scenarioType === 'syn_flood_ddos' ||
    pb.scenarioType === 'dns_exfil_bgp' ||
    titleLower.includes('ddos') ||
    titleLower.includes('syn flood') ||
    titleLower.includes('perimeter') ||
    titleLower.includes('bgp') ||
    titleLower.includes('rpki') ||
    titleLower.includes('flowspec')
  ) {
    return {
      category: 'Boundary Defense',
      controls: ['ARTEX-DC-01', 'ARTEX-DC-06'],
      keywords: ['syn', 'flood', 'overload', 'bruteforce', 'scan', 'drop', 'bgp', 'rpki', 'dns', 'openbsd', 'freebsd'],
    };
  }
  if (
    pb.scenarioType === 'ransomware_lateral' ||
    pb.scenarioType === 'compliance_cra_nis2' ||
    titleLower.includes('memfd') ||
    titleLower.includes('ptrace') ||
    titleLower.includes('ransomware') ||
    titleLower.includes('process') ||
    titleLower.includes('container escape') ||
    titleLower.includes('edr')
  ) {
    return {
      category: 'Runtime Containment',
      controls: ['ARTEX-DC-02'],
      keywords: ['memfd', 'ptrace', 'edr', 'lsm', 'elf', 'yara', 'linux', 'process', 'cve', 'enisa', 'cra'],
    };
  }
  if (
    pb.scenarioType === 'identity_pam_nhi' ||
    pb.scenarioType === 'cloud_k8s_microseg' ||
    titleLower.includes('mcp') ||
    titleLower.includes('nhi') ||
    titleLower.includes('pam') ||
    titleLower.includes('illumio') ||
    titleLower.includes('nsx')
  ) {
    return {
      category: 'Internal Segmentation',
      controls: ['ARTEX-DC-05', 'ARTEX-DC-03'],
      keywords: ['pam', 'cyberark', 'wallix', 'illumio', 'nsx', 'mcp', 'nhi', 'ztna', 'lateral', 'k8s', 'svid'],
    };
  }
  return {
    category: 'Internal Segmentation',
    controls: ['ARTEX-DC-03', 'ARTEX-DC-05'],
    keywords: ['c2', 'beacon', '91021', 'edge-sync', 'dns', 'exfil', 'paloalto', 'fortinet', 'lateral'],
  };
}

function scorePlaybookAgainstTelemetry(params: {
  keywords: string[];
  estimatedContainmentSeconds: number;
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  completedStepsRatio: number;
}): {
  efficacyScore: number;
  matchedTelemetryCount: number;
  criticalMatchCount: number;
  telemetryAlignmentPct: number;
  speedBonusPct: number;
  fleetReadinessPct: number;
  efficacyRationale: string;
} {
  const {
    keywords,
    estimatedContainmentSeconds,
    telemetryEvents,
    firewalls,
    edrSensors,
    completedStepsRatio,
  } = params;

  const activeAlerts = telemetryEvents.filter(
    (e) => e.severity === 'critical' || e.severity === 'high' || e.severity === 'medium'
  );

  const matched = activeAlerts.filter((evt) => {
    const haystack = `${evt.message} ${evt.platform} ${evt.device} ${evt.mitreTechnique || ''} ${
      evt.mitreTactic || ''
    } ${evt.proto}`.toLowerCase();
    return keywords.some((kw) => haystack.includes(kw));
  });

  const criticalMatches = matched.filter((e) => e.severity === 'critical').length;
  const highMatches = matched.filter((e) => e.severity === 'high').length;

  // 1. Telemetry signal alignment (0..100)
  const rawAlignment =
    matched.length === 0
      ? 68
      : Math.min(100, 72 + criticalMatches * 9 + highMatches * 5 + matched.length * 2);

  // 2. Containment speed efficacy (faster than 2s => 98%, ~4s => 88%)
  const speedBonusPct = Math.max(
    74,
    Math.min(99, Math.round(104 - estimatedContainmentSeconds * 3.8))
  );

  // 3. Fleet enforcement readiness (enforcing firewalls + online EDR)
  const fwReady =
    firewalls.length > 0
      ? firewalls.filter((f) => f.status === 'enforcing').length / firewalls.length
      : 0.9;
  const edrReady =
    edrSensors.length > 0
      ? edrSensors.filter((e) => e.status === 'online').length / edrSensors.length
      : 0.9;
  const fleetReadinessPct = Math.round(((fwReady * 0.55 + edrReady * 0.45) * 100));

  // Weighted Automated Efficacy Score
  const weighted =
    rawAlignment * 0.5 +
    speedBonusPct * 0.25 +
    fleetReadinessPct * 0.25 +
    completedStepsRatio * 3;
  const efficacyScore = Math.max(62, Math.min(99, Math.round(weighted)));

  const efficacyRationale =
    matched.length > 0
      ? `Correlates with ${matched.length} live telemetry alert${
          matched.length === 1 ? '' : 's'
        } (${criticalMatches} critical) · ${estimatedContainmentSeconds}s containment SLA`
      : `Baseline preventive coverage active · ${estimatedContainmentSeconds}s automated SLA`;

  return {
    efficacyScore,
    matchedTelemetryCount: matched.length,
    criticalMatchCount: criticalMatches,
    telemetryAlignmentPct: Math.round(rawAlignment),
    speedBonusPct,
    fleetReadinessPct,
    efficacyRationale,
  };
}

export const ArtexPlaybookRepository: React.FC<ArtexPlaybookRepositoryProps> = ({
  playbooks,
  activePlaybookId,
  telemetryEvents,
  firewalls,
  edrSensors,
  isExecutingPlaybook,
  onSelectPlaybookInOrchestrator,
  onSelectPlaybookWithForecast,
  onGenerateCustomPlaybook,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<'All Categories' | ArtexPlaybookCategory>(
    'All Categories'
  );
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState<'efficacy' | 'telemetry' | 'speed'>('efficacy');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [deployedSupplementalIds, setDeployedSupplementalIds] = useState<Record<string, boolean>>(
    {}
  );

  const repositoryEntries = useMemo<ArtexRepositoryEntry[]>(() => {
    const coreEntries: ArtexRepositoryEntry[] = playbooks.map((pb) => {
      const { category, controls, keywords } = classifyCorePlaybook(pb);
      const completedRatio =
        pb.steps.length > 0
          ? pb.steps.filter((s) => s.status === 'completed').length / pb.steps.length
          : 0;
      const metrics = scorePlaybookAgainstTelemetry({
        keywords,
        estimatedContainmentSeconds: pb.estimatedContainmentSeconds,
        telemetryEvents,
        firewalls,
        edrSensors,
        completedStepsRatio: completedRatio,
      });

      const platforms = Array.from(new Set(pb.steps.map((s) => s.targetPlatform)));

      return {
        id: pb.playbookId,
        title: pb.title,
        artexCategory: category,
        artexControls: controls,
        objective: pb.objective,
        triggerCondition: pb.triggerCondition,
        estimatedContainmentSeconds: pb.estimatedContainmentSeconds,
        mitreCoverage: pb.mitreCoverage,
        targetPlatforms: platforms,
        isCoreOrchestratorPlaybook: true,
        corePlaybookRef: pb,
        stepsSummary: pb.steps.map((s) => ({
          phase: s.phase,
          name: s.name,
          command: s.command,
          targetPlatform: s.targetPlatform,
        })),
        ...metrics,
      };
    });

    const supplementalEntries: ArtexRepositoryEntry[] = SUPPLEMENTAL_ARTEX_PLAYBOOKS.map((sp) => {
      const isDeployed = !!deployedSupplementalIds[sp.id];
      const metrics = scorePlaybookAgainstTelemetry({
        keywords: sp.matchKeywords,
        estimatedContainmentSeconds: sp.estimatedContainmentSeconds,
        telemetryEvents,
        firewalls,
        edrSensors,
        completedStepsRatio: isDeployed ? 1 : 0,
      });

      return {
        id: sp.id,
        title: sp.title,
        artexCategory: sp.artexCategory,
        artexControls: sp.artexControls,
        objective: sp.objective,
        triggerCondition: sp.triggerCondition,
        estimatedContainmentSeconds: sp.estimatedContainmentSeconds,
        mitreCoverage: sp.mitreCoverage,
        targetPlatforms: sp.targetPlatforms,
        isCoreOrchestratorPlaybook: false,
        stepsSummary: sp.stepsSummary,
        ...metrics,
      };
    });

    return [...coreEntries, ...supplementalEntries];
  }, [playbooks, telemetryEvents, firewalls, edrSensors, deployedSupplementalIds]);

  const rankedEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = repositoryEntries.filter((entry) => {
      const matchesCat =
        selectedCategory === 'All Categories' || entry.artexCategory === selectedCategory;
      const matchesQ =
        !q ||
        entry.id.toLowerCase().includes(q) ||
        entry.title.toLowerCase().includes(q) ||
        entry.artexCategory.toLowerCase().includes(q) ||
        entry.artexControls.some((c) => c.toLowerCase().includes(q)) ||
        entry.mitreCoverage.some((m) => m.toLowerCase().includes(q));
      return matchesCat && matchesQ;
    });

    return [...filtered].sort((a, b) => {
      if (sortBy === 'telemetry') {
        return b.matchedTelemetryCount - a.matchedTelemetryCount || b.efficacyScore - a.efficacyScore;
      }
      if (sortBy === 'speed') {
        return a.estimatedContainmentSeconds - b.estimatedContainmentSeconds || b.efficacyScore - a.efficacyScore;
      }
      return b.efficacyScore - a.efficacyScore || b.matchedTelemetryCount - a.matchedTelemetryCount;
    });
  }, [repositoryEntries, selectedCategory, searchQuery, sortBy]);

  const repoSummary = useMemo(() => {
    const avgEfficacy = Math.round(
      repositoryEntries.reduce((acc, e) => acc + e.efficacyScore, 0) /
        Math.max(1, repositoryEntries.length)
    );
    const topRanked = [...repositoryEntries].sort((a, b) => b.efficacyScore - a.efficacyScore)[0];
    const activeMatchedPlaybooks = repositoryEntries.filter(
      (e) => e.matchedTelemetryCount > 0
    ).length;

    return {
      total: repositoryEntries.length,
      avgEfficacy,
      topRanked,
      activeMatchedPlaybooks,
    };
  }, [repositoryEntries]);

  return (
    <section
      aria-label="ARTEX Playbook Repository"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-emerald-400 font-semibold">ARTEX Defensive SOAR Catalog</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{repoSummary.total} Mapped Playbooks</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-cyan-300">
              Avg Automated Efficacy: {repoSummary.avgEfficacy}%
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {repoSummary.activeMatchedPlaybooks} Telemetry-Matched Now
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Shield className="w-5 h-5 text-emerald-400 shrink-0" />
            <span>ARTEX Playbook Repository — Live Efficacy Ranking</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Filter automated SOAR playbooks by ARTEX defensive category and inspect real-time
            Automated Efficacy Scores calculated dynamically against live incident telemetry,
            containment SLA speed, and fleet enforcement readiness.
          </p>
        </div>

        {/* Search & Sort Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search playbook, ARTEX ID, MITRE..."
              className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-56"
            />
          </div>

          <div className="inline-flex items-center gap-1 p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-xs">
            <span className="px-2 text-[11px] text-slate-500 inline-flex items-center gap-1 whitespace-nowrap">
              <ArrowUpDown className="w-3 h-3" />
              <span>Rank:</span>
            </span>
            {(
              [
                { key: 'efficacy', label: 'Efficacy Score' },
                { key: 'telemetry', label: 'Telemetry Hits' },
                { key: 'speed', label: 'Containment Speed' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => setSortBy(opt.key)}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  sortBy === opt.key
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Category Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Filter playbooks by ARTEX category"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs"
        >
          {ARTEX_CATEGORIES.map((category) => {
            const count =
              category === 'All Categories'
                ? repositoryEntries.length
                : repositoryEntries.filter((e) => e.artexCategory === category).length;
            const isActive = selectedCategory === category;

            return (
              <button
                key={category}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => setSelectedCategory(category)}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                  isActive
                    ? 'bg-slate-800 text-emerald-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <span>{category}</span>
                <span className="font-mono text-[10px] text-slate-500 tabular-nums">({count})</span>
              </button>
            );
          })}
        </div>

        {repoSummary.topRanked && (
          <div className="text-xs font-mono text-slate-400">
            Top Recommended Now:{' '}
            <span className="text-emerald-400 font-semibold">{repoSummary.topRanked.id}</span>
            <span className="mx-1.5" aria-hidden="true">·</span>
            <span className="text-slate-200 tabular-nums">
              {repoSummary.topRanked.efficacyScore}% Efficacy
            </span>
          </div>
        )}
      </div>

      {/* Ranked Playbook List */}
      {rankedEntries.length === 0 ? (
        <div className="p-8 text-center rounded-xl bg-slate-950/60 border border-slate-800 space-y-2">
          <p className="text-xs font-mono text-slate-400">
            No ARTEX playbooks match your current category and search filters.
          </p>
          <button
            type="button"
            onClick={() => {
              setSelectedCategory('All Categories');
              setSearchQuery('');
            }}
            className="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-cyan-300 font-semibold cursor-pointer"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="divide-y divide-slate-800 border border-slate-800 rounded-xl bg-slate-950/50 overflow-hidden">
          {rankedEntries.map((entry, idx) => {
            const rank = idx + 1;
            const isExpanded = expandedId === entry.id;
            const isCurrentActive = entry.isCoreOrchestratorPlaybook && entry.id === activePlaybookId;
            const isSupplementalDeployed = !!deployedSupplementalIds[entry.id];
            const isCoreCompleted =
              entry.corePlaybookRef?.steps.every((s) => s.status === 'completed') ?? false;

            const efficacyBarColor =
              entry.efficacyScore >= 90
                ? 'bg-emerald-400'
                : entry.efficacyScore >= 82
                ? 'bg-cyan-400'
                : 'bg-amber-400';

            const efficacyTextColor =
              entry.efficacyScore >= 90
                ? 'text-emerald-400'
                : entry.efficacyScore >= 82
                ? 'text-cyan-300'
                : 'text-amber-300';

            return (
              <div key={entry.id} className="p-4 space-y-3 hover:bg-slate-900/50 transition-colors">
                <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
                  {/* Left: Rank + Identity + Category + Rationale */}
                  <div className="flex items-start gap-3.5 min-w-0 flex-1">
                    <div className="w-9 h-9 rounded-lg bg-slate-900 border border-slate-800 flex flex-col items-center justify-center shrink-0 font-mono">
                      <span className="text-[10px] text-slate-500 leading-none">RANK</span>
                      <span
                        className={`text-sm font-bold tabular-nums leading-tight ${
                          rank === 1 ? 'text-emerald-400' : 'text-slate-200'
                        }`}
                      >
                        #{rank}
                      </span>
                    </div>

                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                        <span className="text-cyan-300 font-bold">{entry.id}</span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-emerald-300 font-semibold font-sans">
                          {entry.artexCategory}
                        </span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-slate-400">{entry.artexControls.join(', ')}</span>
                        {(isCoreCompleted || isSupplementalDeployed) && (
                          <>
                            <span className="text-slate-600" aria-hidden="true">·</span>
                            <span className="text-emerald-400 inline-flex items-center gap-1 font-sans font-semibold">
                              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                              <span>Enforced</span>
                            </span>
                          </>
                        )}
                      </div>

                      <h3 className="text-sm font-bold text-slate-100 leading-snug">
                        {entry.title}
                      </h3>

                      <p className="text-xs text-slate-400 leading-relaxed">
                        {entry.efficacyRationale}
                      </p>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-slate-400 pt-0.5">
                        <span className="inline-flex items-center gap-1">
                          <Clock className="w-3 h-3 text-slate-500" />
                          <span className="tabular-nums">
                            SLA: {entry.estimatedContainmentSeconds}s
                          </span>
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="tabular-nums">
                          Matched Alerts:{' '}
                          <strong
                            className={
                              entry.matchedTelemetryCount > 0 ? 'text-amber-300' : 'text-slate-300'
                            }
                          >
                            {entry.matchedTelemetryCount}
                          </strong>
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>MITRE: {entry.mitreCoverage.slice(0, 3).join(', ')}</span>
                      </div>
                    </div>
                  </div>

                  {/* Right: Automated Efficacy Score Gauge + Actions */}
                  <div className="flex flex-col sm:flex-row xl:flex-col items-stretch sm:items-center xl:items-end justify-between gap-3 shrink-0 xl:w-64">
                    <div className="w-full space-y-1.5">
                      <div className="flex items-baseline justify-between text-xs font-mono">
                        <span className="text-slate-400 font-sans text-[11px]">
                          Automated Efficacy Score
                        </span>
                        <span className={`text-base font-bold tabular-nums ${efficacyTextColor}`}>
                          {entry.efficacyScore}%
                        </span>
                      </div>
                      <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className={`h-full transition-all duration-300 ${efficacyBarColor}`}
                          style={{ width: `${entry.efficacyScore}%` }}
                        />
                      </div>
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 tabular-nums">
                        <span>Signal {entry.telemetryAlignmentPct}%</span>
                        <span>Speed {entry.speedBonusPct}%</span>
                        <span>Fleet {entry.fleetReadinessPct}%</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                        className="px-2.5 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
                      >
                        {isExpanded ? 'Hide Steps' : 'Inspect Steps'}
                      </button>

                      {entry.isCoreOrchestratorPlaybook ? (
                        <button
                          type="button"
                          disabled={isExecutingPlaybook}
                          onClick={() => onSelectPlaybookWithForecast(entry.id)}
                          className="px-3 py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                        >
                          <Zap className="w-3.5 h-3.5 shrink-0" />
                          <span>{isCurrentActive ? 'Run Active' : 'Forecast & Run'}</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            if (isSupplementalDeployed) {
                              setDeployedSupplementalIds((prev) => ({
                                ...prev,
                                [entry.id]: false,
                              }));
                            } else {
                              setDeployedSupplementalIds((prev) => ({
                                ...prev,
                                [entry.id]: true,
                              }));
                            }
                          }}
                          className={`px-3 py-1.5 rounded-md text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap border ${
                            isSupplementalDeployed
                              ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 hover:bg-emerald-950'
                              : 'bg-emerald-600 border-emerald-500 hover:bg-emerald-500 text-white'
                          }`}
                        >
                          {isSupplementalDeployed ? (
                            <>
                              <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                              <span>Rollback</span>
                            </>
                          ) : (
                            <>
                              <Play className="w-3.5 h-3.5 shrink-0 fill-current" />
                              <span>Enforce ARTEX</span>
                            </>
                          )}
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                {/* Expanded Step Preview & Orchestrator Import */}
                {isExpanded && (
                  <div className="pt-3 border-t border-slate-800/80 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="text-slate-300">
                        <strong className="text-slate-100">Trigger: </strong>
                        {entry.triggerCondition}
                      </span>
                      <div className="flex items-center gap-2">
                        {entry.isCoreOrchestratorPlaybook ? (
                          <button
                            type="button"
                            onClick={() => onSelectPlaybookInOrchestrator(entry.id)}
                            className="text-xs font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer inline-flex items-center gap-1"
                          >
                            <Layers className="w-3.5 h-3.5" />
                            <span>Open in Playbook Orchestrator</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() =>
                              onGenerateCustomPlaybook(
                                `ARTEX ${entry.artexCategory} (${entry.id}): ${entry.title}`
                              )
                            }
                            className="text-xs font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer inline-flex items-center gap-1"
                          >
                            <ShieldCheck className="w-3.5 h-3.5" />
                            <span>Clone to Live SOAR Orchestrator</span>
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                      {entry.stepsSummary.map((st, sIdx) => (
                        <div
                          key={`${entry.id}-step-${sIdx}`}
                          className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5"
                        >
                          <div className="flex items-center justify-between text-[11px] font-mono">
                            <span className="text-cyan-400 font-bold tabular-nums">
                              0{sIdx + 1}. {st.phase}
                            </span>
                            <span className="text-slate-400 truncate max-w-[140px]">
                              {st.targetPlatform}
                            </span>
                          </div>
                          <div className="text-xs font-semibold text-slate-100">{st.name}</div>
                          <div className="font-mono text-[10px] text-slate-400 flex items-start gap-1.5 break-all">
                            <Terminal className="w-3 h-3 text-slate-500 shrink-0 mt-0.5" />
                            <span>{st.command}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
