import { useCallback, useEffect, useState } from 'react';
import { ThreatIntelIoc } from '../types/security';
import {
  FrameworkCrosswalkSummary,
  MitreTacticFrameworkMapping,
  resolveFrameworkCrosswalk,
} from '../data/mitreNistEbiosCatalog';

export interface TriTeamThreatBrief {
  id: string;
  indicatorValue: string;
  indicatorType: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  threatActor: string;
  feedSource: string;
  mitreId: string;
  tactic: string;
  targetSector: string;
  asn: string;
  country: string;
  countryCode: string;
  cveReferences: string[];
  forensicTelemetryNotes: string;
  telemetryFingerprint: string;
  confidenceScore: number;
  firstSeenUtc: string;
  syncedAtUtc: string;
  autoSynced: boolean;
  frameworkCrosswalk: FrameworkCrosswalkSummary;
  redBrief: {
    vectorLabel: string;
    emulationCommand: string;
    status: 'PENDING' | 'EMULATED';
    lastRunUtc: string | null;
  };
  blueBrief: {
    detectionRule: string;
    containmentCommand: string;
    status: 'MONITORING' | 'DETECTED' | 'CONTAINED';
    mttdSeconds: number | null;
    mttcSeconds: number | null;
  };
  purpleBrief: {
    gapHypothesis: string;
    validationCriteria: string;
    status: 'OPEN' | 'GAP_CLOSED';
    verifiedAtUtc: string | null;
  };
}

const STORAGE_KEY = 'aegiscore_tri_team_ioc_sync_v1';
const SYNC_EVENT = 'aegiscore:tri-team-threat-sync';
const MAX_BRIEFS = 48;

function computeDeterministicFingerprint(seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const part1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const part2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `IOC-FP-${part1}${part2}`.toUpperCase();
}

function normalizeSeverity(sev: string): 'CRITICAL' | 'HIGH' | 'MEDIUM' {
  const upper = sev.toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  return 'MEDIUM';
}

function extractMitreCode(mitreTactic: string): { mitreId: string; tactic: string } {
  const techMatch = mitreTactic.match(/T\d{4}(?:\.\d{3})?/i);
  const tacticMatch = mitreTactic.match(/TA\d{4}/i);
  const mitreId = (techMatch?.[0] || tacticMatch?.[0] || 'T1190').toUpperCase();
  const cleaned = mitreTactic
    .replace(/TA\d{4}\s*[·:-]?\s*/i, '')
    .replace(/T\d{4}(?:\.\d{3})?\s*[·:-]?\s*/i, '')
    .trim();
  return {
    mitreId,
    tactic: cleaned || mitreTactic || 'Initial Access / C2',
  };
}

function slugifyActor(actor: string): string {
  return (
    actor
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 28) || 'unknown-actor'
  );
}

function ensureCrosswalk(brief: TriTeamThreatBrief): TriTeamThreatBrief {
  if (brief.frameworkCrosswalk?.mitreTacticId) return brief;
  return {
    ...brief,
    frameworkCrosswalk: resolveFrameworkCrosswalk(
      `${brief.mitreId} ${brief.tactic}`,
      brief.targetSector,
      brief.indicatorType
    ),
  };
}

const SEEDED_TRI_TEAM_BRIEFS: TriTeamThreatBrief[] = [
  {
    id: 'IOC-SYNC-SEED-01',
    indicatorValue: '185.220.101.47',
    indicatorType: 'IPv4',
    severity: 'CRITICAL',
    threatActor: 'APT28 (Fancy Bear)',
    feedSource: 'MISP CIRCL',
    mitreId: 'TA0011',
    tactic: 'Command & Control',
    targetSector: 'European Energy & Defense Perimeter',
    asn: 'AS49505 Selectel Bulletproof Transit',
    country: 'Russia',
    countryCode: 'RU',
    cveReferences: ['CVE-2026-21409'],
    forensicTelemetryNotes:
      'Encrypted TLS 1.3 JA4 beacon observed probing edge NGFW management interfaces with BGP route-server credential spray correlation across AS49505.',
    telemetryFingerprint: 'IOC-FP-4A89C310F2E1B77A',
    confidenceScore: 98,
    firstSeenUtc: '2026-11-27T09:42:10Z',
    syncedAtUtc: '2026-11-27T10:15:00Z',
    autoSynced: true,
    frameworkCrosswalk: resolveFrameworkCrosswalk(
      'TA0011 Command and Control',
      'European Energy & Defense Perimeter',
      'IPv4'
    ),
    redBrief: {
      vectorLabel: 'Edge TLS 1.3 C2 Beacon & NGFW Management Spray Emulation',
      emulationCommand:
        'aegis-red-sim --authorized --ioc 185.220.101.47 --actor apt28-fancy-bear --mitre TA0011 --dry-run',
      status: 'EMULATED',
      lastRunUtc: '2026-11-27 10:16:12 UTC',
    },
    blueBrief: {
      detectionRule: 'Suricata JA4 C2 Signature + Loki {app="aegiscore-siem"} |= "185.220.101.47"',
      containmentCommand:
        'nft add element inet aegis blocked_iocs { 185.220.101.47 } && pfctl -t aegis_block -T add 185.220.101.47',
      status: 'DETECTED',
      mttdSeconds: 1.9,
      mttcSeconds: null,
    },
    purpleBrief: {
      gapHypothesis:
        'Verify perimeter OpenBSD PF and Linux nftables rate-limit tables propagate AS49505 drops under 3 seconds across all DMZ gateways.',
      validationCriteria:
        'Alert fires in Grafana/Loki within 2.5s and stateful sessions terminate with zero egress leakage.',
      status: 'OPEN',
      verifiedAtUtc: null,
    },
  },
  {
    id: 'IOC-SYNC-SEED-02',
    indicatorValue: '45.142.182.91',
    indicatorType: 'IPv4',
    severity: 'CRITICAL',
    threatActor: 'Sandworm (Unit 74455)',
    feedSource: 'CISA KEV',
    mitreId: 'TA0107',
    tactic: 'Impair Process Control / OT Pivot',
    targetSector: 'Critical OT/SCADA & Subsea CLS',
    asn: 'AS202425 IP Volume Inc',
    country: 'Russia',
    countryCode: 'RU',
    cveReferences: ['CVE-2026-24118'],
    forensicTelemetryNotes:
      'Active SSL-VPN appliance exploitation telemetry with automated lateral probing toward Purdue L3/L2 industrial gateway VLANs.',
    telemetryFingerprint: 'IOC-FP-9C14E8A27D0B551E',
    confidenceScore: 96,
    firstSeenUtc: '2026-11-27T08:55:41Z',
    syncedAtUtc: '2026-11-27T10:20:00Z',
    autoSynced: true,
    frameworkCrosswalk: resolveFrameworkCrosswalk(
      'TA0107 Impair Process Control',
      'Critical OT/SCADA & Subsea CLS',
      'IPv4'
    ),
    redBrief: {
      vectorLabel: 'SSL-VPN Edge Exploit & Lateral OT Boundary Probe',
      emulationCommand:
        'aegis-red-sim --authorized --ioc 45.142.182.91 --actor sandworm-unit-74455 --mitre TA0107 --dry-run',
      status: 'PENDING',
      lastRunUtc: null,
    },
    blueBrief: {
      detectionRule: 'Suricata SSL-VPN Exploit Rule + OpenBSD PF <sslvpn_lockdown> + eBPF XDP Drop',
      containmentCommand:
        'nft add element inet aegis blocked_iocs { 45.142.182.91 } && pfctl -k 45.142.182.91',
      status: 'MONITORING',
      mttdSeconds: null,
      mttcSeconds: null,
    },
    purpleBrief: {
      gapHypothesis:
        'Validate that Palo Alto / Fortinet / OpenBSD PF perimeter rules block post-auth pivot attempts before reaching OT optical air-lock.',
      validationCriteria:
        'Red emulation triggers SIEM alert + automated SOAR perimeter deny within DORA/NIS2 SLA.',
      status: 'OPEN',
      verifiedAtUtc: null,
    },
  },
];

export function buildTriTeamBriefFromIoc(
  ioc: ThreatIntelIoc,
  options?: {
    autoSynced?: boolean;
    countryLabel?: string;
    countryCode?: string;
    asnLabel?: string;
  }
): TriTeamThreatBrief {
  const { mitreId, tactic } = extractMitreCode(ioc.mitreTactic || '');
  const asn = options?.asnLabel || ioc.geolocation?.asn || 'Unattributed ASN';
  const extractedAsn = asn.match(/AS\d+/i)?.[0] || 'AS-UNKNOWN';
  const country = options?.countryLabel || ioc.geolocation?.country || 'Unknown';
  const countryCode = options?.countryCode || ioc.geolocation?.countryCode || 'GL';
  const isNetworkIndicator = ioc.type === 'IPv4' || ioc.type === 'CIDR';
  const actorSlug = slugifyActor(ioc.threatActor);
  const cveList = ioc.cveReferences && ioc.cveReferences.length > 0 ? ioc.cveReferences : [];
  const cveSummary = cveList.length > 0 ? ` (${cveList.join(', ')})` : '';
  const nowIso = new Date().toISOString();

  const frameworkCrosswalk = resolveFrameworkCrosswalk(
    ioc.mitreTactic || mitreId,
    ioc.targetSector || '',
    ioc.type
  );

  const containmentCommand = isNetworkIndicator
    ? `nft add element inet aegis blocked_iocs { ${ioc.indicatorValue} } && pfctl -t aegis_block -T add ${ioc.indicatorValue}`
    : `aegis-edr quarantine --ioc "${ioc.indicatorValue}" && logcli query '{app="aegiscore-siem"} |= "${ioc.indicatorValue}"'`;

  const detectionRule = isNetworkIndicator
    ? `Suricata ${mitreId} Flow Rule + ${extractedAsn} Geofence + Loki |= "${ioc.indicatorValue}"`
    : `YARA-X / Falco eBPF LSM Rule + SIEM Loki |= "${ioc.indicatorValue}"`;

  const forensicTelemetryNotes = `${ioc.description} Observed via ${ioc.feedSource} (${ioc.confidenceScore}% confidence) linked to ${ioc.threatActor}${cveSummary} across ${asn} (${countryCode} · ${country}). Mapped to NIST CSF ${frameworkCrosswalk.nistCsfFunction} (${frameworkCrosswalk.nistCsfCategory}), NIST 800-53 [${frameworkCrosswalk.nist80053Controls.join(', ')}], and ${frameworkCrosswalk.ebiosRmWorkshop}.`;

  return {
    id: ioc.id,
    indicatorValue: ioc.indicatorValue,
    indicatorType: ioc.type,
    severity: normalizeSeverity(ioc.severity),
    threatActor: ioc.threatActor,
    feedSource: ioc.feedSource,
    mitreId,
    tactic,
    targetSector: ioc.targetSector || 'Enterprise Core Infrastructure',
    asn,
    country,
    countryCode,
    cveReferences: cveList,
    forensicTelemetryNotes,
    telemetryFingerprint: computeDeterministicFingerprint(
      `${ioc.id}|${ioc.indicatorValue}|${ioc.threatActor}|${ioc.feedSource}`
    ),
    confidenceScore: ioc.confidenceScore,
    firstSeenUtc: ioc.firstSeen,
    syncedAtUtc: nowIso,
    autoSynced: Boolean(options?.autoSynced),
    frameworkCrosswalk,
    redBrief: {
      vectorLabel: `${ioc.threatActor} — ${tactic} (${ioc.type})`,
      emulationCommand: `aegis-red-sim --authorized --ioc "${ioc.indicatorValue}" --actor ${actorSlug} --mitre ${mitreId} --dry-run`,
      status: 'PENDING',
      lastRunUtc: null,
    },
    blueBrief: {
      detectionRule,
      containmentCommand,
      status: 'MONITORING',
      mttdSeconds: null,
      mttcSeconds: null,
    },
    purpleBrief: {
      gapHypothesis: `Validate detection coverage & perimeter drop SLA for ${ioc.indicatorValue} (${extractedAsn}) targeting ${ioc.targetSector || 'critical enclaves'} [${frameworkCrosswalk.nistCsfCategory}].`,
      validationCriteria: `Confirm Red emulation triggers ${mitreId} alert in <3s and Blue containment satisfies NIST 800-53 ${frameworkCrosswalk.nist80053Controls.slice(0, 2).join('/')}.`,
      status: 'OPEN',
      verifiedAtUtc: null,
    },
  };
}

export function buildTriTeamBriefFromCve(input: {
  cveId: string;
  vendor: string;
  product: string;
  severity: string;
  threatActor: string;
  feedSource: string;
  mitreTactic: string;
  summary: string;
  recommendedAction: string;
  publishedDate: string;
}): TriTeamThreatBrief {
  const { mitreId, tactic } = extractMitreCode(input.mitreTactic || 'T1190');
  const actorSlug = slugifyActor(input.threatActor);
  const nowIso = new Date().toISOString();
  const frameworkCrosswalk = resolveFrameworkCrosswalk(
    input.mitreTactic || mitreId,
    `${input.vendor} ${input.product}`,
    'CVE'
  );

  return {
    id: `CVE-SYNC-${input.cveId}`,
    indicatorValue: input.cveId,
    indicatorType: 'CVE',
    severity: normalizeSeverity(input.severity),
    threatActor: input.threatActor,
    feedSource: input.feedSource,
    mitreId,
    tactic,
    targetSector: `${input.vendor} ${input.product}`,
    asn: 'Fleet-Wide Vulnerability Exposure',
    country: 'Global',
    countryCode: 'GL',
    cveReferences: [input.cveId],
    forensicTelemetryNotes: `${input.summary} Mitigation: ${input.recommendedAction} Mapped to NIST CSF ${frameworkCrosswalk.nistCsfCategory}, NIST 800-53 [${frameworkCrosswalk.nist80053Controls.join(', ')}], and ${frameworkCrosswalk.ebiosRmWorkshop}.`,
    telemetryFingerprint: computeDeterministicFingerprint(
      `${input.cveId}|${input.vendor}|${input.product}`
    ),
    confidenceScore: 95,
    firstSeenUtc: input.publishedDate,
    syncedAtUtc: nowIso,
    autoSynced: false,
    frameworkCrosswalk,
    redBrief: {
      vectorLabel: `${input.cveId} Exploitability Probe (${input.vendor} ${input.product})`,
      emulationCommand: `aegis-red-sim --authorized --cve ${input.cveId} --actor ${actorSlug} --mitre ${mitreId} --dry-run`,
      status: 'PENDING',
      lastRunUtc: null,
    },
    blueBrief: {
      detectionRule: `Virtual Patch IPS Signature (${input.cveId}) + Loki CVE Telemetry Watch`,
      containmentCommand: input.recommendedAction,
      status: 'MONITORING',
      mttdSeconds: null,
      mttcSeconds: null,
    },
    purpleBrief: {
      gapHypothesis: `Verify perimeter WAF/NGFW virtual patch blocks ${input.cveId} exploitation attempts against ${input.vendor} ${input.product}.`,
      validationCriteria: `Red Team dry-run probe is blocked at perimeter with alert correlation in SIEM (${frameworkCrosswalk.nistCsfCategory}).`,
      status: 'OPEN',
      verifiedAtUtc: null,
    },
  };
}

export function buildTriTeamBriefFromMitreTactic(
  tactic: MitreTacticFrameworkMapping
): TriTeamThreatBrief {
  const nowIso = new Date().toISOString();
  const frameworkCrosswalk: FrameworkCrosswalkSummary = {
    mitreMatrix: tactic.matrix,
    mitreTacticId: tactic.tacticId,
    mitreTacticName: tactic.nameEn,
    nistCsfFunction: tactic.nistCsfFunction,
    nistCsfCategory: tactic.nistCsfCategory,
    nistCsfLabel: tactic.nistCsfLabelEn,
    nist80053Controls: tactic.nist80053Controls,
    ebiosRmWorkshop: tactic.ebiosRmWorkshopEn,
    ebiosRmFocus: tactic.ebiosRmFocusEn,
  };

  return {
    id: `MITRE-${tactic.matrix}-${tactic.tacticId}`,
    indicatorValue: `${tactic.tacticId} (${tactic.sampleTechniques[0] || tactic.nameEn})`,
    indicatorType: `MITRE ${tactic.matrix}`,
    severity:
      tactic.nistCsfFunction === 'RS' || tactic.nistCsfFunction === 'RC' ? 'CRITICAL' : 'HIGH',
    threatActor: `ATT&CK ${tactic.matrix} Coverage Exercise`,
    feedSource: `MITRE ATT&CK ${tactic.matrix}`,
    mitreId: tactic.tacticId,
    tactic: tactic.nameEn,
    targetSector:
      tactic.matrix === 'ICS'
        ? 'Purdue OT / SCADA & Cyber-Physical Enclave'
        : tactic.matrix === 'MOBILE'
          ? 'Executive & Field Mobile / MDM Fleet'
          : 'Enterprise Sovereign Core & DMZ Perimeter',
    asn: `CSF ${tactic.nistCsfFunction} · ${tactic.nistCsfCategory}`,
    country: 'Multi-Enclave',
    countryCode: 'EU',
    cveReferences: [],
    forensicTelemetryNotes: `${tactic.ebiosRmFocusEn} Techniques: ${tactic.sampleTechniques.join(', ')}. NIST SP 800-53 Controls: ${tactic.nist80053Controls.join(', ')}.`,
    telemetryFingerprint: computeDeterministicFingerprint(
      `${tactic.matrix}|${tactic.tacticId}|${tactic.nameEn}`
    ),
    confidenceScore: 99,
    firstSeenUtc: nowIso,
    syncedAtUtc: nowIso,
    autoSynced: false,
    frameworkCrosswalk,
    redBrief: {
      vectorLabel: `${tactic.tacticId} — ${tactic.nameEn}`,
      emulationCommand: tactic.redEmulationHint,
      status: 'PENDING',
      lastRunUtc: null,
    },
    blueBrief: {
      detectionRule: tactic.blueDetectionControl,
      containmentCommand: `aegis-soar enforce --tactic ${tactic.tacticId} --controls ${tactic.nist80053Controls.join(',')}`,
      status: 'MONITORING',
      mttdSeconds: null,
      mttcSeconds: null,
    },
    purpleBrief: {
      gapHypothesis: tactic.purpleValidationGoal,
      validationCriteria: `Validated against NIST CSF ${tactic.nistCsfCategory}, NIST 800-53 (${tactic.nist80053Controls.join(', ')}), and ${tactic.ebiosRmWorkshopEn}.`,
      status: 'OPEN',
      verifiedAtUtc: null,
    },
  };
}

export function loadTriTeamBriefs(): TriTeamThreatBrief[] {
  if (typeof window === 'undefined') return SEEDED_TRI_TEAM_BRIEFS;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(SEEDED_TRI_TEAM_BRIEFS));
      return SEEDED_TRI_TEAM_BRIEFS;
    }
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return (parsed as TriTeamThreatBrief[]).map(ensureCrosswalk);
    }
    return SEEDED_TRI_TEAM_BRIEFS;
  } catch {
    return SEEDED_TRI_TEAM_BRIEFS;
  }
}

function persistAndNotify(briefs: TriTeamThreatBrief[]): TriTeamThreatBrief[] {
  const trimmed = briefs.slice(0, MAX_BRIEFS);
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(trimmed));
    } catch {
      // Ignore storage quota errors
    }
    window.dispatchEvent(new CustomEvent(SYNC_EVENT, { detail: { count: trimmed.length } }));
  }
  return trimmed;
}

export function publishIocToTriTeams(brief: TriTeamThreatBrief): TriTeamThreatBrief[] {
  const current = loadTriTeamBriefs();
  const normalizedBrief = ensureCrosswalk(brief);
  const existing = current.find((b) => b.id === normalizedBrief.id);
  const merged: TriTeamThreatBrief = existing
    ? {
        ...normalizedBrief,
        syncedAtUtc: new Date().toISOString(),
        redBrief: existing.redBrief.status === 'EMULATED' ? existing.redBrief : normalizedBrief.redBrief,
        blueBrief: existing.blueBrief.status !== 'MONITORING' ? existing.blueBrief : normalizedBrief.blueBrief,
        purpleBrief:
          existing.purpleBrief.status === 'GAP_CLOSED' ? existing.purpleBrief : normalizedBrief.purpleBrief,
      }
    : normalizedBrief;

  const next = [merged, ...current.filter((b) => b.id !== normalizedBrief.id)];
  return persistAndNotify(next);
}

export function publishBatchToTriTeams(briefs: TriTeamThreatBrief[]): TriTeamThreatBrief[] {
  if (briefs.length === 0) return loadTriTeamBriefs();
  const current = loadTriTeamBriefs();
  const byId = new Map<string, TriTeamThreatBrief>();
  for (const item of current) {
    byId.set(item.id, item);
  }
  const nowIso = new Date().toISOString();
  const incomingIds = new Set<string>();
  const freshOrdered: TriTeamThreatBrief[] = [];

  for (const rawBrief of briefs) {
    const brief = ensureCrosswalk(rawBrief);
    incomingIds.add(brief.id);
    const existing = byId.get(brief.id);
    freshOrdered.push(
      existing
        ? {
            ...brief,
            syncedAtUtc: nowIso,
            redBrief: existing.redBrief.status === 'EMULATED' ? existing.redBrief : brief.redBrief,
            blueBrief:
              existing.blueBrief.status !== 'MONITORING' ? existing.blueBrief : brief.blueBrief,
            purpleBrief:
              existing.purpleBrief.status === 'GAP_CLOSED'
                ? existing.purpleBrief
                : brief.purpleBrief,
          }
        : { ...brief, syncedAtUtc: nowIso }
    );
  }

  const remaining = current.filter((item) => !incomingIds.has(item.id));
  return persistAndNotify([...freshOrdered, ...remaining]);
}

export function updateTriTeamBriefStatus(
  id: string,
  updater: (brief: TriTeamThreatBrief) => TriTeamThreatBrief
): TriTeamThreatBrief[] {
  const current = loadTriTeamBriefs();
  let changed = false;
  const next = current.map((item) => {
    if (item.id !== id) return item;
    changed = true;
    return ensureCrosswalk(updater(item));
  });
  if (!changed) return current;
  return persistAndNotify(next);
}

export function useTriTeamThreatSync() {
  const [briefs, setBriefs] = useState<TriTeamThreatBrief[]>(() => loadTriTeamBriefs());

  useEffect(() => {
    const refresh = () => setBriefs(loadTriTeamBriefs());
    window.addEventListener(SYNC_EVENT, refresh);
    window.addEventListener('storage', refresh);
    return () => {
      window.removeEventListener(SYNC_EVENT, refresh);
      window.removeEventListener('storage', refresh);
    };
  }, []);

  const syncBrief = useCallback((brief: TriTeamThreatBrief) => {
    setBriefs(publishIocToTriTeams(brief));
  }, []);

  const syncBatch = useCallback((incoming: TriTeamThreatBrief[]) => {
    setBriefs(publishBatchToTriTeams(incoming));
  }, []);

  const updateBrief = useCallback(
    (id: string, updater: (brief: TriTeamThreatBrief) => TriTeamThreatBrief) => {
      setBriefs(updateTriTeamBriefStatus(id, updater));
    },
    []
  );

  return {
    briefs,
    syncBrief,
    syncBatch,
    updateBrief,
  };
}
