import type { EdrFimEvent, EdrSensor, ThreatIntelIoc } from '../types/security';

export type TlpMarking = 'TLP:RED' | 'TLP:AMBER+STRICT' | 'TLP:AMBER' | 'TLP:GREEN' | 'TLP:CLEAR';

export type ThreatExportFormat = 'MISP_EVENT' | 'STIX_21_BUNDLE' | 'TAXII_21_ENVELOPE';

export interface ThreatSharingGeneratorOptions {
  tlpMarking: TlpMarking;
  minConfidence: number;
  onlyVerifiedFeeds: boolean;
  taxiiCollectionId: string;
  taxiiApiRoot: string;
  mispEventInfo: string;
  orgName: string;
}

export const DEFAULT_THREAT_SHARING_OPTIONS: ThreatSharingGeneratorOptions = {
  tlpMarking: 'TLP:AMBER+STRICT',
  minConfidence: 80,
  onlyVerifiedFeeds: true,
  taxiiCollectionId: 'aegiscore-verified-iocs-prod',
  taxiiApiRoot: 'https://taxii.aegiscore.internal/taxii2',
  mispEventInfo: 'AegisCore Verified Cross-Border Perimeter & APT Indicator Package',
  orgName: 'AegisCore Sovereign Cyber Defense SOC',
};

const TLP_STIX_MARKING_IDS: Record<TlpMarking, { id: string; name: string; tag: string }> = {
  'TLP:RED': {
    id: 'marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1',
    name: 'TLP:RED',
    tag: 'tlp:red',
  },
  'TLP:AMBER+STRICT': {
    id: 'marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003',
    name: 'TLP:AMBER+STRICT',
    tag: 'tlp:amber+strict',
  },
  'TLP:AMBER': {
    id: 'marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421',
    name: 'TLP:AMBER',
    tag: 'tlp:amber',
  },
  'TLP:GREEN': {
    id: 'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb',
    name: 'TLP:GREEN',
    tag: 'tlp:green',
  },
  'TLP:CLEAR': {
    id: 'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487',
    name: 'TLP:CLEAR',
    tag: 'tlp:clear',
  },
};

function deterministicUuid(seed: string): string {
  let h1 = 0xdeadbeef ^ seed.length;
  let h2 = 0x41c6ce57 ^ seed.length;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const part = (n: number, len: number) =>
    (Math.abs(n) >>> 0).toString(16).padStart(8, '0').slice(0, len);
  const a = part(h1, 8);
  const b = part(h2, 4);
  const c = `4${part(h1 ^ h2, 3)}`;
  const d = `8${part(h1 + h2, 3)}`;
  const e = `${part(Math.imul(h1, 31), 6)}${part(Math.imul(h2, 17), 6)}`;
  return `${a}-${b}-${c}-${d}-${e}`;
}

export function filterVerifiedIndicators(
  iocs: ThreatIntelIoc[],
  minConfidence = 80,
  onlyVerifiedFeeds = true
): ThreatIntelIoc[] {
  const authoritativeFeeds = new Set([
    'CISA KEV',
    'MISP CIRCL',
    'AlienVault OTX',
    'Abuse.ch Feodo',
    'Spamhaus DROP',
    'CERT-EU',
    'ANSSI CERT-FR',
    'FS-ISAC',
  ]);

  return iocs.filter((ioc) => {
    if (ioc.confidenceScore < minConfidence) return false;
    if (onlyVerifiedFeeds) {
      return (
        authoritativeFeeds.has(ioc.feedSource) ||
        ioc.confidenceScore >= 85
      );
    }
    return true;
  });
}

function mapIocTypeToMisp(type: ThreatIntelIoc['type']): { category: string; mispType: string } {
  switch (type) {
    case 'IPv4':
      return { category: 'Network activity', mispType: 'ip-src' };
    case 'CIDR':
      return { category: 'Network activity', mispType: 'ip-src' };
    case 'Domain':
      return { category: 'Network activity', mispType: 'domain' };
    case 'SHA-256':
      return { category: 'Payload delivery', mispType: 'sha256' };
    case 'CVE':
      return { category: 'External analysis', mispType: 'vulnerability' };
    default:
      return { category: 'Network activity', mispType: 'text' };
  }
}

function buildStixPattern(ioc: ThreatIntelIoc): string {
  const escaped = ioc.indicatorValue.replace(/'/g, "\\'");
  switch (ioc.type) {
    case 'IPv4':
    case 'CIDR':
      return `[ipv4-addr:value = '${escaped}']`;
    case 'Domain':
      return `[domain-name:value = '${escaped}']`;
    case 'SHA-256':
      return `[file:hashes.'SHA-256' = '${escaped}']`;
    case 'CVE':
      return `[vulnerability:name = '${escaped}']`;
    default:
      return `[x-aegiscore-indicator:value = '${escaped}']`;
  }
}

export function buildMispEventPayload(
  iocs: ThreatIntelIoc[],
  options: ThreatSharingGeneratorOptions
) {
  const verified = filterVerifiedIndicators(
    iocs,
    options.minConfidence,
    options.onlyVerifiedFeeds
  );
  const nowIso = new Date().toISOString();
  const nowUnix = String(Math.floor(Date.now() / 1000));
  const tlpMeta = TLP_STIX_MARKING_IDS[options.tlpMarking];
  const hasCritical = verified.some((i) => i.severity === 'critical');

  const attributes = verified.flatMap((ioc) => {
    const { category, mispType } = mapIocTypeToMisp(ioc.type);
    const baseAttr = {
      uuid: deterministicUuid(`misp-attr-${ioc.id}-${ioc.indicatorValue}`),
      type: mispType,
      category,
      value: ioc.indicatorValue,
      to_ids: ioc.severity === 'critical' || ioc.severity === 'high',
      timestamp: nowUnix,
      distribution: '5',
      comment: `[${ioc.feedSource}] ${ioc.threatActor} | ${ioc.mitreTactic} | Confidence: ${ioc.confidenceScore}% | ASN: ${ioc.geolocation?.asn || 'N/A'} (${ioc.geolocation?.countryCode || 'XX'}) — ${ioc.description}`,
      Tag: [
        { name: tlpMeta.tag },
        { name: `aegiscore:severity="${ioc.severity}"` },
        { name: `aegiscore:confidence="${ioc.confidenceScore}"` },
      ],
    };

    const cveAttrs = (ioc.cveReferences || []).map((cve) => ({
      uuid: deterministicUuid(`misp-cve-${ioc.id}-${cve}`),
      type: 'vulnerability',
      category: 'External analysis',
      value: cve,
      to_ids: false,
      timestamp: nowUnix,
      distribution: '5',
      comment: `Associated CVE for ${ioc.indicatorValue} (${ioc.threatActor})`,
      Tag: [{ name: tlpMeta.tag }],
    }));

    return [baseAttr, ...cveAttrs];
  });

  return {
    Event: {
      uuid: deterministicUuid(`misp-event-${nowIso.slice(0, 10)}-${verified.length}`),
      info: options.mispEventInfo,
      date: nowIso.slice(0, 10),
      timestamp: nowUnix,
      publish_timestamp: nowUnix,
      published: true,
      analysis: '2', // Completed
      threat_level_id: hasCritical ? '1' : '2', // 1 = High, 2 = Medium
      distribution: '1', // This community only
      Orgc: {
        name: options.orgName,
        uuid: deterministicUuid(`org-${options.orgName}`),
      },
      Tag: [
        { name: tlpMeta.tag },
        { name: 'misp-galaxy:mitre-attack-pattern' },
        { name: 'aegiscore:verified-indicators="true"' },
        { name: `aegiscore:min-confidence="${options.minConfidence}"` },
      ],
      attribute_count: String(attributes.length),
      Attribute: attributes,
    },
  };
}

export function buildStix21BundlePayload(
  iocs: ThreatIntelIoc[],
  options: ThreatSharingGeneratorOptions
) {
  const verified = filterVerifiedIndicators(
    iocs,
    options.minConfidence,
    options.onlyVerifiedFeeds
  );
  const nowIso = new Date().toISOString();
  const tlpMeta = TLP_STIX_MARKING_IDS[options.tlpMarking];
  const identityId = `identity--${deterministicUuid(`identity-${options.orgName}`)}`;

  const identityObj = {
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: nowIso,
    modified: nowIso,
    name: options.orgName,
    identity_class: 'organization',
    sectors: ['financial-services', 'telecommunications', 'defense', 'energy'],
  };

  const markingObj = {
    type: 'marking-definition',
    spec_version: '2.1',
    id: tlpMeta.id,
    created: '2022-10-01T00:00:00.000Z',
    definition_type: 'tlp',
    name: tlpMeta.name,
    definition: {
      tlp: tlpMeta.tag.replace('tlp:', ''),
    },
  };

  const actorMap = new Map<string, string>();
  const actorObjects: Record<string, unknown>[] = [];
  const indicatorObjects: Record<string, unknown>[] = [];
  const relationshipObjects: Record<string, unknown>[] = [];

  verified.forEach((ioc) => {
    const actorName = ioc.threatActor || 'Unattributed Intrusion Cluster';
    let actorId = actorMap.get(actorName);
    if (!actorId) {
      actorId = `threat-actor--${deterministicUuid(`actor-${actorName}`)}`;
      actorMap.set(actorName, actorId);
      actorObjects.push({
        type: 'threat-actor',
        spec_version: '2.1',
        id: actorId,
        created: nowIso,
        modified: nowIso,
        name: actorName,
        created_by_ref: identityId,
        object_marking_refs: [tlpMeta.id],
        threat_actor_types: ['nation-state', 'crime-syndicate'],
      });
    }

    const indicatorId = `indicator--${deterministicUuid(`ind-${ioc.id}-${ioc.indicatorValue}`)}`;
    indicatorObjects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created: ioc.firstSeen || nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      object_marking_refs: [tlpMeta.id],
      name: `${actorName} — ${ioc.indicatorValue}`,
      description: ioc.description,
      indicator_types: ['malicious-activity', 'compromised'],
      pattern: buildStixPattern(ioc),
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: ioc.firstSeen || nowIso,
      confidence: ioc.confidenceScore,
      labels: [ioc.feedSource, ioc.severity, ioc.mitreTactic, 'aegiscore-verified'],
      external_references: (ioc.cveReferences || []).map((cve) => ({
        source_name: 'cve',
        external_id: cve,
      })),
      extensions: {
        'extension-definition--aegiscore-geo-asn': {
          asn: ioc.geolocation?.asn || null,
          country: ioc.geolocation?.country || null,
          country_code: ioc.geolocation?.countryCode || null,
          city: ioc.geolocation?.city || null,
          target_sector: ioc.targetSector,
        },
      },
    });

    relationshipObjects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${deterministicUuid(`rel-${indicatorId}-${actorId}`)}`,
      created: nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      object_marking_refs: [tlpMeta.id],
      relationship_type: 'indicates',
      source_ref: indicatorId,
      target_ref: actorId,
    });
  });

  return {
    type: 'bundle',
    id: `bundle--${deterministicUuid(`stix-bundle-${nowIso.slice(0, 13)}-${verified.length}`)}`,
    spec_version: '2.1',
    objects: [identityObj, markingObj, ...actorObjects, ...indicatorObjects, ...relationshipObjects],
  };
}

export function buildTaxii21EnvelopePayload(
  iocs: ThreatIntelIoc[],
  options: ThreatSharingGeneratorOptions
) {
  const bundle = buildStix21BundlePayload(iocs, options);
  return {
    more: false,
    next: undefined,
    x_taxii_headers: {
      'Content-Type': 'application/taxii+json;version=2.1',
      Accept: 'application/taxii+json;version=2.1',
      'X-TAXII-Collection-ID': options.taxiiCollectionId,
      'X-TAXII-Endpoint': `${options.taxiiApiRoot}/collections/${options.taxiiCollectionId}/objects/`,
    },
    objects: bundle.objects,
  };
}

export function buildTaxiiPushCurlCommand(options: ThreatSharingGeneratorOptions, filename: string): string {
  return [
    `curl -X POST "${options.taxiiApiRoot}/collections/${options.taxiiCollectionId}/objects/" \\`,
    `  -H "Accept: application/taxii+json;version=2.1" \\`,
    `  -H "Content-Type: application/taxii+json;version=2.1" \\`,
    `  -H "Authorization: Bearer $AEGIS_TAXII_API_TOKEN" \\`,
    `  --data-binary @${filename}`,
  ].join('\n');
}

export function buildMispPushCurlCommand(filename: string): string {
  return [
    `curl -X POST "https://misp.aegiscore.internal/events/add" \\`,
    `  -H "Accept: application/json" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -H "Authorization: $AEGIS_MISP_API_KEY" \\`,
    `  --data-binary @${filename}`,
  ].join('\n');
}

export interface Stix21UnifiedBundleStats {
  totalObjects: number;
  activeIndicatorsCount: number;
  fimAnomaliesCount: number;
  sensorCount: number;
  threatActorCount: number;
}

export interface Stix21UnifiedBundleResult {
  bundle: {
    type: 'bundle';
    id: string;
    spec_version: '2.1';
    objects: Record<string, unknown>[];
  };
  stats: Stix21UnifiedBundleStats;
}

function escapeStixLiteral(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

/**
 * Generates a complete OASIS STIX 2.1 JSON bundle containing ALL active threat
 * intelligence indicators AND ALL File Integrity Monitoring (FIM) anomalies
 * observed across monitored EDR/XDR hosts (as STIX 2.1 file SCOs, observed-data,
 * indicators, infrastructure hosts, and relationship objects).
 */
export function buildStix21BundleWithFimAnomalies(
  activeIocs: ThreatIntelIoc[],
  edrSensors: EdrSensor[],
  options: ThreatSharingGeneratorOptions = {
    ...DEFAULT_THREAT_SHARING_OPTIONS,
    minConfidence: 0,
    onlyVerifiedFeeds: false,
  }
): Stix21UnifiedBundleResult {
  const nowIso = new Date().toISOString();
  const tlpMeta = TLP_STIX_MARKING_IDS[options.tlpMarking];
  const identityId = `identity--${deterministicUuid(`identity-${options.orgName}`)}`;

  const identityObj = {
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: nowIso,
    modified: nowIso,
    name: options.orgName,
    identity_class: 'organization',
    sectors: ['financial-services', 'telecommunications', 'defense', 'energy'],
  };

  const markingObj = {
    type: 'marking-definition',
    spec_version: '2.1',
    id: tlpMeta.id,
    created: '2022-10-01T00:00:00.000Z',
    definition_type: 'tlp',
    name: tlpMeta.name,
    definition: {
      tlp: tlpMeta.tag.replace('tlp:', ''),
    },
  };

  const actorMap = new Map<string, string>();
  const actorObjects: Record<string, unknown>[] = [];
  const indicatorObjects: Record<string, unknown>[] = [];
  const fimObjects: Record<string, unknown>[] = [];
  const relationshipObjects: Record<string, unknown>[] = [];

  // 1. All Active Threat Intelligence Indicators
  activeIocs.forEach((ioc) => {
    const actorName = ioc.threatActor || 'Unattributed Intrusion Cluster';
    let actorId = actorMap.get(actorName);
    if (!actorId) {
      actorId = `threat-actor--${deterministicUuid(`actor-${actorName}`)}`;
      actorMap.set(actorName, actorId);
      actorObjects.push({
        type: 'threat-actor',
        spec_version: '2.1',
        id: actorId,
        created: nowIso,
        modified: nowIso,
        name: actorName,
        created_by_ref: identityId,
        object_marking_refs: [tlpMeta.id],
        threat_actor_types: ['nation-state', 'crime-syndicate'],
      });
    }

    const indicatorId = `indicator--${deterministicUuid(`active-ind-${ioc.id}-${ioc.indicatorValue}`)}`;
    indicatorObjects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created: ioc.firstSeen || nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      object_marking_refs: [tlpMeta.id],
      name: `${actorName} — ${ioc.indicatorValue}`,
      description: ioc.description,
      indicator_types: ['malicious-activity', 'compromised'],
      pattern: buildStixPattern(ioc),
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: ioc.firstSeen || nowIso,
      confidence: ioc.confidenceScore,
      labels: [ioc.feedSource, ioc.severity, ioc.mitreTactic, 'aegiscore-active-indicator'],
      external_references: (ioc.cveReferences || []).map((cve) => ({
        source_name: 'cve',
        external_id: cve,
      })),
      extensions: {
        'extension-definition--aegiscore-geo-asn': {
          asn: ioc.geolocation?.asn || null,
          country: ioc.geolocation?.country || null,
          country_code: ioc.geolocation?.countryCode || null,
          city: ioc.geolocation?.city || null,
          target_sector: ioc.targetSector,
        },
      },
    });

    relationshipObjects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${deterministicUuid(`rel-ind-${indicatorId}-${actorId}`)}`,
      created: nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      object_marking_refs: [tlpMeta.id],
      relationship_type: 'indicates',
      source_ref: indicatorId,
      target_ref: actorId,
    });
  });

  // 2. All File Integrity Monitoring (FIM) Anomalies across EDR/XDR Sensors
  let fimAnomaliesCount = 0;
  const affectedSensorIds = new Set<string>();

  edrSensors.forEach((sensor) => {
    const anomalies: EdrFimEvent[] = (sensor.fimEvents || []).filter(
      (evt) => evt.changeType !== 'VERIFIED'
    );
    if (anomalies.length === 0) return;

    affectedSensorIds.add(sensor.id);
    const infraId = `infrastructure--${deterministicUuid(`fim-host-${sensor.id}-${sensor.hostname}`)}`;
    fimObjects.push({
      type: 'infrastructure',
      spec_version: '2.1',
      id: infraId,
      created: nowIso,
      modified: nowIso,
      created_by_ref: identityId,
      object_marking_refs: [tlpMeta.id],
      name: sensor.hostname,
      description: `Monitored ${sensor.os} host (${sensor.ip}) running ${sensor.kernelEngine} (${sensor.agentVersion}).`,
      infrastructure_types: ['workstation', 'hosting-target-lists'],
      labels: [sensor.os, sensor.status, 'aegiscore-edr-fim-host'],
    });

    anomalies.forEach((fim) => {
      fimAnomaliesCount += 1;
      const cleanHash = fim.observedHash.replace(/^sha256:/i, '').trim();
      const baseHash = fim.baselineHash.replace(/^sha256:/i, '').trim();
      const fileName = fim.path.split('/').pop() || fim.path;
      const fileScoId = `file--${deterministicUuid(`fim-file-${sensor.id}-${fim.id}-${fim.path}`)}`;
      const observedId = `observed-data--${deterministicUuid(`fim-obs-${sensor.id}-${fim.id}`)}`;
      const fimIndicatorId = `indicator--${deterministicUuid(`fim-ind-${sensor.id}-${fim.id}`)}`;
      const observedTimestamp =
        fim.timestamp && fim.timestamp.includes('T') ? fim.timestamp : nowIso;

      // STIX 2.1 File Cyber-Observable Object
      fimObjects.push({
        type: 'file',
        spec_version: '2.1',
        id: fileScoId,
        name: fileName,
        hashes: {
          'SHA-256': cleanHash,
        },
        extensions: {
          'extension-definition--aegiscore-fim-anomaly': {
            fim_event_id: fim.id,
            full_path: fim.path,
            change_type: fim.changeType,
            baseline_sha256: baseHash,
            observed_sha256: cleanHash,
            modified_by: fim.modifiedBy,
            severity: fim.severity,
            remediated: Boolean(fim.remediated),
            sensor_id: sensor.id,
            sensor_hostname: sensor.hostname,
            sensor_os: sensor.os,
          },
        },
      });

      // STIX 2.1 Observed Data referencing the modified File SCO
      fimObjects.push({
        type: 'observed-data',
        spec_version: '2.1',
        id: observedId,
        created: nowIso,
        modified: nowIso,
        created_by_ref: identityId,
        object_marking_refs: [tlpMeta.id],
        first_observed: observedTimestamp,
        last_observed: observedTimestamp,
        number_observed: 1,
        object_refs: [fileScoId],
        labels: ['fim-anomaly', fim.changeType.toLowerCase(), fim.severity],
      });

      // STIX 2.1 Indicator for the FIM Hash / Path Anomaly
      const escapedPath = escapeStixLiteral(fim.path);
      const escapedHash = escapeStixLiteral(cleanHash);
      fimObjects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: fimIndicatorId,
        created: observedTimestamp,
        modified: nowIso,
        created_by_ref: identityId,
        object_marking_refs: [tlpMeta.id],
        name: `FIM ${fim.changeType}: ${fim.path} on ${sensor.hostname}`,
        description: `File Integrity Monitoring detected ${fim.changeType} on ${fim.path} (host ${sensor.hostname}, ${sensor.os}) by ${fim.modifiedBy}. Baseline SHA-256 ${baseHash} drifted to ${cleanHash}.`,
        indicator_types: ['anomalous-activity', 'compromised'],
        pattern: `[file:hashes.'SHA-256' = '${escapedHash}' OR file:name = '${escapeStixLiteral(fileName)}']`,
        pattern_type: 'stix',
        pattern_version: '2.1',
        valid_from: observedTimestamp,
        confidence: fim.severity === 'critical' ? 98 : fim.severity === 'high' ? 92 : 84,
        labels: [
          'fim-anomaly',
          fim.changeType,
          fim.severity,
          fim.remediated ? 'remediated' : 'unremediated',
          `path:${escapedPath}`,
        ],
      });

      relationshipObjects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${deterministicUuid(`rel-fim-host-${fimIndicatorId}-${infraId}`)}`,
        created: nowIso,
        modified: nowIso,
        created_by_ref: identityId,
        object_marking_refs: [tlpMeta.id],
        relationship_type: 'based-on',
        source_ref: fimIndicatorId,
        target_ref: observedId,
      });

      relationshipObjects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${deterministicUuid(`rel-fim-infra-${fimIndicatorId}-${infraId}`)}`,
        created: nowIso,
        modified: nowIso,
        created_by_ref: identityId,
        object_marking_refs: [tlpMeta.id],
        relationship_type: 'related-to',
        source_ref: fimIndicatorId,
        target_ref: infraId,
      });
    });
  });

  const allObjects = [
    identityObj,
    markingObj,
    ...actorObjects,
    ...indicatorObjects,
    ...fimObjects,
    ...relationshipObjects,
  ];

  return {
    bundle: {
      type: 'bundle',
      id: `bundle--${deterministicUuid(`stix-active-fim-${nowIso.slice(0, 16)}-${activeIocs.length}-${fimAnomaliesCount}`)}`,
      spec_version: '2.1',
      objects: allObjects,
    },
    stats: {
      totalObjects: allObjects.length,
      activeIndicatorsCount: activeIocs.length,
      fimAnomaliesCount,
      sensorCount: affectedSensorIds.size,
      threatActorCount: actorObjects.length,
    },
  };
}

