import { ThreatIntelIoc } from '../types/security';
import { INITIAL_HIGH_RISK_EE_SEA_ASNS } from '../data/asnGeofencingCatalog';

export interface AsnReputationProfile {
  asnCode: string;
  hasAsn: boolean;
  reputationScore: number; // 0 (severely abused) -> 100 (clean)
  abuseIndex: number; // 100 - reputationScore
  tier: 'CRITICAL_ABUSE' | 'HIGH_RISK' | 'SUSPICIOUS' | 'GUARDED';
  tierLabelEn: string;
  tierLabelFr: string;
  rir: 'RIPE NCC' | 'ARIN' | 'APNIC' | 'LACNIC' | 'AFRINIC' | 'NVD / CISA';
  abuseEmail: string;
  abuseLookupUrl: string;
  abuseLookupLabelEn: string;
  abuseLookupLabelFr: string;
  barFillClass: string;
  scoreTextClass: string;
  activeFeedHits: number;
}

interface KnownAsnMeta {
  baseReputation: number;
  rir: AsnReputationProfile['rir'];
  abuseEmail: string;
}

const KNOWN_ASN_CATALOG: Record<string, KnownAsnMeta> = {
  AS24940: { baseReputation: 46, rir: 'RIPE NCC', abuseEmail: 'abuse@hetzner.com' },
  AS60729: { baseReputation: 19, rir: 'RIPE NCC', abuseEmail: 'abuse@zappiehost.com' },
  AS2514: { baseReputation: 72, rir: 'APNIC', abuseEmail: 'abuse@ntt.net' },
  AS16509: { baseReputation: 68, rir: 'ARIN', abuseEmail: 'abuse@amazonaws.com' },
  AS45102: { baseReputation: 38, rir: 'APNIC', abuseEmail: 'anti-spam@list.alibaba-inc.com' },
  AS13030: { baseReputation: 74, rir: 'RIPE NCC', abuseEmail: 'abuse@init7.net' },
  AS3462: { baseReputation: 62, rir: 'APNIC', abuseEmail: 'abuse@hinet.net' },
  AS20860: { baseReputation: 66, rir: 'RIPE NCC', abuseEmail: 'abuse@iomart.com' },
  AS209588: { baseReputation: 14, rir: 'RIPE NCC', abuseEmail: 'abuse@flyservers.com' },
  AS14061: { baseReputation: 58, rir: 'ARIN', abuseEmail: 'abuse@digitalocean.com' },
  AS13335: { baseReputation: 84, rir: 'ARIN', abuseEmail: 'abuse@cloudflare.com' },
  AS4134: { baseReputation: 32, rir: 'APNIC', abuseEmail: 'anti-spam@ns.chinanet.cn.net' },
  AS197695: { baseReputation: 18, rir: 'RIPE NCC', abuseEmail: 'abuse@reg.ru' },
  AS202425: { baseReputation: 15, rir: 'RIPE NCC', abuseEmail: 'abuse@ipvolume.net' },
  AS1299: { baseReputation: 86, rir: 'RIPE NCC', abuseEmail: 'abuse@arelion.com' },
  AS3356: { baseReputation: 82, rir: 'ARIN', abuseEmail: 'abuse@lumen.com' },
  AS174: { baseReputation: 78, rir: 'ARIN', abuseEmail: 'abuse@cogentco.com' },
  AS9002: { baseReputation: 44, rir: 'RIPE NCC', abuseEmail: 'abuse@retn.net' },
};

const HIGH_RISK_CATALOG_MAP = new Map(
  INITIAL_HIGH_RISK_EE_SEA_ASNS.map((entry) => [entry.asn.toUpperCase(), entry])
);

function inferRirFromCountry(countryCode?: string): AsnReputationProfile['rir'] {
  const cc = (countryCode || '').toUpperCase();
  if (['US', 'CA', 'PR'].includes(cc)) return 'ARIN';
  if (['JP', 'CN', 'SG', 'TW', 'KR', 'HK', 'AU', 'IN', 'VN', 'TH', 'ID', 'MY', 'PH', 'KH'].includes(cc)) {
    return 'APNIC';
  }
  if (['BR', 'AR', 'CL', 'CO', 'MX', 'PE'].includes(cc)) return 'LACNIC';
  if (['ZA', 'NG', 'KE', 'EG', 'MA'].includes(cc)) return 'AFRINIC';
  return 'RIPE NCC';
}

function buildFallbackAbuseEmail(asnLabel: string, asnCode: string, rir: AsnReputationProfile['rir']): string {
  const parenMatch = asnLabel.match(/\(([^)]+)\)/);
  const rawOrg = (parenMatch ? parenMatch[1] : asnLabel)
    .replace(/AS\d+/gi, '')
    .replace(/\b(inc|llc|ltd|gmbh|sa|s\.a\.|corp|corporation|limited|online|services|cloud|backbone|global|transit|group|communications|network|networks)\b/gi, '')
    .trim();
  const slug = rawOrg
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '')
    .slice(0, 18);
  if (slug.length >= 3) {
    return `abuse@${slug}.net`;
  }
  if (rir === 'ARIN') return `arin-abuse@${asnCode.toLowerCase()}.net`;
  if (rir === 'APNIC') return `apnic-abuse@${asnCode.toLowerCase()}.net`;
  return `abuse@${asnCode.toLowerCase()}.ripe.net`;
}

export function resolveAsnReputationProfile(
  ioc: ThreatIntelIoc,
  allIocs: ThreatIntelIoc[]
): AsnReputationProfile {
  const rawAsn = ioc.geolocation?.asn || '';
  const asnMatch = rawAsn.match(/AS(\d+)/i);
  const hasAsn = Boolean(asnMatch);
  const asnCode = asnMatch ? `AS${asnMatch[1]}` : ioc.type === 'CVE' ? 'ADVISORY' : 'UNATTRIBUTED';

  const activeFeedHits = hasAsn
    ? allIocs.filter((item) => (item.geolocation?.asn || '').toUpperCase().includes(asnCode)).length
    : 1;

  const severityPenalty =
    ioc.severity === 'critical' ? 22 : ioc.severity === 'high' ? 14 : ioc.severity === 'medium' ? 7 : 2;
  const confidencePenalty = Math.round((ioc.confidenceScore - 50) * 0.24);
  const densityPenalty = Math.min(18, Math.max(0, activeFeedHits - 1) * 7);

  let reputationScore: number;
  let rir: AsnReputationProfile['rir'];
  let abuseEmail: string;
  let abuseLookupUrl: string;
  let abuseLookupLabelEn: string;
  let abuseLookupLabelFr: string;

  if (hasAsn) {
    const known = KNOWN_ASN_CATALOG[asnCode];
    const highRiskEntry = HIGH_RISK_CATALOG_MAP.get(asnCode);
    rir = known?.rir || inferRirFromCountry(ioc.geolocation?.countryCode);

    if (highRiskEntry) {
      const base = Math.max(8, 100 - highRiskEntry.abuseScore);
      reputationScore = Math.max(5, Math.min(92, base - Math.round(densityPenalty * 0.5)));
    } else if (known) {
      reputationScore = Math.max(
        6,
        Math.min(95, known.baseReputation - Math.round(severityPenalty * 0.65) - densityPenalty)
      );
    } else {
      const asnNum = parseInt(asnMatch![1], 10) || 1000;
      const deterministicBaseline = 56 + ((asnNum * 7) % 24);
      reputationScore = Math.max(
        8,
        Math.min(94, deterministicBaseline - severityPenalty - confidencePenalty - densityPenalty)
      );
    }

    abuseEmail = known?.abuseEmail || buildFallbackAbuseEmail(rawAsn, asnCode, rir);
    abuseLookupUrl = `https://stat.ripe.net/widget/abuse-contact-finder#w.resource=${encodeURIComponent(asnCode)}`;
    abuseLookupLabelEn = 'Abuse Contact Lookup';
    abuseLookupLabelFr = 'Contact Abus RIR';
  } else {
    rir = 'NVD / CISA';
    reputationScore = Math.max(
      10,
      Math.min(88, 60 - severityPenalty - Math.max(0, confidencePenalty))
    );
    const isCisa = ioc.feedSource === 'CISA KEV' || rawAsn.toUpperCase().includes('CISA');
    const cveRef = ioc.cveReferences[0] || (ioc.type === 'CVE' ? ioc.indicatorValue : '');
    abuseEmail = isCisa ? 'cert@cisa.dhs.gov' : 'security@cert.europa.eu';
    abuseLookupUrl = cveRef
      ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveRef)}`
      : 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
    abuseLookupLabelEn = cveRef ? 'CERT / NVD Advisory' : 'CISA Contact Lookup';
    abuseLookupLabelFr = cveRef ? 'Avis CERT / NVD' : 'Contact CERT / CISA';
  }

  let tier: AsnReputationProfile['tier'];
  let tierLabelEn: string;
  let tierLabelFr: string;
  let barFillClass: string;
  let scoreTextClass: string;

  if (reputationScore <= 30) {
    tier = 'CRITICAL_ABUSE';
    tierLabelEn = 'Severe Abuse';
    tierLabelFr = 'Abus Critique';
    barFillClass = 'bg-gradient-to-r from-rose-600 to-rose-400';
    scoreTextClass = 'text-rose-300';
  } else if (reputationScore <= 55) {
    tier = 'HIGH_RISK';
    tierLabelEn = 'High Abuse';
    tierLabelFr = 'Risque Élevé';
    barFillClass = 'bg-gradient-to-r from-amber-600 to-amber-400';
    scoreTextClass = 'text-amber-300';
  } else if (reputationScore <= 74) {
    tier = 'SUSPICIOUS';
    tierLabelEn = 'Mixed / Watch';
    tierLabelFr = 'Surveillance';
    barFillClass = 'bg-gradient-to-r from-sky-600 to-cyan-400';
    scoreTextClass = 'text-cyan-300';
  } else {
    tier = 'GUARDED';
    tierLabelEn = 'Established';
    tierLabelFr = 'Établi';
    barFillClass = 'bg-gradient-to-r from-emerald-600 to-emerald-400';
    scoreTextClass = 'text-emerald-300';
  }

  return {
    asnCode,
    hasAsn,
    reputationScore,
    abuseIndex: 100 - reputationScore,
    tier,
    tierLabelEn,
    tierLabelFr,
    rir,
    abuseEmail,
    abuseLookupUrl,
    abuseLookupLabelEn,
    abuseLookupLabelFr,
    barFillClass,
    scoreTextClass,
    activeFeedHits,
  };
}
