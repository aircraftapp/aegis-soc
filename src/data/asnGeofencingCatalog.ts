export type HighRiskAsnRegion = 'EASTERN_EUROPE' | 'SOUTHEAST_ASIA';

export interface HighRiskAsnCatalogEntry {
  asn: string;
  asnNumber: number;
  org: string;
  country: string;
  region: HighRiskAsnRegion;
  riskLevel: 'CRITICAL' | 'HIGH';
  abuseScore: number;
  samplePrefixes: string[];
  threatProfile: string;
  enabled: boolean;
}

export type AutoBlockRiskThreshold = 'HIGH_AND_CRITICAL' | 'CRITICAL_ONLY';
export type AutoBlockMatchScope =
  | 'ORIGIN_AND_TRANSIT'
  | 'ORIGIN_ONLY'
  | 'RPKI_INVALID_AND_REGION';
export type AutoBlockActionMode = 'DROP_AND_BGP_RTBH' | 'DROP_XDP' | 'TARPIT_RATE_LIMIT';
export type AutoBlockQuarantineTtl = '4H' | '24H' | 'PERMANENT';

export interface AdvancedAsnAutoBlockConfig {
  ruleId: string;
  ruleName: string;
  autoBlockEnabled: boolean;
  riskThreshold: AutoBlockRiskThreshold;
  matchScope: AutoBlockMatchScope;
  actionMode: AutoBlockActionMode;
  quarantineTtl: AutoBlockQuarantineTtl;
  autoInjectFirewallTables: boolean;
  autoForwardSplunkMtls: boolean;
  autoForwardQradarTls: boolean;
  autoDispatchN8n: boolean;
}

export const DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG: AdvancedAsnAutoBlockConfig = {
  ruleId: 'GEO-ASN-EE-SEA-AUTO-01',
  ruleName: 'Automated Block: High-Risk Eastern Europe & Southeast Asia Autonomous Systems',
  autoBlockEnabled: true,
  riskThreshold: 'HIGH_AND_CRITICAL',
  matchScope: 'ORIGIN_AND_TRANSIT',
  actionMode: 'DROP_AND_BGP_RTBH',
  quarantineTtl: '24H',
  autoInjectFirewallTables: true,
  autoForwardSplunkMtls: true,
  autoForwardQradarTls: true,
  autoDispatchN8n: true,
};

export const INITIAL_HIGH_RISK_EE_SEA_ASNS: HighRiskAsnCatalogEntry[] = [
  {
    asn: 'AS49505',
    asnNumber: 49505,
    org: 'Selectel / Eastern Europe Cloud Transit',
    country: 'RU',
    region: 'EASTERN_EUROPE',
    riskLevel: 'CRITICAL',
    abuseScore: 96,
    samplePrefixes: ['185.220.101.0/24', '91.240.118.0/24'],
    threatProfile: 'Automated credential stuffing, SSH/RDP brute-force & C2 relay nodes',
    enabled: true,
  },
  {
    asn: 'AS44477',
    asnNumber: 44477,
    org: 'Stark Industries Solutions Transit',
    country: 'MD',
    region: 'EASTERN_EUROPE',
    riskLevel: 'CRITICAL',
    abuseScore: 98,
    samplePrefixes: ['45.154.255.0/24', '194.26.135.0/24'],
    threatProfile: 'High-abuse DDoS orchestration, ransomware proxy & vulnerability scanning',
    enabled: true,
  },
  {
    asn: 'AS202425',
    asnNumber: 202425,
    org: 'IP Volume Bulletproof Hosting',
    country: 'RU',
    region: 'EASTERN_EUROPE',
    riskLevel: 'CRITICAL',
    abuseScore: 97,
    samplePrefixes: ['185.190.141.0/24', '193.142.146.0/24'],
    threatProfile: 'Persistent botnet command-and-control & exploit kit delivery',
    enabled: true,
  },
  {
    asn: 'AS51167',
    asnNumber: 51167,
    org: 'Eastern/Central EU Unmanaged VPS Corridor',
    country: 'BG',
    region: 'EASTERN_EUROPE',
    riskLevel: 'HIGH',
    abuseScore: 84,
    samplePrefixes: ['195.133.40.0/24', '89.117.54.0/24'],
    threatProfile: 'Elevated web-shell scanning, API scraping & residential proxy hops',
    enabled: true,
  },
  {
    asn: 'AS210558',
    asnNumber: 210558,
    org: '1337 Services High-Risk Anonymizer',
    country: 'EE',
    region: 'EASTERN_EUROPE',
    riskLevel: 'HIGH',
    abuseScore: 87,
    samplePrefixes: ['185.156.73.0/24', '194.169.175.0/24'],
    threatProfile: 'DDoS amplification reflection & obfuscated SOCKS5 exit traffic',
    enabled: true,
  },
  {
    asn: 'AS48666',
    asnNumber: 48666,
    org: 'Eastern Europe Offshore Transit Pool',
    country: 'BY',
    region: 'EASTERN_EUROPE',
    riskLevel: 'CRITICAL',
    abuseScore: 94,
    samplePrefixes: ['178.124.192.0/24', '93.125.99.0/24'],
    threatProfile: 'Sanctioned perimeter bypass attempts & BGP route-leak anomalies',
    enabled: true,
  },
  {
    asn: 'AS132203',
    asnNumber: 132203,
    org: 'SEA Cloud Egress Scanning Pool',
    country: 'SG',
    region: 'SOUTHEAST_ASIA',
    riskLevel: 'HIGH',
    abuseScore: 82,
    samplePrefixes: ['103.151.125.0/24', '43.134.88.0/24'],
    threatProfile: 'High-velocity zero-day perimeter probing & API brute-force swarms',
    enabled: true,
  },
  {
    asn: 'AS45899',
    asnNumber: 45899,
    org: 'VNPT Regional Broadband Botnet Block',
    country: 'VN',
    region: 'SOUTHEAST_ASIA',
    riskLevel: 'CRITICAL',
    abuseScore: 93,
    samplePrefixes: ['113.161.72.0/24', '14.232.144.0/24'],
    threatProfile: 'IoT/Mirai botnet origination, SMB exploit waves & HTTP flood relays',
    enabled: true,
  },
  {
    asn: 'AS7713',
    asnNumber: 7713,
    org: 'Archipelago Residential Proxy Transit',
    country: 'ID',
    region: 'SOUTHEAST_ASIA',
    riskLevel: 'HIGH',
    abuseScore: 85,
    samplePrefixes: ['36.82.104.0/24', '180.252.91.0/24'],
    threatProfile: 'Compromised router proxy mesh & distributed account takeover traffic',
    enabled: true,
  },
  {
    asn: 'AS136907',
    asnNumber: 136907,
    org: 'SEA Regional Elastic Compute Cluster',
    country: 'MY',
    region: 'SOUTHEAST_ASIA',
    riskLevel: 'HIGH',
    abuseScore: 81,
    samplePrefixes: ['119.8.144.0/24', '159.138.80.0/24'],
    threatProfile: 'Automated cloud-metadata SSRF probing & mass TLS fingerprinting',
    enabled: true,
  },
  {
    asn: 'AS131445',
    asnNumber: 131445,
    org: 'Mekong Offshore Hosting & Phishing Corridor',
    country: 'KH',
    region: 'SOUTHEAST_ASIA',
    riskLevel: 'CRITICAL',
    abuseScore: 95,
    samplePrefixes: ['103.112.16.0/24', '203.189.134.0/24'],
    threatProfile: 'Spear-phishing infrastructure, infostealer dropzones & BEC relays',
    enabled: true,
  },
  {
    asn: 'AS138997',
    asnNumber: 138997,
    org: 'SEA Bulletproof Proxy & C2 Relay',
    country: 'PH',
    region: 'SOUTHEAST_ASIA',
    riskLevel: 'CRITICAL',
    abuseScore: 94,
    samplePrefixes: ['103.172.88.0/24', '160.20.145.0/24'],
    threatProfile: 'Encrypted C2 staging, credential harvesting & evasion tunneling',
    enabled: true,
  },
];

export const HIGH_RISK_EE_SEA_ASN_MAP = new Map<number, HighRiskAsnCatalogEntry>(
  INITIAL_HIGH_RISK_EE_SEA_ASNS.map((entry) => [entry.asnNumber, entry])
);

export function matchHighRiskRegionalAsn(
  asnNumbers: number[],
  threshold: AutoBlockRiskThreshold = 'HIGH_AND_CRITICAL'
): HighRiskAsnCatalogEntry | null {
  for (const asnNum of asnNumbers) {
    const found = HIGH_RISK_EE_SEA_ASN_MAP.get(asnNum);
    if (!found || !found.enabled) continue;
    if (threshold === 'CRITICAL_ONLY' && found.riskLevel !== 'CRITICAL') continue;
    return found;
  }
  return null;
}
