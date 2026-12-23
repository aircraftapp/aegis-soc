import { FirewallNode, FirewallType } from '../types/security';
import { RuleSyncStatus } from '../components/FirewallRuleUsageChart';

export type FleetRegionId =
  | 'EU-WEST'
  | 'EU-NORTH'
  | 'US-EAST'
  | 'US-WEST'
  | 'APAC'
  | 'LATAM-CARIB';

export interface TenantDefinition {
  id: string;
  name: string;
  shortCode: string;
  vrfId: string;
  vni: number;
  complianceRegime: string;
  isolationMode: string;
  spiffeTrustDomain: string;
  weight: number;
}

export interface TenantAggregate {
  tenant: TenantDefinition;
  total: number;
  enforcing: number;
  degraded: number;
  drift: number;
  throughputGbps: number;
}

export interface HyperscaleFirewallRecord {
  id: string;
  name: string;
  type: FirewallType;
  osVersion: string;
  ip: string;
  location: string;
  region: FleetRegionId;
  securityZone: string;
  tenantId: string;
  tenantShortCode: string;
  tenantName: string;
  vrfId: string;
  vni: number;
  spiffeTrustDomain: string;
  status: 'enforcing' | 'monitoring' | 'degraded';
  initialSyncState: RuleSyncStatus;
  cpuUsage: number;
  memoryUsage: number;
  throughputMbps: number;
  latencyMs: number;
  activeRulesCount: number;
  blockedToday: number;
  isCoreNode: boolean;
  /** Pre-computed lowercase index for <4ms full-fleet search across 15,000+ nodes */
  searchIndex: string;
}

export interface FleetRegionAggregate {
  region: FleetRegionId;
  label: string;
  total: number;
  enforcing: number;
  degraded: number;
  drift: number;
}

export const INITIAL_TENANTS: TenantDefinition[] = [
  {
    id: 'ten-eu-energy',
    name: 'EuroGrid Sovereign Energy (OIV)',
    shortCode: 'OIV-GRID',
    vrfId: 'VRF-1010',
    vni: 10100,
    complianceRegime: 'NIS2 · LPM OIV · IEC 62443',
    isolationMode: 'Hardware VRF + Dedicated HSM Partition',
    spiffeTrustDomain: 'spiffe://grid.aegiscore.eu',
    weight: 22,
  },
  {
    id: 'ten-fin-clearing',
    name: 'Helvetia Financial Clearing (DORA)',
    shortCode: 'FIN-DORA',
    vrfId: 'VRF-2020',
    vni: 20200,
    complianceRegime: 'EU DORA · PCI-DSS 4.0',
    isolationMode: 'Strict VXLAN EVPN + Dedicated KMS Vault',
    spiffeTrustDomain: 'spiffe://clearing.aegiscore.ch',
    weight: 20,
  },
  {
    id: 'ten-telecom-5g',
    name: 'NordicTel 5G Carrier Core',
    shortCode: 'TEL-5G',
    vrfId: 'VRF-3030',
    vni: 30300,
    complianceRegime: 'ETSI 5G · GSMA NESAS',
    isolationMode: 'SRv6 Slice + Dedicated BGP FlowSpec Table',
    spiffeTrustDomain: 'spiffe://5gcore.nordictel.eu',
    weight: 20,
  },
  {
    id: 'ten-defense-nato',
    name: 'Aegis Defense & Aerospace',
    shortCode: 'DEF-SEC',
    vrfId: 'VRF-4040',
    vni: 40400,
    complianceRegime: 'NATO RESTRICTED · ANSSI SecNumCloud',
    isolationMode: 'Air-Gapped Optical Diode + ML-KEM-1024 VRF',
    spiffeTrustDomain: 'spiffe://defense.aegiscore.mil',
    weight: 14,
  },
  {
    id: 'ten-health-bio',
    name: 'BioMed Sovereign Cloud (HDS)',
    shortCode: 'BIO-HDS',
    vrfId: 'VRF-5050',
    vni: 50500,
    complianceRegime: 'NIS2 · HDS · HIPAA',
    isolationMode: 'Dedicated K8s Namespace + Cilium eBPF NetPol',
    spiffeTrustDomain: 'spiffe://biomed.aegiscore.eu',
    weight: 12,
  },
  {
    id: 'ten-maritime-ports',
    name: 'TransAtlantic Port & Subsea Ops',
    shortCode: 'PORT-OT',
    vrfId: 'VRF-6060',
    vni: 60600,
    complianceRegime: 'IEC 62443-3-3 · ISPS Maritime',
    isolationMode: 'Purdue L3.5 Conduit + Dedicated PF Anchors',
    spiffeTrustDomain: 'spiffe://ports.aegiscore.net',
    weight: 12,
  },
];

export const FLEET_REGIONS: { id: FleetRegionId; label: string; cities: string[]; octet: number }[] = [
  { id: 'EU-WEST', label: 'EU-West', cities: ['Frankfurt-DE', 'Paris-FR', 'Amsterdam-NL', 'Brussels-BE'], octet: 10 },
  { id: 'EU-NORTH', label: 'EU-North', cities: ['Stockholm-SE', 'Helsinki-FI', 'Oslo-NO', 'Dublin-IE'], octet: 20 },
  { id: 'US-EAST', label: 'US-East', cities: ['Ashburn-VA', 'Miami-NAP', 'Newark-NJ', 'Atlanta-GA'], octet: 30 },
  { id: 'US-WEST', label: 'US-West', cities: ['SanJose-CA', 'Seattle-WA', 'Phoenix-AZ', 'Denver-CO'], octet: 40 },
  { id: 'APAC', label: 'APAC', cities: ['Tokyo-JP', 'Singapore-SG', 'Sydney-AU', 'Seoul-KR'], octet: 50 },
  { id: 'LATAM-CARIB', label: 'LATAM / Carib', cities: ['Pointe-a-Pitre-GP', 'SaoPaulo-BR', 'Fort-de-France-MQ', 'Bogota-CO'], octet: 60 },
];

const PLATFORM_CATALOG: { type: FirewallType; prefix: string; osVersion: string; weight: number }[] = [
  { type: 'openbsd_pf', prefix: 'obsd-pf', osVersion: 'OpenBSD 7.8', weight: 18 },
  { type: 'linux_nftables', prefix: 'lnx-ebpf', osVersion: 'Linux 6.12 eBPF/XDP', weight: 22 },
  { type: 'freebsd_ipfw', prefix: 'fbsd-ipfw', osVersion: 'FreeBSD 15.0', weight: 10 },
  { type: 'cilium_tetragon', prefix: 'cilium-k8s', osVersion: 'Cilium 1.17 / Tetragon', weight: 14 },
  { type: 'stormshield_sns', prefix: 'sns-oiv', osVersion: 'Stormshield SNS 4.8 LTSB', weight: 7 },
  { type: 'opnsense', prefix: 'opns-edge', osVersion: 'OPNsense 25.1 Business', weight: 6 },
  { type: 'vmware_nsxt', prefix: 'nsxt-dfw', osVersion: 'VMware NSX-T 4.2', weight: 8 },
  { type: 'vmware_nsx_advanced', prefix: 'avi-waf', osVersion: 'NSX ALB / Avi 30.2', weight: 4 },
  { type: 'palo_alto', prefix: 'pan-ngfw', osVersion: 'PAN-OS 11.2', weight: 6 },
  { type: 'fortinet', prefix: 'fgt-ot', osVersion: 'FortiOS 7.6', weight: 5 },
];

const SECURITY_ZONE_TAGS = [
  'Purdue L3.5 IT/OT DMZ',
  'OT SCADA Supervisory (L2)',
  'Core Edge BGP/XDP',
  'Substation PLC Fieldbus (L1)',
  'Cloud K8s Telemetry Bridge',
];

function inferRegionFromLocation(location: string): FleetRegionId {
  const loc = location.toLowerCase();
  if (loc.includes('frankfurt') || loc.includes('paris') || loc.includes('eu') || loc.includes('amsterdam')) return 'EU-WEST';
  if (loc.includes('stockholm') || loc.includes('nordic') || loc.includes('helsinki')) return 'EU-NORTH';
  if (loc.includes('miami') || loc.includes('us-east') || loc.includes('virginia') || loc.includes('new york')) return 'US-EAST';
  if (loc.includes('us-west') || loc.includes('seattle') || loc.includes('california')) return 'US-WEST';
  if (loc.includes('tokyo') || loc.includes('singapore') || loc.includes('apac')) return 'APAC';
  return 'LATAM-CARIB';
}

/**
 * Deterministically builds 15,000 multi-tenant hyperscale managed firewall records + core fleet nodes
 * in <25ms without heavy per-node config strings (hydrated lazily on selection).
 */
export function buildHyperscaleFirewallFleet(
  coreFirewalls: FirewallNode[],
  extraCount = 15000,
  tenants: TenantDefinition[] = INITIAL_TENANTS
): HyperscaleFirewallRecord[] {
  const records: HyperscaleFirewallRecord[] = new Array(coreFirewalls.length + extraCount);

  // 1. Prepend live core nodes mapped across tenants
  for (let i = 0; i < coreFirewalls.length; i++) {
    const fw = coreFirewalls[i];
    const region = inferRegionFromLocation(fw.location);
    const hasDrift = fw.status === 'degraded' || fw.status === 'monitoring' || i === 2;
    const zone = SECURITY_ZONE_TAGS[i % SECURITY_ZONE_TAGS.length];
    const tenant = tenants[i % tenants.length];
    const platformLabel = fw.type.replace(/_/g, ' ');
    records[i] = {
      id: fw.id,
      name: fw.name,
      type: fw.type,
      osVersion: fw.osVersion,
      ip: fw.ip,
      location: fw.location,
      region,
      securityZone: zone,
      tenantId: tenant.id,
      tenantShortCode: tenant.shortCode,
      tenantName: tenant.name,
      vrfId: tenant.vrfId,
      vni: tenant.vni,
      spiffeTrustDomain: tenant.spiffeTrustDomain,
      status: fw.status,
      initialSyncState: hasDrift ? 'drift' : 'synced',
      cpuUsage: fw.cpuUsage,
      memoryUsage: fw.memoryUsage,
      throughputMbps: fw.throughputMbps,
      latencyMs: fw.latencyMs,
      activeRulesCount: fw.activeRulesCount,
      blockedToday: fw.blockedToday,
      isCoreNode: true,
      searchIndex: `${fw.id} ${fw.name} ${fw.type} ${platformLabel} ${fw.osVersion} ${fw.ip} ${fw.location} ${region} ${zone} ${tenant.id} ${tenant.shortCode} ${tenant.name} ${tenant.vrfId} vni${tenant.vni}`.toLowerCase(),
    };
  }

  // Build weighted lookup tables for O(1) platform & tenant distribution
  const platformLookup: typeof PLATFORM_CATALOG = [];
  for (const p of PLATFORM_CATALOG) {
    for (let k = 0; k < p.weight; k++) {
      platformLookup.push(p);
    }
  }

  const tenantLookup: TenantDefinition[] = [];
  for (const t of tenants) {
    for (let k = 0; k < Math.max(1, t.weight); k++) {
      tenantLookup.push(t);
    }
  }

  // 2. Deterministically generate 15,000 realistic multi-tenant, multi-region, multi-OS firewalls
  let state = 0x5f3759df;
  for (let idx = 0; idx < extraCount; idx++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    const r = state >>> 0;

    const regionObj = FLEET_REGIONS[idx % FLEET_REGIONS.length];
    const city = regionObj.cities[(r >>> 3) % regionObj.cities.length];
    const platform = platformLookup[r % platformLookup.length];
    const tenant = tenantLookup[(r >>> 2) % tenantLookup.length];
    const zone = SECURITY_ZONE_TAGS[(r >>> 7) % SECURITY_ZONE_TAGS.length];

    const serial = String(idx + 1).padStart(5, '0');
    const id = `fw-hs-${serial}`;
    const name = `${tenant.shortCode.toLowerCase()}-${platform.prefix}-${serial}`;

    const thirdOctet = (idx >>> 8) & 0xff;
    const fourthOctet = (idx & 0xff) || 1;
    const ip = `10.${regionObj.octet + ((idx >>> 16) & 0x03)}.${thirdOctet}.${fourthOctet}`;

    const healthRoll = r % 1000;
    const status: 'enforcing' | 'monitoring' | 'degraded' =
      healthRoll < 942 ? 'enforcing' : healthRoll < 980 ? 'monitoring' : 'degraded';

    const syncRoll = (r >>> 10) % 1000;
    const initialSyncState: RuleSyncStatus =
      status === 'degraded' || syncRoll < 52 ? 'drift' : 'synced';

    const cpuUsage = status === 'degraded' ? 74 + (r % 23) : 14 + (r % 48);
    const memoryUsage = 24 + ((r >>> 4) % 52);
    const throughputMbps = 2500 + ((r >>> 6) % 37500);
    const latencyMs = status === 'degraded' ? 4 + (r % 9) : Number((0.4 + ((r % 24) * 0.1)).toFixed(1));
    const activeRulesCount = 120 + ((r >>> 8) % 860);
    const blockedToday = 14200 + ((r >>> 5) % 245000);
    const location = `${city} · Shard-${String((idx % 32) + 1).padStart(2, '0')}`;
    const platformLabel = platform.type.replace(/_/g, ' ');

    records[coreFirewalls.length + idx] = {
      id,
      name,
      type: platform.type,
      osVersion: platform.osVersion,
      ip,
      location,
      region: regionObj.id,
      securityZone: zone,
      tenantId: tenant.id,
      tenantShortCode: tenant.shortCode,
      tenantName: tenant.name,
      vrfId: tenant.vrfId,
      vni: tenant.vni,
      spiffeTrustDomain: tenant.spiffeTrustDomain,
      status,
      initialSyncState,
      cpuUsage,
      memoryUsage,
      throughputMbps,
      latencyMs,
      activeRulesCount,
      blockedToday,
      isCoreNode: false,
      searchIndex: `${id} ${name} ${platform.type} ${platformLabel} ${platform.osVersion} ${ip} ${location} ${regionObj.id} ${zone} ${tenant.id} ${tenant.shortCode} ${tenant.name} ${tenant.vrfId} vni${tenant.vni}`.toLowerCase(),
    };
  }

  return records;
}

/**
 * Generates an isolated shard of firewalls for a newly provisioned tenant on the fly.
 */
export function buildNodesForProvisionedTenant(
  tenant: TenantDefinition,
  count: number,
  startingSerial: number
): HyperscaleFirewallRecord[] {
  const result: HyperscaleFirewallRecord[] = new Array(count);
  let state = 0x9e3779b9 ^ tenant.vni;
  for (let idx = 0; idx < count; idx++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    const r = state >>> 0;

    const regionObj = FLEET_REGIONS[idx % FLEET_REGIONS.length];
    const city = regionObj.cities[(r >>> 2) % regionObj.cities.length];
    const platform = PLATFORM_CATALOG[r % PLATFORM_CATALOG.length];
    const zone = SECURITY_ZONE_TAGS[(r >>> 5) % SECURITY_ZONE_TAGS.length];

    const serial = String(startingSerial + idx + 1).padStart(5, '0');
    const id = `fw-${tenant.shortCode.toLowerCase()}-${serial}`;
    const name = `${tenant.shortCode.toLowerCase()}-${platform.prefix}-${serial}`;
    const ip = `10.${70 + (tenant.vni % 120)}.${(idx >>> 8) & 0xff}.${(idx & 0xff) || 1}`;
    const location = `${city} · ${tenant.vrfId}`;
    const platformLabel = platform.type.replace(/_/g, ' ');

    result[idx] = {
      id,
      name,
      type: platform.type,
      osVersion: platform.osVersion,
      ip,
      location,
      region: regionObj.id,
      securityZone: zone,
      tenantId: tenant.id,
      tenantShortCode: tenant.shortCode,
      tenantName: tenant.name,
      vrfId: tenant.vrfId,
      vni: tenant.vni,
      spiffeTrustDomain: tenant.spiffeTrustDomain,
      status: 'enforcing',
      initialSyncState: 'synced',
      cpuUsage: 16 + (r % 28),
      memoryUsage: 26 + ((r >>> 4) % 34),
      throughputMbps: 4000 + ((r >>> 6) % 24000),
      latencyMs: Number((0.6 + ((r % 14) * 0.1)).toFixed(1)),
      activeRulesCount: 160 + ((r >>> 7) % 420),
      blockedToday: 8500 + ((r >>> 5) % 95000),
      isCoreNode: false,
      searchIndex: `${id} ${name} ${platform.type} ${platformLabel} ${platform.osVersion} ${ip} ${location} ${regionObj.id} ${zone} ${tenant.id} ${tenant.shortCode} ${tenant.name} ${tenant.vrfId} vni${tenant.vni}`.toLowerCase(),
    };
  }
  return result;
}

/**
 * Lazily hydrates a compact HyperscaleFirewallRecord into a full FirewallNode
 * whenever the operator selects any of the 15,000+ multi-tenant nodes for deep inspection.
 */
export function hydrateHyperscaleNode(rec: HyperscaleFirewallRecord): FirewallNode {
  const tableName =
    rec.type === 'openbsd_pf' || rec.type === 'opnsense'
      ? `<${rec.tenantShortCode.toLowerCase().replace(/[^a-z0-9]/g, '_')}_blocklist>`
      : rec.type === 'freebsd_ipfw'
        ? `table(1) [${rec.vrfId}]`
        : rec.type === 'linux_nftables' || rec.type === 'cilium_tetragon'
          ? `@${rec.vrfId.toLowerCase().replace('-', '_')}_xdp_deny`
          : `${rec.tenantShortCode}_DAG_Deny`;

  const configPreview =
    rec.type === 'openbsd_pf'
      ? `# Tenant: ${rec.tenantName} (${rec.vrfId} · VXLAN VNI ${rec.vni})\n# Trust Domain: ${rec.spiffeTrustDomain}\n# Node: ${rec.name} (${rec.ip}) · ${rec.location} · Zone: ${rec.securityZone}\nset skip on lo0\ntable ${tableName} persist\nblock in quick on egress rdomain ${rec.vni % 255} from ${tableName} to any\npass in quick proto tcp to (egress) port 443 keep state\npass in quick on wg0 proto udp port 51820 # ML-KEM-768 PQC`
      : rec.type === 'freebsd_ipfw'
        ? `# Tenant: ${rec.tenantName} (${rec.vrfId} · VNI ${rec.vni})\n# Node: ${rec.name} (${rec.ip}) · ${rec.location}\nipfw add 00050 deny ip from table(1) to any fib ${rec.vni % 16} in\nipfw add 00100 pipe 1 ip from table(2) to any in\nipfw add 00200 allow tcp from any to me 443 setup keep-state`
        : rec.type === 'linux_nftables' || rec.type === 'cilium_tetragon'
          ? `# Tenant: ${rec.tenantName} (${rec.vrfId} · VNI ${rec.vni} · ${rec.spiffeTrustDomain})\n# Node: ${rec.name} (${rec.ip}) · ${rec.location}\ntable inet aegis_${rec.vrfId.toLowerCase().replace('-', '_')} {\n  set tenant_xdp_deny { type ipv4_addr; flags dynamic, timeout; }\n  chain ingress_xdp { type filter hook ingress priority -500; policy accept; ip saddr @tenant_xdp_deny counter drop; }\n}`
          : `# Tenant: ${rec.tenantName} (${rec.vrfId} · VNI ${rec.vni})\n# Trust Domain: ${rec.spiffeTrustDomain}\n# Node: ${rec.name} (${rec.ip}) · ${rec.type.toUpperCase()} · ${rec.location}\nset tenant-vrf "${rec.vrfId}" vxlan-vni ${rec.vni} cross-tenant-leak deny-log\nset security-zone "${rec.securityZone}" default-action deny-log\nset policy "${rec.tenantShortCode}-ZT-Guard" source "${tableName}" action drop log-session yes`;

  const uptimeDays = 45 + (rec.blockedToday % 280);
  const uptimeHours = rec.activeRulesCount % 24;
  const uptimeSeconds = uptimeDays * 86400 + uptimeHours * 3600;
  const cliCommandSample =
    rec.type === 'openbsd_pf' || rec.type === 'opnsense'
      ? `pfctl -V ${rec.vni % 255} -t ${tableName.replace(/[<>]/g, '')} -T show`
      : rec.type === 'freebsd_ipfw'
        ? `setfib ${rec.vni % 16} ipfw table 1 list`
        : rec.type === 'linux_nftables' || rec.type === 'cilium_tetragon'
          ? `nft list set inet aegis_${rec.vrfId.toLowerCase().replace('-', '_')} tenant_xdp_deny`
          : `show vrf ${rec.vrfId} vni ${rec.vni} security-policy active`;

  return {
    id: rec.id,
    name: rec.name,
    type: rec.type,
    osVersion: rec.osVersion,
    ip: rec.ip,
    location: `${rec.tenantShortCode} · ${rec.vrfId} · ${rec.location}`,
    status: rec.status,
    uptime: `${uptimeDays}d ${uptimeHours}h`,
    uptimeSeconds,
    cpuUsage: rec.cpuUsage,
    memoryUsage: rec.memoryUsage,
    throughputMbps: rec.throughputMbps,
    latencyMs: rec.latencyMs,
    packetLossPct: rec.status === 'degraded' ? 0.14 : 0.0,
    activeRulesCount: rec.activeRulesCount,
    blockedToday: rec.blockedToday,
    interfaces: [
      {
        name: `vxlan${rec.vni}`,
        speed: '100GbE',
        rxBytes: `${(rec.throughputMbps / 120).toFixed(1)} TB`,
        txBytes: `${(rec.throughputMbps / 145).toFixed(1)} TB`,
      },
      {
        name: `vrf-${rec.vrfId.toLowerCase()}`,
        speed: '40GbE',
        rxBytes: `${(rec.throughputMbps / 280).toFixed(1)} TB`,
        txBytes: `${(rec.throughputMbps / 310).toFixed(1)} TB`,
      },
    ],
    activeDynamicTables: [
      {
        tableName,
        entryCount: 420 + (rec.blockedToday % 1800),
        sampleEntries: ['198.51.100.187', '203.0.113.88', '185.220.101.5'],
      },
      {
        tableName: `${rec.vrfId.toLowerCase()}_it_ot_microseg`,
        entryCount: 18 + (rec.activeRulesCount % 64),
        sampleEntries: ['10.42.10.0/24', '172.20.40.0/24'],
      },
    ],
    configPreview,
    cliCommandSample,
  };
}
